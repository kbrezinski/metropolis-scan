"""Keep the ot-assessment catalogues current.

  update_catalogs.py --loop      check hourly; refresh each catalogue when it is due
  update_catalogs.py             refresh every catalogue now
  update_catalogs.py --status    show the age of each catalogue

Every download is parsed and checked before it replaces the previous copy. On any
failure the previous copy stays in use and the error is recorded in status.json.
Downloaded content is only ever read as data; Nuclei templates are only listed here,
and run only when a scan uses them.
"""
import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

import build_advisory_index as advisories
import build_nvd_index as nvd

AGENT = "metropolis-scan-catalogs"
RETRY = dt.timedelta(hours=6)
# A new copy much smaller than the last good one is treated as a broken download.
MIN_KEEP = 0.8


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def get_advisories(folder):
    head = json.loads(fetch("https://api.github.com/repos/cisagov/CSAF/commits?per_page=1"))[0]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("unexpected commit id")
    archive = fetch(f"https://codeload.github.com/cisagov/CSAF/tar.gz/{head}")
    with tempfile.TemporaryFile() as handle:
        handle.write(archive)
        handle.seek(0)
        with tarfile.open(fileobj=handle) as tar:
            index = advisories.build(tar, head)
    return index, len(index["advisories"]), index["data_through"], head[:12]


def get_kev(folder):
    data = json.loads(fetch("https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"))
    items = {v["cveID"]: {"name": v["vulnerabilityName"], "added": v["dateAdded"], "due": v["dueDate"],
                          "ransomware": v.get("knownRansomwareCampaignUse", "Unknown")} for v in data["vulnerabilities"]}
    return {"cves": items}, len(items), data["dateReleased"][:10], data["catalogVersion"]


def get_epss(folder):
    lines = gzip.decompress(fetch("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")).decode().splitlines()
    head = re.match(r"#model_version:([^,]+),score_date:(\d{4}-\d\d-\d\d)", lines[0])
    scores = {r["cve"]: [float(r["epss"]), float(r["percentile"])] for r in csv.DictReader(io.StringIO("\n".join(lines[1:])))}
    if not all(0 <= s[0] <= 1 for s in scores.values()):
        raise ValueError("score out of range")
    return {"cves": scores}, len(scores), head[2], head[1]


def get_eol(folder):
    data = json.loads(fetch("https://endoflife.date/api/v1/products/full"))
    products = [{"name": p["name"], "label": p["label"], "aliases": p["aliases"], "url": p["links"]["html"], "releases": [
        {"name": r["name"], "label": r["label"], "released": r.get("releaseDate"), "ended": r.get("isEol"), "end": r.get("eolFrom"),
         "extended_end": r.get("eoesFrom"), "latest": (r.get("latest") or {}).get("name")} for r in p["releases"]]} for p in data["result"]]
    return {"products": products}, len(products), data["generated_at"][:10], data["schema_version"]


def get_attack(folder):
    objects = json.loads(fetch("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"))["objects"]
    live = {o["id"]: o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    clean = lambda text: re.sub(r"\s+", " ", re.sub(r"\(Citation: [^)]*\)|\[([^\]]+)\]\([^)]*\)", lambda m: m[1] or "", text)).strip()
    techniques = {}
    for item in live.values():
        reference = next((r for r in item.get("external_references", []) if r["source_name"] == "mitre-attack"), None)
        if item["type"] == "attack-pattern" and reference:
            techniques[item["id"]] = {"id": reference["external_id"], "name": item["name"], "url": reference["url"],
                                      "tactics": [p["phase_name"] for p in item["kill_chain_phases"]],
                                      "description": clean(item["description"]), "mitigations": []}
    for link in live.values():
        if link["type"] == "relationship" and link["relationship_type"] == "mitigates" and link["target_ref"] in techniques and link["source_ref"] in live:
            techniques[link["target_ref"]]["mitigations"].append(live[link["source_ref"]]["name"])
    return {"techniques": sorted(techniques.values(), key=lambda t: t["id"])}, len(techniques), collection["modified"][:10], collection["x_mitre_version"]


def get_exploits(folder):
    """Which CVEs have public exploit code. Only names and numbers are kept, never the code."""
    found = {}
    modules = json.loads(fetch("https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"))
    for module in modules.values():
        for reference in module.get("references", []):
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", reference):
                found.setdefault(reference, {}).setdefault("metasploit", []).append(module["fullname"])
    newest = ""
    for row in csv.DictReader(io.StringIO(fetch("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv").decode("utf-8", "replace"))):
        newest = max(newest, row["date_added"])
        for cve in set(re.findall(r"CVE-\d{4}-\d{4,}", row["codes"])):
            found.setdefault(cve, {}).setdefault("exploitdb", []).append(row["id"])
    return {"cves": found}, len(found), newest, f"{len(modules)} Metasploit modules"


def get_macs(folder):
    """Maker of a network card from its address, for traffic recordings."""
    makers = {}
    for path in ("oui/oui.csv", "oui28/mam.csv", "oui36/oui36.csv"):
        for row in csv.DictReader(io.StringIO(fetch(f"https://standards-oui.ieee.org/{path}").decode("utf-8", "replace"))):
            makers[row["Assignment"].lower()] = row["Organization Name"].strip()
    return {"makers": makers}, len(makers), now().date().isoformat(), "IEEE"


def nvd_feed(name):
    """A feed and its checksum file are published separately, so allow for one replacement in between."""
    base = f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}"
    for attempt in range(3):
        expected = re.search(r"sha256:([0-9A-F]{64})", fetch(base + ".meta").decode())[1].lower()
        packed, digest, unzip = fetch(base + ".json.gz"), hashlib.sha256(), zlib.decompressobj(31)
        for offset in range(0, len(packed), 1 << 20):
            digest.update(unzip.decompress(packed[offset:offset + (1 << 20)]))
        if digest.hexdigest() == expected:
            return packed
        time.sleep(20)
    raise ValueError(f"NVD {name} does not match its checksum")


def get_nvd(folder):
    """First run downloads every year. Later runs apply NVD's list of the last eight days of changes."""
    target, building = folder / "nvd.sqlite", folder / ".nvd.sqlite.tmp"
    building.unlink(missing_ok=True)
    last = load_status(folder).get("nvd", {}).get("last_success")
    recent = target.exists() and last and now() - dt.datetime.fromisoformat(last) < dt.timedelta(days=7, hours=12) and nvd.current(target)
    try:
        if recent:
            shutil.copyfile(target, building)
        database = nvd.open_index(building, not recent)
        try:
            known = nvd.products(database)
            for name in ["modified"] if recent else [*range(2002, now().year + 1)]:
                try:
                    packed = nvd_feed(name)
                except urllib.error.HTTPError as error:
                    if error.code == 404 and name == now().year:
                        continue  # a new year's file appears a few days into January
                    raise
                nvd.add(database, packed, known, bool(recent))
                print(f"nvd: loaded {name}", flush=True)
            count = nvd.finish(database)
        finally:
            database.close()
    except BaseException:
        building.unlink(missing_ok=True)
        raise
    return building, count, now().date().isoformat(), "changes only" if recent else "full copy"


def templates_root(folder):
    """Hidden folder beside the skills: workers can read it, the Skills page does not list it."""
    return folder.parents[2] / ".catalogs" / "nuclei-templates"


def count_loaded(templates):
    """How many templates ARTEX's own Nuclei accepts. Lists only: nothing is run or contacted."""
    result = subprocess.run(["nuclei", "-tl", "-silent", "-duc"], capture_output=True, text=True, timeout=300, check=True,
                            env={**os.environ, "NUCLEI_TEMPLATES_DIR": str(templates), "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"})
    return sum(line.strip().endswith(".yaml") for line in result.stdout.splitlines())


def get_nuclei(folder):
    release = json.loads(fetch("https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"))
    version, published = release["tag_name"], release["published_at"][:10]
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        raise ValueError("unexpected version")
    root = templates_root(folder)
    target = root / version
    if not (target / "templates-checksum.txt").is_file():
        name = f"nuclei-templates-{version[1:]}"
        archive = fetch(f"https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/{version}")
        sums = fetch(f"https://github.com/projectdiscovery/nuclei-templates/releases/download/{version}/{name}_checksums.txt").decode()
        if f"{hashlib.sha256(archive).hexdigest()}  {name}.tar.gz" not in sums.splitlines():
            raise ValueError("checksum does not match the release")
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root, prefix=".incoming-") as staging:
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                tar.extractall(staging, filter="data")
            os.rename(Path(staging) / name, target)
    return target, count_loaded(target), published, version


def use_templates(target):
    """Switch to a checked release, keeping the one before it for scans already running."""
    root = target.parent
    current = root / "current"
    previous = current.read_text().strip() if current.is_file() else None
    if previous == target.name:
        return
    write(current, f"{target.name}\n".encode())
    for old in root.iterdir():
        if re.fullmatch(r"v\d+\.\d+\.\d+", old.name) and old.name not in (target.name, previous):
            shutil.rmtree(old)


def get_nmap(folder):
    """Nmap is a program inside a Docker image. This service has no control over Docker, so it reports only."""
    page = fetch("https://nmap.org/dist/").decode("utf-8", "replace")
    latest = max(set(re.findall(r'href="nmap-(\d+\.\d+)\.tar\.bz2"', page)), key=float)
    return {"installed": os.environ.get("NMAP_VERSION") or "unknown"}, 1, now().date().isoformat(), latest


# name: (file, loader, fewest records that can be a complete copy, source)
CATALOGS = {
    "advisories": ("ics-advisories.json.gz", get_advisories, 4000, "https://github.com/cisagov/CSAF"),
    "exploited": ("exploited.json.gz", get_kev, 1500, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    "epss": ("epss.json.gz", get_epss, 300000, "https://www.first.org/epss/"),
    "end_of_life": ("end-of-life.json.gz", get_eol, 400, "https://endoflife.date"),
    "attack_ics": ("attack-ics.json.gz", get_attack, 70, "https://attack.mitre.org/matrices/ics/"),
    "exploits": ("exploits.json.gz", get_exploits, 20000, "https://github.com/rapid7/metasploit-framework and https://gitlab.com/exploit-database/exploitdb"),
    "mac_vendors": ("mac-vendors.json.gz", get_macs, 40000, "https://standards-oui.ieee.org"),
    "nvd": ("nvd.sqlite", get_nvd, 250000, "https://nvd.nist.gov"),
    "nuclei_templates": (None, get_nuclei, 10000, "https://github.com/projectdiscovery/nuclei-templates"),
    "nmap": (None, get_nmap, 1, "https://nmap.org/dist/"),
}


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def write(path, raw):
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(raw)
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def load_status(folder):
    try:
        return json.loads((folder / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def notice(name, entry):
    if name != "nmap" or not entry.get("version"):
        return None
    if entry["installed"] == entry["version"]:
        return f"nmap: {entry['installed']} is the latest release"
    return (f"nmap: {entry['version']} is available, {entry['installed']} is in use. Set ARTEX_NMAP_VERSION={entry['version']} in .env, "
            "then run: docker compose --profile build-only build artex-nmap")


def refresh(folder, names):
    status, good = load_status(folder), True
    for name in names:
        file, loader, fewest, source = CATALOGS[name]
        entry = dict(status.get(name, {}), source=source, last_attempt=now().isoformat())
        try:
            data, count, through, version = loader(folder)
            floor = max(fewest, int(entry.get("records", 0) * MIN_KEEP))
            if count < floor:
                raise ValueError(f"only {count} records; expected at least {floor}")
            if through < entry.get("data_through", ""):
                raise ValueError(f"older than the current copy ({through})")
            if isinstance(data, Path) and file:
                os.chmod(data, 0o644)
                os.replace(data, folder / file)
            elif isinstance(data, Path):
                use_templates(data)
            elif not isinstance(data, dict):
                raise ValueError("unexpected format")
            elif file:
                data = dict(data, source=source, data_through=through, version=version)
                write(folder / file, gzip.compress(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode(), 6, mtime=0))
            else:
                entry.update(data)
            entry.update(records=count, data_through=through, version=version, last_success=now().isoformat(), error=None)
            print(notice(name, entry) or f"{name}: updated, {count} records, data through {through}", flush=True)
        except Exception as error:  # one bad source must not stop the others or replace good data
            good = False
            entry["error"] = f"{type(error).__name__}: {error}"[:300]
            print(f"{name}: FAILED, previous copy kept: {entry['error']}", flush=True)
        status[name] = entry
        write(folder / "status.json", json.dumps(status, indent=1).encode())
    return good


def missing(folder, name):
    file = CATALOGS[name][0]
    if name == "nuclei_templates":
        return not (templates_root(folder) / "current").is_file()
    return bool(file) and not (folder / file).exists()


def due(folder, days):
    status, names = load_status(folder), []
    for name in CATALOGS:
        entry = status.get(name, {})
        stamp = lambda key: dt.datetime.fromisoformat(entry[key]) if entry.get(key) else None
        success, attempt = stamp("last_success"), stamp("last_attempt")
        old = not success or missing(folder, name) or now() - success >= dt.timedelta(days=days)
        if old and not (entry.get("error") and attempt and now() - attempt < RETRY):
            names.append(name)
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, default=os.environ.get("CATALOG_DIR") or
                        Path(__file__).resolve().parents[2] / "skills/ot-assessment/data/live")
    parser.add_argument("--only", choices=CATALOGS, action="append")
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--status", action="store_true")
    args = parser.parse_args()
    if args.status:
        status = load_status(args.output)
        for name in CATALOGS:
            entry = status.get(name, {})
            if notice(name, entry):
                print(notice(name, entry))
                continue
            print(f"{name:16} records={entry.get('records', '-')} data_through={entry.get('data_through', '-')} "
                  f"last_success={entry.get('last_success', 'never')} error={entry.get('error') or 'none'}")
        return 0
    if not args.output.parent.parent.is_dir():
        print(f"ot-assessment skill not found at {args.output.parent.parent}; " + ("waiting for it" if args.loop else "install it first"), flush=True)
        if not args.loop:
            return 1
    if not args.loop:
        args.output.mkdir(parents=True, exist_ok=True)
        return 0 if refresh(args.output, args.only or CATALOGS) else 1
    days = float(os.environ.get("CATALOG_UPDATE_DAYS") or 7)
    print(f"automatic updates every {days:g} days" if days > 0 else "automatic updates are off", flush=True)
    while True:
        # On a first start ARTEX may still be filling the skills folder.
        installed = args.output.parent.parent.is_dir()
        if days > 0 and installed:
            args.output.mkdir(parents=True, exist_ok=True)
            names = due(args.output, days)
            if names:
                refresh(args.output, names)
        time.sleep(3600 if installed else 10)


if __name__ == "__main__":
    sys.exit(main())
