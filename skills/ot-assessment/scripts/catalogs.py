#!/usr/bin/env python3
"""Look up the offline catalogues.

  catalogs.py status                          age of every catalogue
  catalogs.py cve CVE-2013-0664 [CVE-...]     known exploitation, public exploits and EPSS score
  catalogs.py eol "Windows Server" 2012       support end dates
  catalogs.py attack T0843 | attack "program" MITRE ATT&CK for ICS techniques
"""
import argparse
import datetime as dt
import gzip
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"
FILES = {"advisories": "ics-advisories.json.gz", "exploited": "exploited.json.gz", "epss": "epss.json.gz",
         "end_of_life": "end-of-life.json.gz", "attack_ics": "attack-ics.json.gz",
         "exploits": "exploits.json.gz", "nvd": "nvd.sqlite",
         "mac_vendors": "mac-vendors.json.gz"}
STALE_DAYS = 30


def find(name, data=DATA):
    """The updated copy if there is one, else the copy shipped with the skill."""
    return next((p for p in (data / "live" / FILES[name], data / FILES[name]) if p.is_file()), None)


def load(name, data=DATA):
    path = find(name, data)
    return json.loads(gzip.decompress(path.read_bytes())) if path else None


def status(data=DATA):
    """Age is measured from the last successful check, not from the source's own date."""
    try:
        record = json.loads((data / "live" / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = {}
    result = {}
    for name in FILES:
        entry, path = record.get(name, {}), find(name, data)
        checked = entry.get("last_success")
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(checked)).days if checked else None
        state = "missing" if not path else "shipped copy, never updated" if age is None else "stale" if age > STALE_DAYS else "current"
        result[name] = {"state": state, "last_checked": checked, "data_through": entry.get("data_through"),
                        "version": entry.get("version"), "last_error": entry.get("error")}
    return result


def warnings(*names, data=DATA):
    return [f"Catalogue '{n}' is {s['state']}; say so in the report." for n, s in status(data).items()
            if n in names and s["state"] != "current"]


def priority(cves, data=DATA):
    """Known exploitation, public exploit code and EPSS for each CVE. None means the catalogue is missing."""
    kev, epss, public = load("exploited", data), load("epss", data), load("exploits", data)
    result = {}
    for cve in cves:
        score = epss["cves"].get(cve) if epss else None
        result[cve] = {"known_exploited": None if kev is None else kev["cves"].get(cve, False),
                       "public_exploit": None if public is None else public["cves"].get(cve, False),
                       "epss": score and score[0], "epss_percentile": score and score[1]}
    return result


def words(text):
    return re.findall(r"[a-z]+|\d+", text.lower())


def end_of_life(product, version, data=DATA):
    catalog, wanted, found = load("end_of_life", data), words(product), []
    for item in (catalog or {}).get("products", []):
        if any(set(wanted) <= set(words(name)) for name in [item["name"], item["label"], *item["aliases"]]):
            releases = [r for r in item["releases"] if not version or set(words(version)) <= set(words(r["name"] + " " + r["label"]))]
            found.append({"product": item["label"], "url": item["url"], "releases": releases})
    return found


def attack(query, data=DATA):
    catalog = load("attack_ics", data) or {"techniques": []}
    if re.fullmatch(r"T\d{4}(\.\d{3})?", query, re.I):
        return [t for t in catalog["techniques"] if t["id"] == query.upper()]
    wanted = words(query)
    hits = [t for t in catalog["techniques"] if all(w in (t["name"] + t["description"]).lower() for w in wanted)]
    hits.sort(key=lambda t: not all(w in t["name"].lower() for w in wanted))
    return hits


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=DATA)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("cve").add_argument("cves", nargs="+")
    eol = commands.add_parser("eol")
    eol.add_argument("product")
    eol.add_argument("version", nargs="?", default="")
    commands.add_parser("attack").add_argument("query")
    args = parser.parse_args()
    if args.command == "status":
        out = status(args.data)
        try:
            record = json.loads((args.data / "live" / "status.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            record = {}
        for name, installed in (("nuclei_templates", "version"), ("nmap", "installed")):
            entry = record.get(name, {})
            out[name] = {"in_use": entry.get(installed) or "copy built into the image", "latest_seen": entry.get("version"),
                         "last_checked": entry.get("last_success"), "last_error": entry.get("error")}
    elif args.command == "cve":
        out = {"notes": warnings("exploited", "epss", "exploits", data=args.data) +
               ["known_exploited false means not on CISA's list, not that it is unexploited."],
               "cves": priority([c.upper() for c in args.cves], args.data)}
    elif args.command == "eol":
        out = {"notes": warnings("end_of_life", data=args.data) +
               ["Community-maintained dates: confirm with the vendor. No match means unknown, not supported."],
               "matches": end_of_life(args.product, args.version, args.data)}
    else:
        out = {"notes": warnings("attack_ics", data=args.data), "techniques": attack(args.query, args.data)}
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
