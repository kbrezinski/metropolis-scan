"""Build the OT advisory index from a cisagov/CSAF archive (.tar.gz).

Download https://codeload.github.com/cisagov/CSAF/tar.gz/<commit>, then run:
  python build_advisory_index.py <archive> --commit <commit>
The archive is read as data only; nothing is extracted or executed.
"""
import argparse
import gzip
import json
import re
import tarfile
from pathlib import Path

DEFAULT = Path(__file__).resolve().parents[2] / "skills/ot-assessment/data/ics-advisories.json.gz"
VERSIONED = {"product_version", "product_version_range"}


def products(branches, path=()):
    for branch in branches:
        here = path + ((branch["category"], branch["name"]),)
        if "product" in branch:
            vendor = next((n for c, n in here if c == "vendor"), "")
            names = [n for c, n in here if c not in VERSIONED | {"vendor"}]
            spec = next((n for c, n in reversed(here) if c in VERSIONED), "")
            yield branch["product"]["product_id"], [vendor, " ".join(names) or branch["product"]["name"], spec]
        yield from products(branch.get("branches", []), here)


def score(vulnerability):
    best = None
    for entry in vulnerability.get("scores", []):
        for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
            value = entry.get(key)
            if value and (best is None or value["baseScore"] > best[0]):
                best = [value["baseScore"], value.get("version", key[-1])]
    return best or [None, None]


def convert(document):
    meta = document["document"]
    names = dict(products(document.get("product_tree", {}).get("branches", [])))
    # A relationship is "component installed on platform"; keep both names.
    for link in document.get("product_tree", {}).get("relationships", []):
        part, host = names.get(link["product_reference"]), names.get(link["relates_to_product_reference"])
        if part and host:
            names[link["full_product_name"]["product_id"]] = [host[0], f"{host[1]} {host[2]} with {part[1]}".strip(), part[2]]
    rows, order, vulnerabilities = [], {}, []
    for vulnerability in document.get("vulnerabilities", []):
        status = vulnerability.get("product_status", {})
        affected = set()
        for group in ("known_affected", "first_affected", "last_affected"):
            for identifier in status.get(group, []):
                if identifier in names:
                    key = tuple(names[identifier])
                    affected.add(order.setdefault(key, len(order)))
        value, version = score(vulnerability)
        vulnerabilities.append([vulnerability.get("cve", ""), value, version, sorted(affected)])
    rows = [list(key) for key in order]
    tracking = meta["tracking"]
    if tracking.get("status") == "withdrawn" or not rows:
        return None
    return {"id": tracking["id"], "title": meta["title"], "updated": tracking["current_release_date"][:10],
            "products": rows, "vulns": vulnerabilities}


def build(archive, commit):
    advisories, skipped = [], []
    for member in archive:
        if member.isfile() and re.search(r"/csaf_files/OT/white/\d{4}/[^/]+\.json$", member.name):
            record = convert(json.load(archive.extractfile(member)))
            if record:
                advisories.append(record)
            else:
                skipped.append(Path(member.name).stem)
    if not advisories:
        raise ValueError("no OT advisories found in archive")
    advisories.sort(key=lambda a: a["id"])
    return {"source": "https://github.com/cisagov/CSAF", "commit": commit, "data_through": max(a["updated"] for a in advisories),
            "skipped": sorted(skipped), "advisories": advisories}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, default=DEFAULT)
    args = parser.parse_args()
    with tarfile.open(args.archive) as archive:
        index = build(archive, args.commit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(index, separators=(",", ":"), ensure_ascii=False).encode()
    args.output.write_bytes(gzip.compress(raw, 9, mtime=0))
    print(f"{len(index['advisories'])} advisories, {len(index['skipped'])} without usable product data, through {index['data_through']}, "
          f"{args.output.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
