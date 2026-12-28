#!/usr/bin/env python3
"""Match a vendor, product and optional version to CISA ICS advisories, offline.

Verdicts: affected (version is inside a listed range), not_listed (outside every
listed range), review (cannot be compared; a person or the vendor must decide).
Results are leads. No match does not mean no vulnerability.
"""
import argparse
import json
import re
from pathlib import Path

import catalogs

ALIASES = {"allen bradley": "rockwell", "ab": "rockwell", "rockwell automation": "rockwell", "modicon": "schneider",
           "telemecanique": "schneider", "schneider electric": "schneider", "ge": "general electric",
           "phoenix": "phoenix contact", "tridium": "tridium honeywell"}


def words(text):
    return re.findall(r"[a-z]+|\d+", text.lower())


def contains(needles, haystack):
    return all(any(h == n or (len(n) > 2 and n.isalpha() and h.startswith(n)) for h in haystack) for n in needles)


def number(text):
    """(parts, exact). exact is False when text such as 'SP2', 'Update 6' or '(28)' follows the number."""
    match = re.fullmatch(r"\s*(?:version|ver|firmware|fw|sv|v)?[ ._]*(\d+(?:\.\d+)*)(?![.]?[x*])((?:[ .(]|(?<=\d)[a-z]).*)?", text.strip(), re.I)
    if not match:
        return None
    parts = [int(p) for p in match[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return parts, not (match[2] or "").strip()


def compare(version, spec):
    """True: in range, False: outside, None: not comparable."""
    spec = re.sub(r"^vers:[a-z]+/", "", spec.strip(), flags=re.I).strip()
    if spec == "*" or re.fullmatch(r"all([ _]versions?)?", spec, re.I):
        return True
    mine = number(version) if version else None
    if mine is None or not spec:
        return None
    spec = re.sub(r"^all versions?\s*(?=[<>])", "", spec, flags=re.I)
    if not re.search(r"[|,&]", spec):
        spec = re.sub(r"^([^<>=]+)(<=?[^<>=]+)$", r">=\1|\2", spec)  # "1.0<=1.5" means from 1.0 to 1.5
        spec = re.sub(r"(?<=[^<>=])(?=[<>])", "|", spec)  # ">=1.0<1.5"
    clauses = [c.strip() for c in re.split(r"[|,&]", spec) if c.strip()]
    if not clauses or (len(clauses) > 1 and not all(re.match(r"[<>]", c) for c in clauses)):
        return None
    lower = sum(c.startswith(">") for c in clauses)
    if lower > 1 or len(clauses) - lower > 1:
        return None
    results = []
    for clause in clauses:
        sign, bound = re.match(r"(<=|>=|<|>|=)?(.*)", clause).groups()
        bound = number(bound)
        if bound is None:
            return None
        if mine[0] == bound[0] and not (mine[1] and bound[1]):
            results.append(None)  # only the text after the number differs
            continue
        a, b = mine[0], bound[0]
        results.append({"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}.get(sign, a == b))
    return False if False in results else None if None in results else True


def lookup(index, vendor, product, version=""):
    vendor_words = words(ALIASES.get(" ".join(words(vendor)), vendor))
    product_words = words(product)
    matches, vendor_seen = [], 0
    for advisory in index["advisories"]:
        hits = {}
        for i, (maker, name, spec) in enumerate(advisory["products"]):
            if not contains(vendor_words, words(maker)):
                continue
            vendor_seen += 1
            # Some advisories put the model number in the version field.
            model = "" if re.search(r"[<>*]", spec) else spec
            if contains(product_words, words(f"{name} {model}")):
                hits[i] = compare(version, spec)
        if not hits:
            continue
        verdict = "affected" if True in hits.values() else "review" if None in hits.values() else "not_listed"
        relevant = {i for i, r in hits.items() if r is not False} or set(hits)
        cves = [v for v in advisory["vulns"] if relevant & set(v[3])]
        matches.append({
            "advisory": advisory["id"], "title": advisory["title"], "updated": advisory["updated"], "verdict": verdict,
            "affected_text": [" ".join(filter(None, advisory["products"][i])) for i in sorted(relevant)],
            "cves": [{"id": v[0], "cvss": v[1], "cvss_version": v[2]} for v in cves],
            "url": f"https://www.cisa.gov/news-events/ics-advisories/{advisory['id'].lower()}"
            if advisory["id"].lower().startswith("icsa") else index["source"]})
    rank = {"affected": 0, "review": 1, "not_listed": 2}
    matches.sort(key=lambda m: (rank[m["verdict"]], -max([c["cvss"] or 0 for c in m["cves"]] or [0])))
    return matches, vendor_seen > 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vendor", required=True)
    parser.add_argument("--product", required=True, help="family and model, for example 'ControlLogix 5580'")
    parser.add_argument("--version", default="")
    parser.add_argument("--all", action="store_true", help="also list advisories whose ranges exclude this version")
    parser.add_argument("--data", type=Path, default=catalogs.DATA, help="catalogue folder")
    args = parser.parse_args()
    if not words(args.vendor) or not words(args.product):
        parser.error("vendor and product must contain letters or digits")
    index = catalogs.load("advisories", args.data)
    matches, known = lookup(index, args.vendor, args.product, args.version)
    extra = catalogs.priority({c["id"] for m in matches for c in m["cves"]}, args.data)
    for match in matches:
        for cve in match["cves"]:
            cve.update(extra[cve["id"]])
    # Within a verdict, problems attackers already use come first, then the likeliest.
    rank = {"affected": 0, "review": 1, "not_listed": 2}
    matches.sort(key=lambda m: (rank[m["verdict"]], not any(c["known_exploited"] for c in m["cves"]),
                                not any(c["public_exploit"] for c in m["cves"]),
                                -max([c["epss"] or 0 for c in m["cves"]] or [0])))
    counts = {v: sum(m["verdict"] == v for m in matches) for v in ("affected", "review", "not_listed")}
    notes = ["Leads only: confirm model, firmware and affected feature against the vendor advisory."]
    notes += catalogs.warnings("advisories", "exploited", "epss", "exploits", data=args.data)
    if any("siemens" in words(" ".join(m["affected_text"])) for m in matches):
        notes.append("CISA's copies of Siemens advisories can be behind Siemens' own: compare the 'updated' date with Siemens ProductCERT.")
    if not known:
        notes.append("Vendor name not found. Try the current manufacturer name.")
    elif not matches:
        notes.append("No product match. Retry with a broader family name; absence is not proof of no vulnerability.")
    if counts["not_listed"] and not args.all:
        notes.append("Advisories whose listed ranges exclude this version are counted but hidden; use --all.")
    print(json.dumps({"query": {"vendor": args.vendor, "product": args.product, "version": args.version or None},
                      "source": index["source"], "commit": index["commit"], "data_through": index["data_through"],
                      "counts": counts, "notes": notes,
                      "matches": [m for m in matches if args.all or m["verdict"] != "not_listed"]}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
