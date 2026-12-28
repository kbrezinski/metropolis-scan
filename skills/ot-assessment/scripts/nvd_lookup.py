#!/usr/bin/env python3
"""Find published vulnerabilities in ordinary IT software and network products, offline (NVD).

  nvd_lookup.py --product "Windows Server" --version "2012 R2"
  nvd_lookup.py --vendor apache --product "http server" --version 2.4.49
  nvd_lookup.py --cve CVE-2021-41773

Verdicts: affected (version is inside a listed range), review (cannot be compared),
not_listed (outside every range). Results are leads; no match does not mean no vulnerability.
"""
import argparse
import json
import re
import sqlite3
from pathlib import Path

import catalogs

RANK = {"affected": 0, "review": 1, "not_listed": 2}


def number(cve):
    year, serial = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve).groups()
    return int(year) * 10**8 + int(serial)


def name(key):
    return f"CVE-{key // 10**8}-{key % 10**8:04d}"


def key(version):
    """Comparable form, or None for text such as betas and build names."""
    text = re.sub(r"^(version|ver|v)[ ._]*", "", version.strip().lower())
    if not re.fullmatch(r"\d+([ ._()-]*(\d+|p\d+|[a-z](?![a-z])))*\)?", text):
        return None
    parts = [(1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[a-z]+", text)]
    while len(parts) > 1 and parts[-1] == (1, 0):
        parts.pop()
    return parts


def judge(version, row):
    """row: listed version and its four range bounds."""
    listed, start_incl, start_excl, end_incl, end_excl = row
    bounds = [(start_incl, lambda a, b: a >= b), (start_excl, lambda a, b: a > b), (end_incl, lambda a, b: a <= b), (end_excl, lambda a, b: a < b)]
    bounds = [(b, test) for b, test in bounds if b]
    if listed == "*" and not bounds:
        return "affected"
    if not version:
        return "affected" if listed == "-" else "review"
    if bounds:
        mine = key(version)
        if mine is None or any(key(b) is None for b, _ in bounds):
            return "review"
        return "affected" if all(test(mine, key(b)) for b, test in bounds) else "not_listed"
    if catalogs.words(listed) == catalogs.words(version):
        return "affected"
    if listed == "-":
        return "not_listed"
    mine, theirs = key(version), key(listed)
    if mine is None and theirs is None:
        return "not_listed" if re.fullmatch(r"[\w.]+", listed) else "review"
    return "review" if mine is None or theirs is None else "affected" if mine == theirs else "not_listed"


def match_products(database, vendor, product, version):
    """NVD often puts the release in the product name (windows_server_2012), so words may move from version to product."""
    maker, wanted, extra = set(catalogs.words(vendor)), set(catalogs.words(product)), catalogs.words(version)
    found, similar = [], []
    for ident, seller, title in database.execute("SELECT id, vendor, name FROM product"):
        seller_words, title_words = set(catalogs.words(seller)), catalogs.words(title)
        if maker and not maker <= seller_words and "".join(catalogs.words(vendor)) != "".join(catalogs.words(seller)):
            continue
        have = set(title_words)
        if not wanted <= have | seller_words:
            continue
        surplus = have - wanted - seller_words - {"firmware"}
        if not have & wanted:
            continue
        if surplus <= set(extra) and len(have & (wanted | set(extra))):
            left = [w for w in extra if w not in surplus] if surplus else None
            found.append((ident, seller, title, version if left is None else ".".join(left) if all(w.isdigit() for w in left) else "".join(left)))
        else:
            similar.append(f"{seller} {title}")
    return found, sorted(similar, key=len)


def lookup(database, vendor, product, version=""):
    found, similar = match_products(database, vendor, product, version)
    results = {}
    for ident, seller, title, remaining in found:
        for cve, listed, qualifier, *bounds, conditional, source in database.execute(
                "SELECT cve, version, qualifier, start_incl, start_excl, end_incl, end_excl, conditional, source FROM affects WHERE product=?", (ident,)):
            verdict = judge(remaining, (listed, *bounds))
            if verdict == "not_listed" and listed == "-" and "with " in qualifier:
                verdict = "review"  # a platform named without a version
            old = results.get(cve)
            if old and RANK[old["verdict"]] <= RANK[verdict]:
                continue
            signs = [f"{sign} {bound}" for sign, bound in zip((">=", ">", "<=", "<"), bounds) if bound]
            results[cve] = {"id": name(cve), "verdict": verdict, "listed": " ".join(filter(None, [seller, title, " ".join(signs) or listed, qualifier])),
                            "only_in_some_setups": bool(conditional), "source": source}
    return results, [f"{s} {t}" for _, s, t, _ in found], similar


def details(database, cve):
    row = database.execute("SELECT published, score, cvss, summary FROM cve WHERE id=?", (cve,)).fetchone()
    return dict(zip(("published", "cvss", "cvss_version", "summary"), row)) if row else {}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vendor", default="")
    parser.add_argument("--product")
    parser.add_argument("--version", default="")
    parser.add_argument("--cve", nargs="+")
    parser.add_argument("--limit", type=int, default=25, help="how many to print, most urgent first; 0 prints all")
    parser.add_argument("--data", type=Path, default=catalogs.DATA, help="catalogue folder")
    args = parser.parse_args()
    if not args.cve and not catalogs.words(args.product or ""):
        parser.error("give --product or --cve")
    notes, path = catalogs.warnings("nvd", "exploited", "epss", "exploits", data=args.data), catalogs.find("nvd", args.data)
    if not path:
        print(json.dumps({"notes": notes + ["NVD has not been downloaded, so nothing was checked."]}, indent=1))
        return
    database = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    if args.cve:
        wanted = [c.upper() for c in args.cve]
        extra = catalogs.priority(wanted, args.data)
        print(json.dumps({"notes": notes, "cves": [{"id": c, **(details(database, number(c)) or {"summary": "not in NVD"}), **extra[c]} for c in wanted]},
                         indent=1, ensure_ascii=False))
        return
    results, matched, similar = lookup(database, args.vendor, args.product, args.version)
    counts = {v: sum(r["verdict"] == v for r in results.values()) for v in RANK}
    extra = catalogs.priority({r["id"] for r in results.values()}, args.data)
    hits = [(cve, {**r, **extra[r["id"]]}) for cve, r in results.items() if r["verdict"] != "not_listed"]
    hits.sort(key=lambda h: (RANK[h[1]["verdict"]], not h[1]["known_exploited"], not h[1]["public_exploit"], -(h[1]["epss"] or 0)))
    shown = hits[:args.limit] if args.limit > 0 else hits
    notes.append("Leads only: installed patches and vendor backports are not visible here, so a patched system still matches.")
    if not args.version:
        notes.append("No version given: entries with a version range are marked review.")
    if len(shown) < len(hits):
        notes.append(f"Showing the {len(shown)} most urgent of {len(hits)}; use --limit 0 for all.")
    if not matched:
        notes.append("No product match; absence is not proof of no vulnerability. Similar names are listed.")
    print(json.dumps({"query": {"vendor": args.vendor or None, "product": args.product, "version": args.version or None},
                      "source": "https://nvd.nist.gov", "matched_products": matched, "similar_products": [] if matched else similar[:15],
                      "counts": counts, "known_exploited": sum(bool(h[1]["known_exploited"]) for h in hits),
                      "public_exploit": sum(bool(h[1]["public_exploit"]) for h in hits), "notes": notes,
                      "matches": [{**hit, **details(database, cve)} for cve, hit in shown]}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
