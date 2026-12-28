"""Build a searchable copy of the National Vulnerability Database (NVD).

The feeds are several gigabytes of JSON, so they are read as a stream into SQLite and
trimmed to what a product lookup needs. Downloaded content is only read as data.
"""
import codecs
import json
import re
import sqlite3
import zlib

VERSION = 1  # raise when the contents change, so that existing copies are rebuilt
SCHEMA = """
CREATE TABLE cve(id INTEGER PRIMARY KEY, published TEXT, score REAL, cvss TEXT, summary TEXT);
CREATE TABLE product(id INTEGER PRIMARY KEY, vendor TEXT, name TEXT, UNIQUE(vendor, name));
CREATE TABLE affects(product INTEGER, cve INTEGER, version TEXT, qualifier TEXT, start_incl TEXT, start_excl TEXT,
                     end_incl TEXT, end_excl TEXT, conditional INTEGER, source TEXT);
"""
SUMMARY = 300


def number(cve):
    year, serial = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve).groups()
    return int(year) * 10**8 + int(serial)


def entries(packed, chunk=1 << 20):
    """Yield each CVE from a gzip feed without holding the whole file in memory."""
    unzip, decode, reader = zlib.decompressobj(31), codecs.getincrementaldecoder("utf-8")(), json.JSONDecoder()
    text, started, finished = "", False, False
    for offset in range(0, len(packed), chunk):
        text += decode.decode(unzip.decompress(packed[offset:offset + chunk]))
        if not started:
            head = re.search(r'"vulnerabilities"\s*:\s*\[', text)
            if not head:
                continue
            text, started = text[head.end():], True
        at = 0
        while True:
            at = re.compile(r"[\s,]*").match(text, at).end()
            if at < len(text) and text[at] == "]":
                finished = True
                break
            try:
                item, at = reader.raw_decode(text, at)
            except ValueError:
                break
            yield item["cve"]
        text = text[at:]
        if finished:
            break
    if not finished:
        raise ValueError("NVD feed is incomplete")


def split_cpe(cpe):
    return [re.sub(r"\\(.)", r"\1", part) for part in re.split(r"(?<!\\):", cpe)]


def score(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = max(metrics[key], key=lambda m: m["type"] == "Primary")["cvssData"]
            return data["baseScore"], data["version"]
    return None, None


def affected(cve):
    """Rows of (vendor, product, version, qualifier, four range bounds, conditional, source)."""
    rows = set()
    for configuration in cve.get("configurations", []):
        nodes = configuration["nodes"]
        conditional = configuration.get("operator") == "AND" and len(nodes) > 1
        matches = [(match, split_cpe(match["criteria"])) for node in nodes for match in node["cpeMatch"]]
        # EternalBlue is filed as "SMB, running on Windows". Keep the platform too when one maker supplies both,
        # so that a search for Windows finds it. Other platforms (Chrome on Windows) would only add noise.
        flawed = {}
        for match, part in matches:
            if match["vulnerable"]:
                flawed.setdefault(part[3], part[4])
        for match, part in matches:
            if match["vulnerable"] or part[3] in flawed:
                note = "" if part[6] in "*-" else part[6]
                note = note if match["vulnerable"] else f"{note} with {flawed[part[3]]}".strip()
                rows.add((part[3], part[4], part[5], note, match.get("versionStartIncluding"), match.get("versionStartExcluding"),
                          match.get("versionEndIncluding"), match.get("versionEndExcluding"), int(conditional), "nvd"))
    if rows:
        return rows
    # NVD has not analysed every CVE. Fall back to what the reporting organisation listed.
    for source in cve.get("affected", []):
        for item in source.get("affectedData", []):
            vendor, product = item.get("vendor") or "", item.get("product") or ""
            if vendor.lower() in ("", "n/a") or product.lower() in ("", "n/a"):
                continue
            for version in item.get("versions") or [{"version": "", "status": item.get("defaultStatus")}]:
                if version.get("status") != "affected":
                    continue
                start, below, upto = version.get("version") or "", version.get("lessThan"), version.get("lessThanOrEqual")
                ranged = bool(below or upto)
                rows.add((vendor.lower(), product.lower(), "*" if ranged else start or "?", "",
                          start if ranged and start not in ("0", "*") else None, None,
                          upto if upto != "*" else None, below if below != "*" else None, 0, "reporter"))
    return rows


def open_index(path, new):
    database = sqlite3.connect(path)
    database.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-200000;")
    if new:
        database.executescript(f"PRAGMA user_version={VERSION};" + SCHEMA)
    return database


def current(path):
    database = sqlite3.connect(path)
    try:
        return database.execute("PRAGMA user_version").fetchone()[0] == VERSION
    except sqlite3.DatabaseError:
        return False
    finally:
        database.close()


def add(database, packed, known, replace):
    """Load one feed. `known` caches product ids. `replace` is for feeds that revise CVEs already loaded."""
    for cve in entries(packed):
        key = number(cve["id"])
        if replace:
            database.execute("DELETE FROM affects WHERE cve=?", (key,))
            database.execute("DELETE FROM cve WHERE id=?", (key,))
        if cve.get("vulnStatus") == "Rejected":
            continue
        text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        text = re.sub(r"\s+", " ", text).strip()
        text = text if len(text) <= SUMMARY else text[:SUMMARY] + "..."
        database.execute("INSERT OR REPLACE INTO cve VALUES(?,?,?,?,?)", (key, cve["published"][:10], *score(cve.get("metrics", {})), text))
        for vendor, product, *rest in affected(cve):
            name = (vendor, product)
            if name not in known:
                known[name] = database.execute("INSERT INTO product(vendor,name) VALUES(?,?)", name).lastrowid
            database.execute("INSERT INTO affects VALUES(?,?,?,?,?,?,?,?,?,?)", (known[name], key, *rest))


def finish(database):
    database.executescript("CREATE INDEX IF NOT EXISTS by_product ON affects(product); CREATE INDEX IF NOT EXISTS by_cve ON affects(cve);")
    database.commit()
    return database.execute("SELECT COUNT(*) FROM cve").fetchone()[0]


def products(database):
    return {(vendor, name): key for key, vendor, name in database.execute("SELECT id, vendor, name FROM product")}
