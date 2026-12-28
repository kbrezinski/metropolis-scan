"""Offline tests for the catalogue updater and lookups."""
import contextlib
import datetime as dt
import gzip
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "extensions/ot"), str(ROOT / "skills/ot-assessment/scripts")]
import build_nvd_index as nvd
import catalogs
import nvd_lookup
import traffic_inventory as traffic
import update_catalogs as up

LATER = "2026-12-20"


def source(data, count=10, through=LATER):
    return ("exploited.json.gz", lambda folder: (data, count, through, "v1"), 5, "test")


class Updates(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.data = Path(temporary.name)
        self.data = self.data / "skills/ot-assessment/data"
        self.live = self.data / "live"
        self.live.mkdir(parents=True)

    def run_with(self, entry):
        with mock.patch.dict(up.CATALOGS, {"exploited": entry}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            return up.refresh(self.live, up.CATALOGS)

    def test_bad_downloads_keep_the_good_copy(self):
        self.assertTrue(self.run_with(source({"cves": {"GOOD": {}}}, 10)))

        def offline(folder):
            raise OSError("no network")
        for name, entry in {"offline": ("exploited.json.gz", offline, 5, "t"), "below minimum": source({"cves": {}}, 4),
                            "shrunk": source({"cves": {}}, 7), "older": source({"cves": {}}, 10, "2026-01-01"),
                            "wrong type": source([], 10)}.items():
            with self.subTest(name):
                self.assertFalse(self.run_with(entry))
                self.assertIn("GOOD", catalogs.load("exploited", self.data)["cves"])
                state = up.load_status(self.live)["exploited"]
                self.assertTrue(state["error"] and state["last_success"])
        self.assertTrue(self.run_with(source({"cves": {"NEW": {}}}, 11)))
        self.assertIn("NEW", catalogs.load("exploited", self.data)["cves"])
        self.assertIsNone(up.load_status(self.live)["exploited"]["error"])

    def test_one_failure_does_not_stop_the_others(self):
        def broken(folder):
            raise ValueError("x")
        both = {"epss": ("epss.json.gz", broken, 1, "t"), "exploited": source({"cves": {}})}
        with mock.patch.dict(up.CATALOGS, both, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(up.refresh(self.live, up.CATALOGS))
        self.assertTrue((self.live / "exploited.json.gz").exists())

    def test_schedule(self):
        self.assertEqual(up.due(self.live, 7), list(up.CATALOGS))
        ago = lambda **k: (up.now() - dt.timedelta(**k)).isoformat()
        state = {n: {"last_success": ago(days=1), "last_attempt": ago(days=1)} for n in up.CATALOGS}
        for file, *_ in up.CATALOGS.values():
            if file:
                (self.live / file).write_bytes(b"")
        up.write(self.live / "status.json", json.dumps(state).encode())
        self.assertEqual(up.due(self.live, 7), ["nuclei_templates"])  # recorded, but the files are gone
        up.templates_root(self.live).mkdir(parents=True)
        (up.templates_root(self.live) / "current").write_text("v1.0.0")
        self.assertEqual(up.due(self.live, 7), [])
        state["epss"] = {"last_success": ago(days=8), "last_attempt": ago(days=8)}
        state["exploited"] = {"last_success": ago(days=8), "last_attempt": ago(hours=1), "error": "x"}
        state["attack_ics"] = {"last_success": ago(days=8), "last_attempt": ago(hours=7), "error": "x"}
        up.write(self.live / "status.json", json.dumps(state).encode())
        self.assertEqual(up.due(self.live, 7), ["epss", "attack_ics"])

    def test_age_is_reported(self):
        self.assertEqual(catalogs.status(self.data)["epss"]["state"], "missing")
        self.assertIsNone(catalogs.priority(["CVE-1"], self.data)["CVE-1"]["known_exploited"])
        self.run_with(source({"cves": {}}))
        self.assertEqual(catalogs.warnings("exploited", data=self.data), [])
        state = up.load_status(self.live)
        state["exploited"]["last_success"] = (up.now() - dt.timedelta(days=31)).isoformat()
        up.write(self.live / "status.json", json.dumps(state).encode())
        self.assertIn("stale", catalogs.warnings("exploited", data=self.data)[0])
        self.assertIs(catalogs.priority(["CVE-1"], self.data)["CVE-1"]["known_exploited"], False)

    def release(self, version, damaged=False):
        """Fake download of a template release; the checksum matches unless damaged."""
        name, packed = f"nuclei-templates-{version[1:]}", io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w:gz") as tar:
            info = tarfile.TarInfo(f"{name}/templates-checksum.txt")
            tar.addfile(info, io.BytesIO())
        raw = packed.getvalue()
        good = hashlib.sha256(raw).hexdigest()

        def fetch(url):
            if url.endswith("latest"):
                return json.dumps({"tag_name": version, "published_at": LATER}).encode()
            return f"{'0' * 64 if damaged else good}  {name}.tar.gz\n".encode() if url.endswith("checksums.txt") else raw
        return mock.patch.object(up, "fetch", fetch)

    def test_nuclei_templates_switch_only_when_checked(self):
        root = up.templates_root(self.live)
        self.assertEqual(root, self.data.parents[1] / ".catalogs/nuclei-templates")
        entry = (None, up.get_nuclei, 10, "t")
        steps = [("v1.0.0", 20, False, True, "v1.0.0"), ("v1.0.1", 20, True, False, "v1.0.0"),  # bad checksum
                 ("v1.0.1", 5, False, False, "v1.0.0"),  # this Nuclei loads too few
                 ("v1.0.1", 20, False, True, "v1.0.1"), ("v1.0.2", 20, False, True, "v1.0.2")]
        for version, loaded, damaged, works, current in steps:
            with self.subTest(version=version, loaded=loaded, damaged=damaged), self.release(version, damaged), \
                    mock.patch.object(up, "count_loaded", lambda path: loaded):
                self.assertEqual(self.run_with(entry), works)
                self.assertEqual((root / "current").read_text().strip(), current)
        self.assertEqual(sorted(p.name for p in root.iterdir()), ["current", "v1.0.1", "v1.0.2"])

    def test_nmap_is_reported_not_installed(self):
        page = b'<a href="nmap-7.99.tar.bz2"><a href="nmap-7.993.tar.bz2"><a href="nmap-7.991.tar.bz2">'
        for installed, text in (("7.93", "7.993 is available, 7.93 is in use"), ("7.993", "is the latest")):
            with mock.patch.object(up, "fetch", lambda url: page), mock.patch.dict("os.environ", NMAP_VERSION=installed):
                data, _, _, latest = up.get_nmap(self.live)
            self.assertIn(text, up.notice("nmap", dict(data, version=latest)))


def cve(ident, product, status="Analyzed", listed="*", affected=None, **bounds):
    cpe = f"cpe:2.3:a:{product}:{listed}:*:*:*:*:*:*:*"
    entry = {"id": ident, "published": "2021-10-05T00:00:00", "vulnStatus": status, "descriptions": [{"lang": "en", "value": "Text ] , { \u00e9"}],
             "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8}}]}}
    if affected:
        entry["affected"] = [{"affectedData": affected}]
    else:
        entry["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe, **bounds}]}]}]
    return {"cve": entry}


def feed(*entries):
    return gzip.compress(json.dumps({"format": "NVD_CVE", "vulnerabilities": list(entries)}).encode())


class Nvd(unittest.TestCase):
    setUp = Updates.setUp

    FEEDS = {2002: feed(cve("CVE-2021-0001", "apache:http_server", versionStartIncluding="2.4.0", versionEndExcluding="2.4.50"),
                        cve("CVE-2021-0002", "microsoft:windows_server_2012", listed="r2"), cve("CVE-2021-0003", "x:gone", status="Rejected"),
                        cve("CVE-2021-0004", "", affected=[{"vendor": "Acme", "product": "Historian", "versions": [
                            {"version": "0", "lessThan": "7.2", "status": "affected"}, {"version": "8", "status": "unaffected"}]}])),
             2017: feed({"cve": {**cve("CVE-2017-0144", "x")["cve"], "configurations": [{"operator": "AND", "nodes": [
                 {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:microsoft:server_message_block:1.0:*:*:*:*:*:*:*"}]},
                 {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows_7:-:sp1:*:*:*:*:*:*"},
                               {"vulnerable": False, "criteria": "cpe:2.3:o:other:system:-:*:*:*:*:*:*:*"}]}]}]}}),
             "modified": feed(cve("CVE-2021-0001", "apache:http_server", versionStartIncluding="2.4.0", versionEndExcluding="2.4.40"),
                              cve("CVE-2026-0009", "apache:http_server", listed="2.4.60"))}

    def refresh(self, feeds):
        used = []

        def get(name):
            used.append(name)
            return feeds.get(name) or feed()
        with mock.patch.dict(up.CATALOGS, {"nvd": ("nvd.sqlite", up.get_nvd, 1, "t")}, clear=True), mock.patch.object(up, "nvd_feed", get), \
                contextlib.redirect_stdout(io.StringIO()):
            return up.refresh(self.live, up.CATALOGS), used

    def verdict(self, vendor, product, version):
        database = nvd.sqlite3.connect(self.live / "nvd.sqlite")
        with contextlib.closing(database):
            return {r["id"]: r["verdict"] for r in nvd_lookup.lookup(database, vendor, product, version)[0].values()}

    def test_full_copy_then_changes_only(self):
        self.assertEqual((True, 2002), (lambda r: (r[0], r[1][0]))(self.refresh(self.FEEDS)))
        self.assertEqual({"CVE-2021-0001": "affected"}, self.verdict("apache", "http server", "2.4.49"))
        self.assertEqual({"CVE-2021-0001": "not_listed"}, self.verdict("apache", "http server", "2.4.50"))
        self.assertEqual({"CVE-2021-0001": "review"}, self.verdict("apache", "http server", ""))
        self.assertEqual({"CVE-2021-0002": "affected"}, self.verdict("microsoft", "windows server", "2012 R2"))
        self.assertEqual({"CVE-2021-0004": "affected"}, self.verdict("acme", "historian", "7.1"))
        self.assertEqual({}, self.verdict("x", "gone", "1"))
        self.assertEqual({"CVE-2017-0144": "affected"}, self.verdict("microsoft", "Windows 7", ""))
        self.assertEqual({"CVE-2017-0144": "review"}, self.verdict("microsoft", "Windows 7", "6.1"))
        self.assertEqual({}, self.verdict("other", "system", ""))
        self.assertEqual((True, ["modified"]), self.refresh(self.FEEDS))
        self.assertEqual({"CVE-2021-0001": "not_listed", "CVE-2026-0009": "not_listed"}, self.verdict("apache", "http server", "2.4.49"))

    def test_cut_off_feed_keeps_the_good_copy(self):
        self.assertTrue(self.refresh(self.FEEDS)[0])
        cut = gzip.compress(gzip.decompress(self.FEEDS["modified"])[:-3])
        self.assertFalse(self.refresh({"modified": cut})[0])
        self.assertEqual({"CVE-2021-0001": "affected"}, self.verdict("apache", "http server", "2.4.49"))
        self.assertEqual([], list(self.live.glob(".nvd*")))


class FirstStart(unittest.TestCase):
    def test_waits_for_the_skill_then_downloads_at_once(self):
        with tempfile.TemporaryDirectory() as folder:
            live = Path(folder) / "ot-assessment/data/live"
            waits = []

            def sleep(seconds):
                waits.append(seconds)
                if len(waits) == 1:
                    live.parent.mkdir(parents=True)
                else:
                    raise KeyboardInterrupt
            with mock.patch.object(sys, "argv", ["x", "--loop", "--output", str(live)]), mock.patch.object(up, "refresh") as refresh, \
                    mock.patch.object(up.time, "sleep", sleep), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
                up.main()
            self.assertEqual(([10, 3600], 1), (waits, refresh.call_count))


class Traffic(unittest.TestCase):
    def actions(self, to_server=True, **fields):
        row = {name: "" for name in traffic.FIELDS} | {k.replace("__", "."): v for k, v in fields.items()}
        return [a for _, a in traffic.commands(row, to_server)]

    def test_commands(self):
        self.assertEqual(["write registers"], self.actions(modbus__func_code="16"))
        self.assertEqual([], self.actions(False, modbus__func_code="16"))
        self.assertEqual([], self.actions(modbus__func_code="3"))
        self.assertEqual(["cold restart"], self.actions(dnp3__al__func="13"))
        self.assertEqual(["stop controller"], self.actions(s7comm__header__rosctr="1", s7comm__param__func="0x29"))
        # The same EtherNet/IP code writes a tag or closes a connection, depending on the object addressed.
        self.assertEqual(["read-modify-write tag"], self.actions(cip__service="0x0a\x1f0x4e", cip__class="0x02"))
        self.assertEqual([], self.actions(cip__service="0x4e", cip__class="0x06"))


if __name__ == "__main__":
    unittest.main()
