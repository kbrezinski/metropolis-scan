"""Offline tests for the catalogue updater and lookups."""
import contextlib
import datetime as dt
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
import catalogs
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
        entry = ("x", up.get_nuclei, 10, "t")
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


if __name__ == "__main__":
    unittest.main()
