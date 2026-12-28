"""Offline tests for the advisory index builder and lookup."""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load("build", ROOT / "extensions/ot/build_advisory_index.py")
sys.path.insert(0, str(ROOT / "skills/ot-assessment/scripts"))
look = load("look", ROOT / "skills/ot-assessment/scripts/advisory_lookup.py")


class Compare(unittest.TestCase):
    def test_versions(self):
        for version, spec, expected in [
            ("33.011", "<=V34.012", True), ("35.1", "<=V34.012", False), ("4.5.0", "<V4.5", False),
            ("4.4.9", "<V4.5.0", True), ("8.1.10", ">=8.1.0|<=8.1.54", True), ("8.2", ">=8.1.0|<=8.1.54", False),
            ("3", "vers:intdot/<4.0", True), ("", "vers:all/*", True), ("1.0", "All versions", True),
            ("3.20", "vers:generic/<SV3.70", True), ("3.70", "<SV3.70", False),
            ("3.0", "V3.0", True), ("3.1", "3.0", False),
            # Anything ambiguous must go to a person, never to "not listed".
            ("", "<4", None), ("1.0", "", None), ("16", "<V18_Update_2", None), ("1.7", "<= SV1.70 IR22", True),
            ("1", "All_versions_in_default_configuration", None), ("B2", "<4", None), ("2.0", "1.0|2.0", None),
            ("5", ">=1|<2|>=4|<6", None), ("20", ">FW16_up_to_and_including_FW26", None),
        ]:
            with self.subTest(version=version, spec=spec):
                self.assertIs(look.compare(version, spec), expected)


class Lookup(unittest.TestCase):
    def setUp(self):
        document = {
            "document": {"title": "Test", "tracking": {"id": "ICSA-01-001-01", "status": "final", "current_release_date": "2026-01-02T00:00:00Z"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Rockwell Automation", "branches": [
                {"category": "product_name", "name": "ControlLogix 5580", "branches": [
                    {"category": "product_version_range", "name": "<=2.0", "product": {"product_id": "A", "name": "x"}},
                    {"category": "product_version", "name": "3.0", "product": {"product_id": "FIXED", "name": "x"}}]}]}]},
            "vulnerabilities": [{"cve": "CVE-2026-0001", "product_status": {"known_affected": ["A"], "fixed": ["FIXED"]},
                                 "scores": [{"cvss_v3": {"baseScore": 7.5, "version": "3.1"}}]}]}
        self.index = {"source": "s", "advisories": [build.convert(document)]}

    def verdict(self, *query):
        matches, known = look.lookup(self.index, *query)
        return (matches[0]["verdict"] if matches else None), known

    def test_verdicts(self):
        self.assertEqual(self.verdict("Allen-Bradley", "ControlLogix 5580", "1.5"), ("affected", True))
        # The fixed version is not an affected product.
        self.assertEqual(self.verdict("Rockwell Automation", "ControlLogix", "3.0"), ("not_listed", True))
        self.assertEqual(self.verdict("Rockwell Automation", "ControlLogix", ""), ("review", True))
        self.assertEqual(self.verdict("Rockwell Automation", "ControlLogix 558", ""), (None, True))
        self.assertEqual(self.verdict("Nobody", "ControlLogix", ""), (None, False))

    def test_model_in_version_field(self):
        self.index["advisories"][0]["products"][0] = ["Schneider Electric", "Modicon M340 PLC", "BMXP342020"]
        self.assertEqual(self.verdict("Schneider Electric", "M340 BMXP342020", "3.20"), ("review", True))

    def test_shipped_index(self):
        index = look.catalogs.load("advisories")
        self.assertGreater(len(index["advisories"]), 4000)
        matches, _ = look.lookup(index, "Schneider Electric", "M340", "3.20")
        self.assertIn("affected", {m["verdict"] for m in matches})


class VersionWording(unittest.TestCase):
    def test_suffixes_and_joined_ranges(self):
        for version, spec, expected in [
                ("14", "All versions < V15 Update 6", True), ("15", "All versions < V15 Update 6", None), ("16", "All versions < V15 Update 6", False),
                ("22", "<=FW22", True), ("23", "<=FW22", False), ("1.4", "1.0<=1.5", True), ("1.6", "1.0<=1.5", False), ("0.9", "1.0<=1.5", False),
                ("3.1", ">=V3.0<V3.2", True), ("3.2", ">=V3.0<V3.2", False), ("2.1", ">=2.0&<=2.2", True), ("2.1", ">=2.0&<=2.2, if (X) enabled", None),
                ("4.6.1", "<4.6.1 (28)", None), ("4.5", "<4.6.1 (28)", True), ("4.7 SP1", "<4.6.1", False), ("5", "<v5.x", None), ("5", "<=5-3G", None)]:
            with self.subTest(version=version, spec=spec):
                self.assertIs(look.compare(version, spec), expected)


if __name__ == "__main__":
    unittest.main()
