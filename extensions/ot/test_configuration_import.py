import copy
import hashlib
import json
import unittest
from pathlib import Path
from normalize_configuration import normalize, asset_payload

ROOT = Path(__file__).parent

class ImportRegressionTests(unittest.TestCase):
    def setUp(self):
        self.raw = (ROOT/'fixtures/configuration-observations.json').read_bytes()
        self.document = json.loads(self.raw)
        self.inventory = json.loads((ROOT/'fixtures/inventory.json').read_text())
        self.profile = json.loads((ROOT/'engagement-profile.example.json').read_text())

    def run_import(self):
        return normalize(self.document, self.inventory, self.profile,
                         hashlib.sha256(self.raw).hexdigest(), '2026-12-22T12:00:00Z')

    def test_fixture_provenance_and_uncertainty(self):
        rows = self.run_import()
        self.assertEqual(len(self.inventory['assets']), 250)
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[1]['outcome'], 'inconclusive')
        self.assertEqual(rows[-1]['outcome'], 'untested')
        self.assertEqual(rows[0]['source_sha256'], hashlib.sha256(self.raw).hexdigest())

    def test_identical_duplicates_are_coalesced(self):
        self.document['observations'].append(copy.deepcopy(self.document['observations'][0]))
        self.assertEqual(len(self.run_import()), 6)

    def test_conflicting_duplicate_is_rejected(self):
        duplicate = copy.deepcopy(self.document['observations'][0])
        duplicate['outcome'] = 'pass'
        self.document['observations'].append(duplicate)
        with self.assertRaises(ValueError): self.run_import()

    def test_scope_rejection(self):
        self.profile['scope']['asset_ids'] = []
        with self.assertRaises(ValueError): self.run_import()

    def test_nested_secret_rejection(self):
        self.document['observations'][0]['value']['nested'] = [{'password':'synthetic-secret'}]
        with self.assertRaises(ValueError): self.run_import()

    def test_timezone_required(self):
        self.document['observations'][0]['observed_at'] = '2026-12-22T10:00:00'
        with self.assertRaises(ValueError): self.run_import()

    def test_artex_assets_use_existing_ip_model(self):
        payload = asset_payload(self.inventory, self.profile, '2026-12-22T10:00:00Z', 'fixture')
        self.assertEqual(len(payload['assets']), 250)
        plc = payload['assets'][215]
        self.assertEqual(plc['type'], 'ip')
        self.assertEqual(plc['assessment_context']['role'], 'plc')
        self.assertEqual(plc['assessment_context']['source'], 'fixture#asset-216')

    def test_artex_assets_reject_duplicate_addresses(self):
        self.inventory['assets'][1]['ip'] = self.inventory['assets'][0]['ip']
        with self.assertRaises(ValueError):
            asset_payload(self.inventory, self.profile, '2026-12-22T10:00:00Z', 'fixture')

    def test_unknown_outcome_rejected(self):
        self.document['observations'][0]['outcome'] = 'clean'
        with self.assertRaises(ValueError): self.run_import()

if __name__ == '__main__': unittest.main()
