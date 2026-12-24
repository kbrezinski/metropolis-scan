import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent

def test_adapter_preserves_reference_scores_and_vectors():
    result = subprocess.run([sys.executable, str(ROOT/'assess.py'), 'assess', str(ROOT/'reference/examples/asi06-example.json')], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    marker, body = result.stdout.split('\n', 1)
    summary = json.loads(marker.removeprefix('METROPOLIS_AIVSS '))
    report = json.loads(body)
    assert summary['aivss'] == report['scores']['aivss'] == 9.5
    assert summary['cvss_score'] == report['cvss']['cvss_score'] == 7.8
    assert summary['cvss_vector'] == report['cvss']['vector']
    assert summary['human_confirmed'] == report['provenance']['human_confirmed']
    assert len(marker.encode()) <= 4096

def test_adapter_rejects_invalid_input_without_summary(tmp_path):
    path = tmp_path/'bad.json'
    path.write_text('{}')
    result = subprocess.run([sys.executable, str(ROOT/'assess.py'), 'assess', str(path)], capture_output=True, text=True)
    assert result.returncode != 0
    assert 'METROPOLIS_AIVSS' not in result.stdout

