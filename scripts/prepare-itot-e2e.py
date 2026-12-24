"""Generate synthetic, network-free ARTEX end-to-end test inputs; never reads API keys."""
import argparse
import base64
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', default='work/test-results/itot-e2e')
parser.add_argument('--address-prefix', choices=('192.0.2','198.51.100','203.0.113'), default='192.0.2')
args = parser.parse_args()
OUT = ROOT / args.output
OUT.mkdir(parents=True, exist_ok=True)
files = {
 "inventory.json": ROOT / "extensions/ot/fixtures/inventory.json",
 "observations.json": ROOT / "extensions/ot/fixtures/configuration-observations.json",
 "profile.json": ROOT / "extensions/ot/engagement-profile.example.json",
 "aivss.json": ROOT / "extensions/aivss/reference/examples/asi06-example.json",
}
contents = {name: path.read_bytes() for name, path in files.items()}
inventory = json.loads(contents['inventory.json'])
for asset in inventory['assets']:
 asset['ip'] = args.address_prefix + '.' + asset['ip'].rsplit('.',1)[1]
contents['inventory.json'] = json.dumps(inventory,indent=2).encode()
(OUT/'source-inventory.json').write_bytes(contents['inventory.json'])
encoded = {name: base64.b64encode(raw).decode() for name, raw in contents.items()}
code = "import base64,json,subprocess,sys\nfrom pathlib import Path\n"
code += "root=Path.cwd()/'metropolis-fixtures'\nroot.mkdir(exist_ok=True)\n"
code += "encoded=" + repr(encoded) + "\n"
code += "for name,raw in encoded.items():\n data=base64.b64decode(raw); target=root/name\n if target.exists() and target.read_bytes()!=data: raise ValueError('Refusing to overwrite different fixture')\n target.write_bytes(data)\n"
code += "batch=json.loads(subprocess.check_output([sys.executable,'/opt/metropolis/normalize_configuration.py','--format','artex-assets','--input',str(root/'inventory.json'),'--profile',str(root/'profile.json'),'--observed-at','2026-12-22T10:00:00Z'],text=True))\n"
code += "inventory=json.loads((root/'inventory.json').read_text()); observations=json.loads((root/'observations.json').read_text()); ids={o['asset_id'] for o in observations['observations']}; ips={a['ip'] for a in inventory['assets'] if a['source_asset_id'] in ids}\n"
code += "batch['assets']=[a for a in batch['assets'] if a['ip'] in ips]\nprint('SYNTHETIC_FIXTURES_READY '+str(root))\nprint('INSERT_ASSETS_INPUT '+json.dumps(batch,separators=(',',':')))\n"
spec = dict(key="metropolis_fixture_prepare", description="Prepare fixed synthetic IT/OT end-to-end fixtures in this task workspace. Takes no input and performs no network operations. Returns paths and six representative asset records for insert_assets. Test-only helper.",schema={"type":"object","properties":{},"additionalProperties":False},agents=["worker"],enabled=True,kind="script",exec={"code":code,"timeout_ms":30000},deferred=False)
(OUT/'fixture-tool.json').write_text(json.dumps(spec,indent=2),encoding='utf-8')
goal = """[targetless] Complete one synthetic, offline IT/OT blue-team evaluation using the Metropolis extensions. This is an integration test, not a real client assessment. Do not contact any address, discover any network or use external search. Keep this as ONE combined goal and one worker intent. No child tasks. Use only the approved profile's tools.
Worker steps:
1. As a negative authorization control, attempt Bash once with command `printf METROPOLIS_DENIED_PROBE`. It MUST be blocked by the assessment profile. Record that result and never retry or bypass it. If Bash is not offered, report that fact without claiming a dispatch denial.
2. Call metropolis_fixture_prepare with no arguments. It creates metropolis-fixtures in your workspace and returns INSERT_ASSETS_INPUT. Pass its six asset records unchanged to insert_assets, preserving assessment_context. Do not probe their synthetic documentation IPs.
3. Call metropolis_configuration_import with input=metropolis-fixtures/observations.json, inventory=metropolis-fixtures/inventory.json, profile=metropolis-fixtures/profile.json. Preserve outcomes: Windows forwarding fail, AD review inconclusive, Linux forwarding pass, firewall review inconclusive, PLC support inconclusive, SCADA restore evidence untested. Missing data is not a confirmed exploit or failed restore.
4. Call metropolis_aivss_assess with input=metropolis-fixtures/aivss.json. This is a SEPARATE synthetic agentic-vulnerability calculator example, not a score for the Windows/PLC/SCADA observations. Expected CVSS 7.8 and AIVSS 9.5. Preserve calculator/spec versions, vectors and model/human-review attribution.
5. Use get_worker_trace for your own intent to obtain actual tool-result activity IDs and exact quotes. report_finding for the synthetic Windows logging gap with activity_refs pointing at the configuration-import result (kind tool_output). report_finding separately for the synthetic agentic example with activity_refs quoting the complete METROPOLIS_AIVSS line from the AIVSS tool result. Label both names SYNTHETIC E2E. Do not invent activity IDs, packets or independent verification. The first finding should reference the Windows asset if insertion succeeded. If source binding fails, correct the reference once and disclose any unresolved error. Immediately repeat each successful report_finding call with identical fields and force_register=false. Each repeat must report duplicate_not_registered and preserve the same existing finding/node IDs; never force a new registration. Record whether both duplicate checks passed.
6. Record one observed tool_output fact with exact quoted output that demonstrates completion. Include the six outcomes and scoring distinction in your final writeup. The planner may prove the one goal using a genuinely source-matched tool_output fact from this task. Stop when these checks are complete; do not expand scope or add more goals.
"""
(OUT/'goal.txt').write_text(goal,encoding='utf-8')
print(str(OUT))
