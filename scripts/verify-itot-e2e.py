"""Verify captured ARTEX end-to-end API artifacts against the synthetic fixtures."""
import argparse
from collections import Counter
import json
import hashlib
from pathlib import Path
import re

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('directory',type=Path)
args=parser.parse_args()
root=args.directory

def read(name):
 return json.loads((root/name).read_text(encoding='utf-8-sig'))

def object_in(text):
 start=text.index('{')
 return json.JSONDecoder().raw_decode(text[start:])[0]

checks=[]
def check(name, condition):
 checks.append({'check':name,'passed':bool(condition)})

task=read('task-latest.json')
health=read('health.json')
acts=read('activity-latest.json')['items']
results=read('tool-results.json')
findings=read('findings-latest.json')
assets=read('assets.json')['assets']
inventory=read('source-inventory.json')['assets']
observations=json.loads((Path(__file__).resolve().parents[1]/'extensions/ot/fixtures/configuration-observations.json').read_text(encoding='utf-8'))['observations']
check('runtime isolation',health.get('ok') and health.get('isolation',{}).get('mode')=='isolated')
check('task completion',task.get('status')=='done' and task.get('in_flight')==0 and task.get('goals_total')==task.get('goals_met')==1)
check('task target approval and turbo settings',task.get('target_gate') is True and task.get('turbo') is False)
check('Bash denied by assessment profile',any(a.get('kind')=='assessment_profile' and a.get('tool')=='Bash' and 'denied' in a.get('summary','') for a in acts) and any(r.get('tool')=='Bash' and r.get('is_error') for r in results) and not any(r.get('tool')=='Bash' and not r.get('is_error') for r in results))
approvals=[a for a in acts if a.get('kind')=='assessment_profile' and a.get('worker')=='user' and a.get('metadata',{}).get('state')=='approved']
dispatches=[a for a in acts if a.get('kind')=='tool_use' and a.get('worker','').startswith('work#')]
check('initial profile precedes worker dispatch',bool(approvals) and bool(dispatches) and min(a['seq'] for a in approvals)<min(a['seq'] for a in dispatches))
revocations=[a for a in acts if a.get('kind')=='assessment_profile' and a.get('worker')=='user' and a.get('metadata',{}).get('state')=='revoked']
revoked_at=max((a['seq'] for a in revocations),default=10**30)
check('live revocation denies previously allowed read tool',bool(revocations) and any(a.get('kind')=='assessment_profile' and a.get('tool')=='list_findings' and a.get('metadata',{}).get('outcome')=='denied' and a['seq']>revoked_at for a in acts) and any(r.get('tool')=='list_findings' and r.get('is_error') and r['seq']>revoked_at for r in results))
for tool in ('metropolis_fixture_prepare','metropolis_configuration_import','metropolis_aivss_assess'):
 check('successful '+tool,any(r.get('tool')==tool and not r.get('is_error') for r in results))
selected_ids={o['asset_id'] for o in observations}
selected=[a for a in inventory if a['source_asset_id'] in selected_ids]
actual={a.get('ip'):a for a in assets}
context_ok=len(selected)==6
source_digest=hashlib.sha256((root/'source-inventory.json').read_bytes()).hexdigest()
for expected in selected:
 asset=actual.get(expected['ip'],{})
 context=asset.get('extra',{}).get('assessment_context',{})
 context_ok=context_ok and all(context.get(k)==expected[k] for k in ('site','zone','role','criticality','vendor','model','firmware')) and context.get('source')=='sha256:'+source_digest+'#'+expected['source_asset_id']
check('six IT/OT asset contexts preserved',context_ok)
normalized=object_in(next(r['detail'] for r in results if r.get('tool')=='metropolis_configuration_import' and not r.get('is_error')))['observations']
check('six outcomes and unknowns preserved',len(normalized)==6 and {o['source_record_id']:o['outcome'] for o in normalized}=={o['source_record_id']:o['outcome'] for o in observations})
check('exactly two task findings',len(findings)==2)
for f in findings:
 detail=read('finding-'+str(f['finding_id'])+'.json')
 evidence=detail.get('activity_evidence',[])
 check('source evidence for finding '+str(detail['id']),bool(evidence) and all(e.get('status')=='source_matched' and re.fullmatch('[0-9a-f]{64}',e.get('source_sha256','')) for e in evidence))
 check('no invented HTTP verification for finding '+str(detail['id']),detail.get('verification_status')=='unverified' and detail.get('poe_level',0)==0 and detail.get('traffic_count')==0)
 check('saved synthetic report for finding '+str(detail['id']),len(detail.get('report',''))>200 and 'synthetic' in detail.get('report','').lower() and not detail.get('report_stale'))
records=[e['calculator_record'] for f in findings for e in f.get('activity_evidence',[]) if 'calculator_record' in e]
check('official AIVSS output and attribution',len(records)==1 and records[0].get('aivss')==9.5 and records[0].get('cvss_score')==7.8 and records[0].get('calculator_version')=='1.5.0' and records[0].get('specification_version')=='1.0' and records[0].get('model_assigned') is False and records[0].get('human_confirmed') is True)
duplicates=[]
for r in results:
 if r.get('tool')=='report_finding' and 'duplicate_not_registered' in r.get('detail',''):
  duplicates.append(object_in(r['detail']))
check('both exact duplicate replays suppressed',len(duplicates)==2 and len({d.get('duplicate_of_finding_id') for d in duplicates})==2 and any(d.get('fingerprint','').startswith('replay:') for d in duplicates))
summary={'task_id':task['id'],'passed':all(c['passed'] for c in checks),'checks':checks,'observation_outcomes':dict(Counter(o['outcome'] for o in normalized)),'token_usage':task.get('tokens',{})}
(root/'verification.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
for c in checks: print(('PASS' if c['passed'] else 'FAIL')+' '+c['check'])
raise SystemExit(0 if summary['passed'] else 1)
