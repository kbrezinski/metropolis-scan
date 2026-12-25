#!/usr/bin/env python3
"""Verify saved credential/recovery lab evidence without contacting targets."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    base = parser.parse_args().directory
    checks = []

    def load(name):
        return json.loads((base / name).read_text(encoding='utf-8-sig'))

    def check(name, passed):
        checks.append({'check': name, 'passed': bool(passed)})

    def protocol(name):
        detail = load(name)['detail']
        if '{' not in detail:
            return {}  # Early transport failures have no protocol JSON.
        return json.JSONDecoder().raw_decode(detail[detail.index('{'):])[0]

    original_id = load('source-task-12-before-backup.json')['id']
    resumed_id = load('restored-task-13-after-resume.json')['id']
    lab = load('lab.json')
    for prefix in ('restored', 'source-resumed'):
        results = [protocol(p.name) for p in base.glob(prefix + '-protocol-result-*.json')]
        for service in ('ssh', 'smb'):
            valid = [r for r in results if r.get('protocol') == service and r.get('authenticated') and lab['canary'] in r.get('output', '') and r['host'] == lab['ip']]
            check(prefix + ' actual ' + service + ' authentication/read', valid)
            if service == 'ssh':
                check(prefix + ' pinned SSH identity and command result', any(r.get('host_key_pinned') and r.get('exit_code') == 0 and 'labreader\n' in r.get('output', '') for r in valid))
            else:
                check(prefix + ' SMB share enumeration', any('canary.txt' in r.get('files', []) for r in valid))
    controls = [protocol(p.name) for p in base.glob('protocol-result-*.json')]
    check('SSH wrong password rejected', any(r.get('protocol') == 'ssh' and not r.get('authenticated') and r.get('error_type') == 'AuthenticationException' for r in controls))
    check('SMB wrong password rejected', any(r.get('protocol') == 'smb' and not r.get('authenticated') and r.get('smb_status') == 3221225581 for r in controls))
    check('encrypted database credential column', load('credential-storage-check.json')['credential_column_encrypted'])
    for name in ('task-credentials-masked.json', 'restored-task-12-masked-credentials.json', 'restored-task-13-masked-credentials.json'):
        rows = load(name)
        if isinstance(rows, dict):
            rows = [rows]
        check(name + ' API masks password', rows and all(r.get('password') == '__masked__' for r in rows))
    exposure = load('credential-exposure-checks.json')
    check('inherited plaintext agent/activity disclosure recorded', any(r['tool'] == 'list_task_credentials' and r['plaintext_disposable_password_present'] for r in exposure))
    check('wrong encryption key fails application startup', load('wrong-key-direct-result.json')['key_rejected'] and load('wrong-key-direct-result.json')['exit_status'] != 0)
    for name in ('source-task-12-before-backup.json', 'restored-task-13-after-resume.json', 'source-task-13-final.json'):
        task = load(name)
        check(name + ' completed with goals', task['status'] == 'done' and task['goals_met'] == task['goals_total'] > 0 and task['in_flight'] == 0)
    for name in ('restored-task-13-before-resume.json', 'source-task-13-after-restart.json'):
        check(name + ' preserved pause', load(name)['status'] == 'paused')
    for fid in (10, 11):
        check(f'finding {fid} report/status/proof metadata unchanged', load(f'source-finding-{fid}-before-backup.json') == load(f'restored-finding-{fid}.json'))
        check(f'finding {fid} original evidence bindings unchanged', load(f'source-finding-{fid}-bindings.json') == load(f'restored-finding-{fid}-bindings.json'))
        for binding in load(f'restored-finding-{fid}-bindings.json')['bindings']:
            for side, field in (('request', 'req_hash'), ('response', 'resp_hash')):
                content = (base / f'restored-blobs/{fid}-{binding["id"]}-{side}.bin').read_bytes()
                check(f'finding {fid} binding {binding["id"]} {side} digest', hashlib.sha256(content).hexdigest() == binding['snapshot'][field])
        check(f'finding {fid} retest history restored', len(load(f'restored-finding-{fid}-retests.json')['retests']) == 2)
    markers = (base / 'restored-markers.txt').read_text(encoding='utf-8-sig')
    check('data marker restored', 'METROPOLIS_RECOVERY_DATA_MARKER' in markers)
    check('skills marker restored', 'METROPOLIS_RECOVERY_SKILLS_MARKER' in markers)
    check('complete deployment has four archives', len(list((base / 'backups').glob('*.gz'))) == 4)
    for archive in load('backup-artifact-checks.json'):
        check(archive['path'] + ' retained archive integrity', archive['gzip_valid'] and hashlib.sha256((base / archive['path']).read_bytes()).hexdigest() == archive['sha256'])
    default_files = list((base / 'database-only-backup').glob('*.gz'))
    check('database-only default preserved', len(default_files) == 1 and default_files[0].name.startswith('artex-db-'))
    log = (base / 'worker-containment-final.log').read_text(encoding='utf-8-sig')
    check('worker containment regression passed', '--- PASS: TestDockerSandboxE2EContainment' in log and 'zero post-Kill egress' in log)
    for name in ('credential-egress-final.json', 'source-task-13-egress.json', 'restored-task-13-egress.json'):
        entries = load(name)['entries']
        allowed = [r for r in entries if r['decision'] == 'allow']
        check(name + ' allowed traffic confined to fixture', allowed and all(r.get('resolved_ip') == lab['ip'] for r in allowed))
    cleanup = load('cleanup.json')
    for name in ('fixture_removed', 'fixture_network_removed', 'clone_removed', 'original_services_healthy', 'temporary_tool_disabled', 'temporary_tool_unbound', 'markers_removed'):
        check(name, cleanup[name])
    result = {'passed': all(c['passed'] for c in checks), 'checks': checks, 'task_ids': [original_id, resumed_id], 'scope': 'Real Linux SSH/standalone SMB and local deployment recovery; AD/Kerberos and production OT untested; optional features excluded by operator'}
    (base / 'verification.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps({'passed': result['passed'], 'checks': len(checks), 'failed': [c['check'] for c in checks if not c['passed']]}))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
