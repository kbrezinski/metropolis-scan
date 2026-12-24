"""Offline adapter for the proposed Metropolis observation contract.

Validates a normalized export and produces JSON on stdout. It does not collect
from a network, enforce ARTEX permissions, or write to the ARTEX database.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

OUTCOMES = {'pass', 'fail', 'inconclusive', 'blocked', 'untested'}
SENSITIVE_KEYS = {'password', 'passwd', 'secret', 'token', 'api_key', 'authorization', 'cookie'}


def reject_sensitive_values(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key.lower() in SENSITIVE_KEYS:
                raise ValueError('Sensitive field requires redaction before import')
            reject_sensitive_values(child)
    elif isinstance(value, list):
        for child in value:
            reject_sensitive_values(child)


def required_text(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{key} must be a nonempty string')
    return value


def normalize(document, inventory, profile, source_digest, ingested_at):
    """Validate the whole batch before returning any observations."""
    asset_ids = {required_text(asset, 'source_asset_id') for asset in inventory['assets']}
    allowed_assets = set(profile['scope']['asset_ids'])
    version = profile.get('version')
    if type(version) is not int or version < 1:
        raise ValueError('profile version must be a positive integer')
    engagement_id = required_text(profile, 'engagement_id')
    profile_id = required_text(profile, 'profile_id')
    records = document.get('observations')
    if not isinstance(records, list):
        raise ValueError('observations must be a list')
    normalized = []
    seen = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError('each observation must be an object')
        reject_sensitive_values(record)
        for key in ('source_record_id', 'asset_id', 'check_id', 'observed_at'):
            required_text(record, key)
        observed = datetime.fromisoformat(record['observed_at'].replace('Z', '+00:00'))
        if observed.tzinfo is None:
            raise ValueError('observed_at requires a timezone')
        if record['asset_id'] not in asset_ids or record['asset_id'] not in allowed_assets:
            raise ValueError('asset is unknown or outside profile scope')
        if record.get('outcome') not in OUTCOMES:
            raise ValueError('unsupported assessment outcome')
        if not isinstance(record.get('value'), dict):
            raise ValueError('value must be an object')
        record_id = record['source_record_id']
        canonical = json.dumps(record, sort_keys=True)
        if record_id in seen:
            if seen[record_id] != canonical:
                raise ValueError('conflicting duplicate source_record_id')
            continue
        seen[record_id] = canonical
        normalized.append({
            'schema_version': 'metropolis.observation/0.1',
            'engagement_id': engagement_id,
            'profile_id': profile_id,
            'profile_version': version,
            'source_sha256': source_digest,
            'ingested_at': ingested_at,
            **{key: record[key] for key in (
                'source_record_id', 'asset_id', 'check_id', 'observed_at', 'outcome', 'value')},
        })
    return normalized


def asset_payload(inventory, profile, observed_at, source_reference):
    """Build input for ARTEX's existing POST /api/assets or insert_assets tool."""
    import ipaddress
    observed = datetime.fromisoformat(observed_at.replace('Z', '+00:00'))
    if observed.tzinfo is None:
        raise ValueError('observed_at requires a timezone')
    allowed = set(profile['scope']['asset_ids'])
    results = []
    addresses = set()
    for asset in inventory['assets']:
        asset_id = required_text(asset, 'source_asset_id')
        if asset_id not in allowed:
            raise ValueError('inventory asset is outside profile scope')
        address = str(ipaddress.ip_address(required_text(asset, 'ip')))
        if address in addresses:
            raise ValueError('duplicate IP requires reconciliation before import')
        addresses.add(address)
        reject_sensitive_values(asset)
        context = {key: asset[key] for key in (
            'site', 'zone', 'role', 'vendor', 'model', 'firmware', 'criticality', 'support_status'
        ) if key in asset}
        context.update(source=source_reference + '#' + asset_id, observed_at=observed_at)
        results.append({'type': 'ip', 'ip': address, 'assessment_context': context})
    return {'assets': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--inventory', type=Path)
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--format', choices=['observations', 'artex-assets'], default='observations')
    parser.add_argument('--observed-at', help='Required inventory collection timestamp for artex-assets')
    args = parser.parse_args()
    try:
        raw = args.input.read_bytes()
        if args.format == 'artex-assets':
            if not args.observed_at:
                raise ValueError('--observed-at is required for inventory export')
            result = asset_payload(
                json.loads(raw), json.loads(args.profile.read_text(encoding='utf-8')),
                args.observed_at, 'sha256:' + hashlib.sha256(raw).hexdigest(),
            )
            json.dump(result, sys.stdout, indent=2)
            sys.stdout.write('\n')
            return 0
        if args.inventory is None:
            raise ValueError('--inventory is required for observations')
        observations = normalize(
            json.loads(raw), json.loads(args.inventory.read_text(encoding='utf-8')),
            json.loads(args.profile.read_text(encoding='utf-8')),
            hashlib.sha256(raw).hexdigest(), datetime.now(timezone.utc).isoformat(),
        )
        json.dump({'observations': observations}, sys.stdout, indent=2)
        sys.stdout.write('\n')
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f'Import rejected: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
