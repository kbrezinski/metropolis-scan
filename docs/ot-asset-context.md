# IT/OT asset context integration

ARTEX's existing POST /api/assets and insert_assets agent tool accept optional assessment_context on IP assets. The existing asset ID, scope/ownership handling and transaction remain in use. Context is returned through the existing extra.assessment_context field. No database migration is required.

```json
{
  "task_id": 123,
  "assets": [{
    "type": "ip",
    "ip": "192.0.2.216",
    "assessment_context": {
      "site": "plant-a",
      "zone": "control",
      "role": "plc",
      "vendor": "observed-vendor",
      "model": "observed-model",
      "firmware": "unknown",
      "criticality": "high",
      "support_status": "unknown",
      "source": "inventory-export#controller-1",
      "observed_at": "2026-12-22T10:00:00Z"
    }
  }]
}
```

The supplied address is documentation-only. Use a real approved task ID and target scope for any actual engagement. Context carries descriptive observations and establishes no execution permission.

## Snapshot behavior

Source and a timezone-qualified collection timestamp are required when context is supplied. Context is a complete snapshot. A newer snapshot replaces the earlier context, so omitted context fields are cleared within that snapshot. An omitted context on a later ordinary IP upsert preserves the current context for the same owner. Older snapshots cannot replace newer ones. Existing owner-change handling clears previous-owner context. Existing unrelated extra fields remain preserved for same-owner writes. Collection order is compared in milliseconds, with last arrival winning within the same millisecond.

Criticality accepts unknown, low, medium, high or critical. Support status accepts unknown, supported or unsupported. Empty optional values remain unspecified. Text fields have a 512-byte limit and reject NUL. Dates normalize to UTC. This does not provide arbitrary secret detection or source-artifact authentication.

## Inventory adapter

From extensions/ot:

```powershell
python normalize_configuration.py --input fixtures/inventory.json --profile engagement-profile.example.json --format artex-assets --observed-at 2026-12-22T10:00:00Z
```

Output is an asset batch for the existing ARTEX input. Attach the approved task_id when calling the asset API. It rejects unknown/out-of-profile inventory IDs and duplicate addresses before emitting output. Scope checks here supplement ARTEX's authoritative execution and asset controls. The draft fixture profile grants no live assessment permission.

## Implementation

- db/asset_assessment_context.go validates and serializes context.
- db/assets.go persists it through UpsertIP and existing transaction/ownership logic.
- server/assets.go accepts context in the existing asset endpoint.
- agent/tools_insert.go advertises and forwards it in the existing agent tool.
- db/asset_assessment_context_test.go covers legacy calls, validation, UTC normalization and a PostgreSQL-backed stale-snapshot regression.
- extensions/ot tests cover conversion to the existing IP asset model.

Typed non-HTTP finding artifacts, AIVSS persistence, profile execution enforcement and live connectors remain subsequent increments. This increment implements descriptive asset context and a compatible offline inventory input path.

Validation results: [single local test index](../work/test-results/README.md).
