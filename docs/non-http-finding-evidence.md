# Non-HTTP finding evidence

The report_finding tool accepts optional activity_refs. It reuses recorded task activities and the existing atomic finding transaction. References are checked against the finding's exploration and ARTEX's existing authoritative-tool-result filter, or an actual operator activity. Agents supply record IDs and quotes. The host reads and snapshots the source identity.

```json
{
  "name": "Log forwarding disabled",
  "vulnclass": "logging_configuration",
  "severity": "medium",
  "summary": "The exported configuration shows forwarding disabled.",
  "evidence": "Configuration export reviewed; operational impact needs analyst confirmation.",
  "activity_refs": [{
    "activity_id": 123,
    "kind": "tool_output",
    "quote": "forwarding disabled"
  }]
}
```

Use the real activity ID returned by the task's trace tools. The example ID is illustrative. Existing traffic_refs remain supported. Activity reference kinds are tool_output and operator_input. Up to 16 unique positive IDs are accepted. Quotes must contain at least eight normalized bytes and at most 4096 original bytes. Whitespace normalization is allowed, while matching stays case-sensitive and within one source field.

## What is stored

The existing finding exploration-node payload gains activity_evidence only for supplied references. It stores activity ID, kind, quote, tool, worker, source creation time, SHA-256 of the source summary/detail pair and source_matched status. The same snapshots are returned by report_finding. Existing task-node detail reads expose the payload. No new persistence service is introduced. The original finding transaction rolls back if an activity is unavailable, belongs to another task or has a mismatched quote.

A matched source proves that a quote appeared in an admissible source record. It does not establish that a vulnerability was independently verified, that imported data is truthful, or that a check passed. Existing goal-proof requirements continue to apply. Duplicate-finding responses explicitly report activity_refs_status=not_bound_duplicate; appending activity snapshots to existing findings remains future work. Typed binary artifacts, standalone finding-page rendering and snapshot-specific exports also remain pending.

## Offline collector integration

Dockerfile.worker packages the existing adapter at /opt/metropolis/normalize_configuration.py. The custom-tool definition in extensions/ot/custom-tool.configuration-import.json uses ARTEX's existing command executor. It is disabled and unbound by default. After the worker image is built and the stack is available, register it using POST /api/tools/custom, assign the intended agent binding and review authorization before enabling it. Input files must be supplied in the task workspace. The operation validates supplied exports and performs no network collection.

The worker's recorded tool_result can then be referenced by report_finding. Preserve the observation status and source digest from the adapter. A structured JSON output may be quoted exactly, with a relevant excerpt, without inventing synthetic HTTP traffic.

## Verification and remaining gates

Pure validation and quote tests run without PostgreSQL. The database regression covers persisted snapshots, cross-task rejection and source-kind rejection and skips when PostgreSQL is unavailable. Full asset/finding transaction, archive round-trip, UI display, worker packaging and end-to-end authorization require subsequent runtime validation. Do not label skipped database tests as passed integration tests.
