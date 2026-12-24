# Metropolis IT/OT extension package

ARTEX remains the core. This package provides an offline adapter, synthetic fixtures, a proposed evidence contract, an engagement-profile example and code-specific implementation design. The main ARTEX asset API and insert_assets agent tool now accept assessment_context for IP assets. See ../../docs/ot-asset-context.md for the integrated contract. Database-backed asset-context and source-evidence checks now pass with the local PostgreSQL stack. The offline adapter also passes its nine tests in the Linux worker. Registration remains opt-in through ARTEX custom tools.

## Files and use

- normalize_configuration.py reads a normalized configuration export, inventory and draft profile and emits validated observations. It performs no network operations or database writes.
- observation.schema.json describes its output contract.
- fixtures/inventory.json contains 250 synthetic assets across three sites, using documentation addresses 192.0.2.0/24. Never use this as a real target list.
- fixtures/configuration-observations.json supplies Windows logging, AD review, Linux logging, firewall review, controller lifecycle and SCADA recovery evidence cases.
- engagement-profile.example.json is a draft. It has no approver, expiry or authorization to collect from any client.
- test_configuration_import.py checks batch rejection, scope, provenance, duplicates, uncertainty and timestamp handling.
- backend-test-results.jsonl captures upstream Go test outcomes, including skips.

Run with the task's Python executable, or another Python with standard-library support:

```powershell
python normalize_configuration.py --input fixtures/configuration-observations.json --inventory fixtures/inventory.json --profile engagement-profile.example.json
python -m unittest discover -p 'test_*.py' -v
```

The adapter accepts the documented normalized export format. Vendor-specific AD, firewall, scanner and OT formats require additional adapters. Sensitive-field rejection catches the explicitly listed field names recursively. It is not comprehensive secret detection and does not make arbitrary exports safe for cloud disclosure. Import validation is separate from execution authorization. A profile reference in an observation does not establish that an action was approved.

## ARTEX integration map

Reviewed baseline 1a42d611f2415dbcf42896abe0bd2aab6a1568f2.

| Existing code | Reuse | Specific addition |
|---|---|---|
| server/customtool.go buildCustomTool, runCommandTool and tool CRUD | Existing command/script/HTTP tools, agent binding and invocation | Register a read-oriented export adapter using validated input and bounded output. Trace all host hooks and script/HTTP paths before live use. |
| db/schema.sql tools | Tool definitions and schema | Seed or import an adapter definition using existing APIs. Avoid direct table modification. |
| agent/finding_recorder.go FindingRecorder | Host-owned recording injected into existing agents | Add a backward-compatible typed-artifact interface alongside existing traffic recording. |
| evidence/store.go prepare and Record | Ownership checks and atomic recorder flow | Resolve non-HTTP source artifacts through a typed registry with ownership and size limits. |
| db/finding_traffic.go TrafficEvidenceSnapshot, RecordFindingTx | Current HTTP snapshots and finding transaction | Add separate artifact/binding tables through existing migration conventions. Keep all existing traffic rows and contracts usable. |
| server/finding_verification.go | Existing HTTP verification | Dispatch configuration, scanner, session and event evidence to type-specific validators. |
| db/assets.go Asset.Extra | Existing asset IDs, associations and metadata | Establish validated site, zone, role, criticality, firmware and support-state fields and source reconciliation. |
| server/scheduler.go and db/schema.sql agent_triggers | Existing interval/event scheduling and queues | Add approved inventory/configuration change triggers, freshness and coalescing. |
| db/exploration.go Activity | Existing action history | Add engagement/profile version, check ID, authorization and artifact correlation metadata. |
| llmrec/llmrec.go and db/migrations/0001_llm_records.sql | Existing model request/response history | Enforce redaction, provider disclosure and retention on every path, including retries/fallback. |
| db/config.go and llmpolicy/policy.go | Existing model endpoint selection | Add engagement-specific provider/data permissions. Existing session/cache options do not establish those permissions. |
| db/finding_retests.go | Independent retest sessions and snapshots | Compare typed observations across fixes and preserve original findings. |

## Proposed persistence and compatibility

Add artifact records with ID, company/engagement/task ownership, media/type/schema version, immutable source reference, digest, collector/version, collection time, ingestion time, classification, length/truncation and retention state. Bind artifacts to findings with role, position and explanatory note. Keep raw evidence separate from normalized observations and derived conclusions.

Use an additive migration and an optional interface, preserving existing FindingRecorder callers. Historical HTTP findings must continue through their current verifier. New import batches validate completely before writing. Commit artifact metadata and bindings in the existing transaction coordination mechanism, with recoverable staging and reconciliation for filesystem writes. Deduplicate within source/engagement namespace, and retain conflicting revisions as explicit errors or versioned observations. The offline prototype currently deduplicates source_record_id within one batch only.

## Engagement-profile design

A deployable approved profile needs immutable version, approver/time, validity window, asset and zone scope, check allowlist, credentials/privileges, active/passive classification, OT vendor restrictions, concurrency/traffic/model budgets, stop conditions, model-provider/data rules and retention policy. Revalidate at tool dispatch and execution. Revocation must cancel queued work and safely stop running work. Continuous triggers inherit the same controls.

The supplied example enables offline import and review only. A real profile must list approved active checks per asset class and site. Recommendations and permitted retests are in scope. Operators apply remediation through their own change process.

## OWASP AIVSS traceability

Basis: supplied OWASP-AIVSS-v1.0.pdf, section 9.1 on page 54 and section 9.2 on page 55. AIVSS applies to agentic vulnerabilities. The broader operational event record is an engineering requirement across all checks.

| Requirement | Proposed storage and validation |
|---|---|
| finding_id, path_id, risk category, applicable CVE and agentic applicability evidence | Typed finding/path metadata with rationale and evidence bindings. Require applicable identifiers. |
| CVSS vector, unchanged score, nomenclature and exploitation-evidence rung | Versioned scoring record. Validate with a maintained reference implementation. |
| LC/CP/AP/RH/ES, Effect Class, uplift, AIVSS and ranges | Preserve categorical vector and official calculation outputs with specification/calculator version. |
| Unknowns, provisional flags, x_metrics and reassess_by | Explicit incomplete state with reassessment date and maximum/minimum ranges. Missing evidence must remain visible. |
| finding_aivss_max and deterministic tie-breaking | Roll up path results using the specified ordering. Add reference fixtures before deployment. |
| Assessor, tool/version, assessment time and assessed_system | Record agent/model/harness names and versions, runtime/deployment configuration and explicit unknowns. |
| Supporting metric evidence and structured RH evidence | Bind artifacts and retain required evidence fields. Model-internal traces may be unavailable; record limits and seek appropriate review. Never fabricate evidence. |
| Level 2 SSVC/BOD track and dated EPSS when used | Separate optional decision record, with source/version/date and applicability. Verify current authoritative rules before use. |
| Model-assigned scoring confirmation and lifecycle gates | Record model attribution and human review. Use conservative upper bounds where specification requires. |

No complete AIVSS conformance claim is made by this package. The official scoring implementation is reused in ../aivss, and its example passes in the Linux worker. See ../../docs/finding-aivss-profiles.md for the implemented evidence bindings and remaining lifecycle requirements. Avoid assigning fixed risk solely from a synthetic fixture's pass/fail label.

## Operational audit events

Proposed event types are profile_approved, task_dispatched, authorization_decided, tool_started, tool_completed, evidence_ingested, validation_completed, finding_changed, retest_completed and provider_request_decided. Each event carries event/time, engagement/task/agent lineage, profile version, relevant actor/tool/model versions, outcome/error and source links. Include redaction and truncation status and record updates as history. Full model payloads require data-policy and retention decisions.

Retention defaults are proposals: raw network captures 7 days, normalized telemetry 30 days, engagement findings/audit 365 days, with contractual overrides and legal holds. These are configurable starting assumptions, not a compliance rule. Deletion must cover primary stores, exports and backups according to their retention lifecycle. Client evidence should stay local unless its classification and provider are explicitly allowed.

## Remaining runtime gates

Complete ARTEX registration and recorder wiring after the typed-artifact design is reviewed against the full call path. Validate PostgreSQL migrations and historical data, sandbox/tool authorization, provider fallback, cancellation/recovery and source ownership. Windows evidence directory-sync testing remains unresolved. Container and full application validation depend on the host setup being completed separately.
