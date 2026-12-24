# Finding rendering, AIVSS and assessment profiles

## Finding views

Standalone finding detail and per-task finding views now receive activity_evidence through their existing DTOs. The shared FindingEvidenceView renders source kind, activity ID, recorded tool/worker, quote, timestamp, status and source digest. React escapes source text. Old findings omit the section. A non-HTTP snapshot remains a source match and is separate from the existing verification status.

GetFinding loads snapshots from the existing exploration-node payload; task views already read that payload. Snapshots for findings whose original nodes were removed are unavailable. Independent long-term storage/export remains future work.

## AIVSS integration

The official OWASP AIVSS calculator 1.5.0 is vendored under extensions/aivss/reference at revision a8abf77655eeb299db8e71fe5c48bb61629c463f. Original source, license, notices, schemas, examples and tests are retained. Scoring and semantic validation stay in the official implementation.

The extensions/aivss/assess.py adapter accepts `assess <input.json>`, validates the resulting report through OWASP, emits a compact METROPOLIS_AIVSS summary and prints the full report. The summary preserves unchanged CVSS, AIVSS score/range, Effect Class, provisional flags, vectors, version identifiers and human-confirmation status.

Example local command:

```powershell
.local/aivss-env/Scripts/python.exe extensions/aivss/assess.py assess extensions/aivss/reference/examples/asi06-example.json
```

The official example is synthetic and contains synthetic review identities. Real engagements require actual assessed-system, evidence and reviewer information.

The disabled custom-tool definition in extensions/aivss/custom-tool.json calls the adapter through ARTEX's existing worker. Dockerfile.worker copies the source and installs hash-locked runtime dependencies using the existing pip-install stage. Register it through the existing custom-tool API after rebuilding the worker and reviewing agent bindings.

A report_finding activity_ref can quote the complete compact summary line from a real metropolis_aivss_assess result. The host requires source ownership and quote matching. It recognizes and retains the calculator record for that named tool and the UI renders score, range and review status. The compact record is provenance from the configured tool, not an independent integrity attestation. The full official report remains in the recorded tool result and must be retained for detailed conformance review. No score triggers remediation.

## Profile API and enforcement

GET and PUT /api/tasks/{id}/assessment-profile use the existing authenticated API. A PUT records an operator approval or revocation, server-generated approval time, monotonically increasing version and activity history in one transaction. Migration 0050 adds the profile table.

Example body, with engagement-specific real dates and tool names:

```json
{
  "version": 1,
  "state": "approved",
  "allowed_tools": ["list_assets", "insert_assets", "report_finding", "record_fact", "metropolis_configuration_import", "metropolis_aivss_assess"],
  "valid_from": "2026-12-22T00:00:00Z",
  "expires_at": "2026-12-23T00:00:00Z"
}
```

Example dates and tool names are illustrative. List every tool needed by the specific workflow after checking actual registered names. Wildcards and duplicate names are rejected. To revoke, PUT a higher version with state revoked and the current profile's tool list and window.

ARTEX's existing guard reloads a configured task profile before each tool call and again after approval/advisor waits, ahead of execution. Deferred tools require both wrapper and actual tool names in the allowlist. A listed tool is permitted only within the finite time window and approved state. Real profile-store read failures block execution. Decisions record profile version, tool and outcome through the existing task activity emitter where present. Existing target scope, sandbox, approvals and mutation gates continue to apply.

Tasks without a profile retain legacy behavior. Database-free guards have no profile subsystem. Therefore operators must attach profiles to the tasks they intend to restrict. Profiles currently enforce exact tool names and time/state. They do not classify arbitrary shell commands by OT safety, inspect network packets, enforce cloud data disclosure, cancel an already running tool at expiry/revocation, or automatically propagate policy to spawned tasks. Use existing scope/sandbox and approve child tasks separately. Profile controls apply at the guard's next tool boundary.

## Verification

375 official non-browser AIVSS tests pass. Two adapter tests pass. Two server-rendering tests pass, including source-text escaping. TypeScript type checking passes. Focused Go profile, DTO and AIVSS provenance tests pass, along with legacy guard regressions after correcting database-free compatibility. PostgreSQL-backed persistence/approval tests are present and skip until the database is configured.

The broader backend run still has the previously documented Windows environment failures. Docker image build, database migration, persisted finding readback, runtime guard checks and full browser interaction remain unverified until the local stack runs.
# Update — validated finding, AIVSS and profile integration

The full affected backend run recorded 2,647 passing test/subtest events and 1,182 skips. Five server tests failed with the previously reproduced upstream Windows limitations: three symlink-privilege cases, Python alias lookup and POSIX path expectations. No profile-related failure remained after the compatibility correction. Focused regressions also passed after adding inner-tool authorization and the post-approval profile recheck.

Frontend validation passed 50 rendering, scope and report tests, including source escaping and legacy finding rendering, plus TypeScript checking. All 375 official non-browser AIVSS tests and both adapter tests passed.

Profile enforcement checks both ExecuteExtraTool and its actual dispatched tool using ARTEX's existing unwrap helper. It reloads the profile before discretionary checks and after approval/advisor waits, so a window expiry or revocation during a wait can block execution. Already running calls are not forcibly terminated. The guard policy covers agent tool calls; independent platform/background actions are not all subject to this new tool allowlist.

The custom tool and worker image still need Docker validation. Database migration, profile persistence, approved/revoked execution with a real database and finding-detail readback are covered by tests that currently skip without PostgreSQL. Full browser interaction has not been exercised against a running application.


## End-to-end validation update

The synthetic DeepSeek-backed run passed 20 independent checks, including live revocation, non-HTTP evidence, official AIVSS output, exact replay handling and existing Reporter writeback. See [validation results](itot-e2e-validation.md). Task creation now accepts an optional `assessment_profile` and commits it before dispatch. Existing task creation without a profile is unchanged.

## Current default-preservation update

Added restrictions on existing ARTEX calls are disabled by default. Set `ARTEX_ASSESSMENT_PROFILES=true` in the deployment environment and attach an approved task profile to enable exact-name/time/state enforcement for existing tools. Unset, false and other values do not enable it. Tasks without profiles retain upstream behavior even when the switch is enabled. An explicitly opted-in enforcement path still fails closed on profile-store errors and rechecks after approval waits. Native `nmap_scan` also uses the shared guard: it requires no profile, and profile restrictions apply only when explicitly enabled and attached.

Exact activity replay suppression now requires `ARTEX_DEDUP_ACTIVITY_REPLAYS=true`. Without it, activity-backed reports follow the original fingerprint/triage registration path; original HTTP fingerprinting is unchanged. `force_register` remains available. These switches are independent; adding activity evidence alone does not opt into replay suppression. Activity source validation apply only when using the new optional `activity_refs` field. Earlier synthetic replay tests ran before this switch was introduced; future replay-suppression tests explicitly enable it.

## Removal of arbitrary ceilings

Activity evidence has no added reference-count or quote-length ceiling. Quotes must be nonempty, contain no NUL, and match the correct task-owned source; IDs remain unique and positive. Existing request/transport constraints still apply. The old 16-reference and 8–4,096-byte bounds were removed from backend validation and the agent schema. Optional profiles likewise have no added tool-count or tool-name-length ceilings; explicit-name, approval and time-window semantics remain opt-in. Earlier records of numerical caps describe the previous implementation.

Profile updates now use the existing API asset/scope mutation request-body budget rather than a smaller profile-only body cap.
