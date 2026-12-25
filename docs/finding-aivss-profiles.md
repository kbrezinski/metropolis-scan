# Finding evidence and AIVSS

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

## Activity reference limits

Quotes must be nonempty, contain no NUL and match the correct task-owned source; IDs are unique and positive. There is no added reference-count or quote-length ceiling. Existing request/transport constraints still apply, and validation runs only when the optional `activity_refs` field is used. Finding deduplication is ARTEX's own.

Migration 0050 created a `task_assessment_profiles` table for a removed feature. The table is unused; the file stays because ARTEX refuses to start when an applied migration is missing from the binary.

Validation results: [single local test index](../work/test-results/README.md).
