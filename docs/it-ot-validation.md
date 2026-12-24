# IT/OT integration validation

## Implemented in the main repository

- Optional asset assessment_context through ARTEX's existing API, agent tool and IP upsert.
- Offline inventory conversion into the existing ARTEX asset-batch format.
- Optional report_finding activity_refs for non-HTTP task-owned tool results and operator messages.
- Host-side provenance checks and matched-quote snapshots inside the existing finding transaction and exploration-node payload.
- Offline configuration adapter packaged in Dockerfile.worker with a disabled custom-tool definition.

## Test results

Full affected backend suites were run for db, agent, server, llmpolicy and llmrec. The JSON event stream recorded 3,121 passing test/subtest events and 1,398 skips. Seven tests failed. All seven failing test names reproduced against the untouched ARTEX reference at the same source revision.

- Four failures involve unavailable Windows symlink privileges.
- One involves the Windows Store python3 alias.
- One expects POSIX path separators.
- One expects local nmap availability.

These failures are unresolved baseline/platform limitations. They were not suppressed. PostgreSQL-dependent new persistence tests skip without a configured database.

Selected frontend authentication, model-provider, scope approval, coverage, egress-view and finding-report tests passed in the main repository. Nine offline adapter tests passed. Final focused integration checks were also run after preserving legacy payload behavior.

Detailed logs reside in ignored work/test-results. This document records the durable summary. The existing Windows evidence-store directory Sync failure from the earlier evidence-package run also remains unresolved.

## Remaining implementation work

Append activity evidence to existing duplicate findings with source validation and history. Add standalone finding-detail UI and export support for snapshots. Add typed uploaded artifacts beyond existing activity records. Integrate AIVSS scoring/persistence using the official implementation after reference verification. Extend approved-profile enforcement, model data-disclosure policy and continuous configuration triggers through the existing ARTEX controls. Complete live connector adapters and end-to-end tests against the local stack.

No live collection or client network assessment was performed. Container image build, PostgreSQL persistence, archive round-trip and runtime authorization checks remain pending Docker. Source-matched quotes are evidence provenance, with vulnerability validation remaining a separate assessment step.
