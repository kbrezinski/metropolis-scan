# Synthetic IT/OT end-to-end validation

The DeepSeek-backed ARTEX assessment **passed 20 independent checks**. Final task: [4](http://127.0.0.1:8787/function/tasks/detail/?id=4). Created at 2026-12-23T23:36:29Z; final state `done`, one goal met, no worker in flight. ARTEX remains the application and execution core. The test reuses existing custom tools, task execution, activity evidence, findings, Reporter triggers and report export.

## Scope and outputs

The test uses six representative records from the existing 250-asset synthetic inventory: Windows endpoint, AD/domain-controller role, Linux server, firewall, PLC and SCADA. Documentation addresses are 203.0.113.1, .151, .176, .196, .216 and .236. No client credentials, live controllers or client networks were used. DeepSeek `deepseek-flash` processed the synthetic assessment through ARTEX's OpenAI-compatible provider. The runtime reports `isolation.mode=isolated`; target approvals were on, Turbo off, and the task had a 600-second limit.

The approved profile was committed in the same transaction as task creation before launch. The worker's Bash negative control was denied. The final profile is revoked, and a subsequent task-chat `list_findings` call was denied as expected. The task's egress snapshot has no approved domains/CIDRs, no allow rules and zero recorded audit entries. This is a platform audit observation, not an independent packet-capture attestation.

| Synthetic check | Preserved outcome |
| --- | --- |
| Windows log forwarding | fail |
| AD privileged-membership review | inconclusive |
| Linux log forwarding | pass |
| Firewall configuration review | inconclusive |
| PLC support status | inconclusive |
| SCADA restore-test evidence | untested |

Final findings and reports:

- [Windows logging observation, finding 8](http://127.0.0.1:8787/function/findings/detail/?id=8&tab=report): Medium, recorded configuration observation, source-matched non-HTTP evidence.
- [Separate agentic calculator example, finding 9](http://127.0.0.1:8787/function/findings/detail/?id=9&tab=report): CVSS 7.8, AIVSS 9.5, official calculator 1.5.0 / specification 1.0. This score does not apply to the Windows/PLC/SCADA observations.

Both findings retain quotes, activity IDs, tool identity, timestamps and source digests. Asset context is checked independently against the fixture inventory and its exact byte digest. Both detailed reports were written by the existing Reporter agent and rendered in the console. They remain **unverified**, PoE 0, with zero bound HTTP traffic. The imported AIVSS fixture has `human_confirmed=true` and `model_assigned=false`; these are synthetic fixture attributes, not approval by the current operator or human verification of a real deployment.

Configuration import activity: 507. AIVSS activity: 515. The API artifact directory also contains the task report export, full finding reports, profile/audit events and the final verification summary.

## Changes made while testing

1. Added optional `assessment_profile` to task creation. The existing profile approval/version/audit implementation is shared through a transaction helper, so an invalid profile rolls back task creation and a valid one is present before engine launch. Existing callers without a profile retain their previous behavior.
2. Added a conservative exact-source replay fallback to existing finding deduplication when the HTTP asset/endpoint fingerprint is unavailable. It compares the same task, material finding text, canonical asset set and source activity references, using only source-matched stored evidence in the current task. This handles both unanchored AIVSS examples and asset-linked offline OT observations. Changed reports and `force_register=true` remain supported. This does not add fuzzy similarity matching or guarantee uniqueness against simultaneous concurrent submissions.
3. Added fixture preparation, API capture and independent artifact verification scripts under `scripts/`. They never read the DeepSeek API key.

Targeted Go regression checks passed against a separate PostgreSQL test database, including invalid-profile rollback, existing profile API/guard behavior, prior HTTP fingerprint behavior, exact replay, distinct findings, explicit overrides, and the asset-linked non-HTTP case. Earlier exploratory runs (tasks 2 and 3) are retained for audit; duplicate test records were triaged. Use task 4 for the final result.

The global model configuration was initially unavailable to the Reporter. Activating the already saved DeepSeek profile restored it, and the selection survived subsequent container recreations. Report generation used the Reporter's existing permissions. The global main-agent report-writing binding was not expanded.

## Final checks

| Check | Result |
| --- | --- |
| runtime isolation | PASS |
| task completion | PASS |
| task target approval and turbo settings | PASS |
| Bash denied by assessment profile | PASS |
| initial profile precedes worker dispatch | PASS |
| live revocation denies previously allowed read tool | PASS |
| successful metropolis_fixture_prepare | PASS |
| successful metropolis_configuration_import | PASS |
| successful metropolis_aivss_assess | PASS |
| six IT/OT asset contexts preserved | PASS |
| six outcomes and unknowns preserved | PASS |
| exactly two task findings | PASS |
| source evidence for finding 9 | PASS |
| no invented HTTP verification for finding 9 | PASS |
| saved synthetic report for finding 9 | PASS |
| source evidence for finding 8 | PASS |
| no invented HTTP verification for finding 8 | PASS |
| saved synthetic report for finding 8 | PASS |
| official AIVSS output and attribution | PASS |
| both exact duplicate replays suppressed | PASS |

## Reproduce artifact checks

```powershell
# Generate fixtures only; this does not launch an assessment or call an AI provider.
.local/aivss-env/Scripts/python.exe scripts/prepare-itot-e2e.py --output work/test-results/itot-e2e-verified --address-prefix 203.0.113

# Capture the existing run. Requires the ignored local administrator credential file
# and work/test-results/itot-e2e-verified/task-id.txt. No provider key is read.
./scripts/capture-itot-e2e.ps1 -Directory work/test-results/itot-e2e-verified -Detailed
.local/aivss-env/Scripts/python.exe scripts/verify-itot-e2e.py work/test-results/itot-e2e-verified
```

The final API request is retained locally as `work/test-results/itot-e2e-verified/task-request.json`. Starting a new run requires a fresh approved validity window, a usable provider, explicit tool bindings and fresh synthetic address allocation to avoid mixing test assets. The command above recaptures and verifies an existing run, not a new authorization.

## Limits and final state

This validates the synthetic workflow, not live PLC/SCADA collection, production OT safety or SANS/OWASP conformance. Source matching proves provenance and quoted content; it does not independently establish a model's conclusions. The profile currently enforces named tools and validity/state in the covered dispatch paths, not arbitrary shell semantics, every platform background action or cloud-data policy. Human review, vendor-specific read collectors, enforced client scope/data policies and lab testing remain necessary work before live OT assessments.

The report view still has a generic HTTP-oriented introductory sentence even for non-HTTP reports; the evidence/report bodies accurately identify the absence of traffic. The calculator example input is available in the repository/task workspace, but a first-class immutable input-artifact registry is not yet implemented. Model goal completion is not used as the sole acceptance criterion: the independent artifact checks above determine this result.

Both Metropolis extension tools and the fixture helper are now disabled and unbound after restoring the test configuration. The saved DeepSeek selection stays active. The completed profiles are revoked. The earlier user-created setup task remains paused. No temporary test database remains; the application database and ARTEX services remain running.

## Current rerun prerequisite

This is a historical synthetic validation record. Added profile enforcement on existing tools now defaults off. Explicitly set `ARTEX_ASSESSMENT_PROFILES=true` before rerunning its profile-denial checks, and `ARTEX_DEDUP_ACTIVITY_REPLAYS=true` before expecting added exact-replay suppression. Attaching a profile or supplying activity evidence alone no longer enables these restrictions.
