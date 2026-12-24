# Metropolis Scan — ARTEX reuse and integration design

## Recommendation

Use ARTEX as the candidate core for the internal consulting tool. Reuse its existing application, planner/worker workflow, model profiles, activity history, scheduler, asset records, findings and retest lifecycle. Extend demonstrated gaps and integrate established domain tools. Final deployment acceptance depends on isolated runtime validation.

## Review basis

Inspected the existing clean checkout at C:/Programming/metropolis-scan/_References/ARTEX. Local HEAD and remote HEAD both resolved to 1a42d611f2415dbcf42896abe0bd2aab6a1568f2. No repository code was changed. Git reported permissions warnings when reading the user's global ignore file. The status output showed no tracked changes.

This milestone is source inspection and integration design. No assessment tools were launched and no targets were scanned. Go and Docker were unavailable through command discovery, so no compilation, upstream tests, or runtime isolation checks were completed.

## Reuse matrix

| Responsibility | Source evidence at reviewed revision | Decision |
|---|---|---|
| Planner and workers | agent/finding_recorder.go injects a shared recorder into Planner, Worker, MainAgent and ToolSet. README describes planner/worker graph workflow. | Reuse framework. Full dispatch path still needs inspection and runtime validation. |
| Activity history | db/exploration.go Activity records worker, kind, tool, tool-use ID, errors, summary, detail, metadata, timestamp and token usage. | Extend existing activity model with engagement/profile versions and explicit authorization/evidence correlation. |
| Model selection | db/config.go LLMProfile holds endpoint, model, proxy, provider policy options, rate limits and failover settings. | Reuse profiles. Trace every outbound provider path before adding disclosure enforcement. |
| Asset inventory | db/assets.go Asset includes company/task associations, IP/service/application fields, extensible Extra metadata and last-seen. | Reuse IDs and associations. Define OT/identity/endpoint attributes and reconciliation rules. Verify asset-type validation before adding new types. |
| Scheduling | server/scheduler.go implements interval and event triggers, queue dispatch, persisted watermarks and concurrency reconciliation. Triggers attach to custom agents. | Reuse scheduler. Add configuration/telemetry-change events and coverage freshness where absent. Verify recovery semantics through existing tests. |
| Finding storage | db/schema.sql findings links tasks, graph nodes and assets with summary, evidence, severity and status. | Extend structured metadata for operational risk and applicable scoring. Preserve existing callers. |
| Evidence recording | agent/finding_recorder.go exposes FindingRecorder, duplicate traffic binding and task-owned capture checks. | Preserve atomic host-owned recording and extend artifact types. |
| Verification | server/finding_verification.go verifies bound response-body evidence with quote and proof-level conditions. | Keep HTTP verifier. Add typed verifiers for configuration records, scanner results, logs and packet/session observations. |
| Retests | db/finding_retests.go and db/schema.sql store independent retests, original snapshots, status, verdict and timestamps. | Reuse lifecycle. Add check-specific verification without changing historical results. |
| Worker isolation and scope | docs/SANDBOX.md and docker-compose.yml describe isolated workers, runner and egress. | Reuse candidates. Enforce approved profiles through existing paths after tracing and runtime checks. |
| AIVSS | Targeted search of db, evidence and llmrec returned no AIVSS references. | Candidate gap, not proof of repository-wide absence. Complete whole-repository assessment and reuse the official calculator if compatible. |

## Concrete integration design

### Engagement profiles

Represent an engagement with existing company/task records and an immutable approved profile reference. Profile additions cover target scope, permitted check classes, privileges, windows, traffic/concurrency budgets, expiry, stop conditions and allowed model providers. Trace the existing scope/interception/egress mechanisms and connect those controls to the same approved version. Every execution record must identify the profile and decision used. Revocation must reach active and queued work.

### Evidence extensions

Keep the existing recording service and traffic bindings. Introduce a typed evidence contract for HTTP exchanges, configuration snapshots, structured scanner observations, endpoint events, network sessions and analyst observations. Each record carries asset/task/check IDs, source and collection method, collector version, collection and ingestion times, artifact digest/reference, classification, truncation state and validation status.

Keep existing HTTP verification intact. Dispatch additional evidence types to appropriate validators. An authentic record supports only the specific observation it contains. Missing data produces inconclusive or untested coverage. Preserve the original artifact separately from normalized facts and generated prose.

### Domain integrations

Start with directory/Windows and Linux configuration evidence, firewall exports, Zeek/Malcolm metadata and an established scanner's structured output. Reuse existing execution or ingestion interfaces after confirming their authorization and data contracts. Add SIEM/EDR evidence so findings can assess observed defensive visibility. Prioritize read-oriented assessment connectors and keep remediation execution outside the agreed product scope.

Do not rebuild packet parsers, scanners or model-provider clients where suitable maintained implementations exist. Verify protocol coverage, versions, permissions and license compatibility for selected integrations.

### Scheduling and continuous evaluation

Adapt the existing custom-agent scheduler for bounded campaigns and permitted change-triggered checks. Reconcile duplicate events with stable source IDs and configuration digests. Preserve last-observed time, last-evaluated time and evidence freshness separately. Rate-limit changes and coalesce repeated updates. A failed connector must expose reduced coverage rather than a clean assessment result.

### AI and audit records

Reuse model profiles and request/activity telemetry. Add engagement-specific provider restrictions, outbound data classification and redaction. Failover must obey the same approved disclosure policy. Keep credentials as protected references and prevent secret values from entering prompts or exports.

Record agent/task lineage, approved profile, tool/version, redacted inputs, authorization result, timestamps, outputs and errors, evidence links and reviewer decisions. Retain concise decision summaries. Define retention, deletion, role access and tamper evidence before client deployment.

For applicable agentic vulnerabilities, retain assessed system versions, unchanged CVSS v4 vector/score, LC/CP/AP/RH/ES metrics, Effect Class, uplift, AIVSS, unknowns/ranges, evidence references, assessor/tool/version and reassessment date. Use the supplied AIVSS specification and official reference implementation for detailed conformance. Ordinary execution auditing remains necessary across all assessment types.

## Representative validation fixture

Assume three sites and 250 assets across Windows/AD, Linux, network devices, PLCs and SCADA. Include EtherNet/IP, Modbus TCP and selected OPC UA, partial EDR, a SIEM, firewalls and limited OT monitoring. These are planning assumptions, not measured client facts.

## Next implementation gates

1. Inspect remaining planner, permission, ingestion, provider and evidence paths at this revision. Produce callable interface and migration details.
2. Establish Go/Docker tooling and run relevant upstream tests in an isolated environment. Do not infer passing tests from the presence of test files.
3. Demonstrate existing ARTEX workflow against controlled fixtures before writing replacements.
4. Implement the smallest typed-evidence extension and one read-oriented connector. Verify historical HTTP findings still work.
5. Verify profile denial/revocation, cloud-data policy, redaction, restart recovery, duplicate handling and retest lineage.
6. Expand connectors and continuous evaluation, then validate representative scale and operator workflow.

## Sources

- ARTEX pinned repository https://github.com/BaaRai/ARTEX/tree/1a42d611f2415dbcf42896abe0bd2aab6a1568f2
- Malcolm overview https://malcolm.fyi/docs/
- OWASP AIVSS https://aivss.owasp.org/
- NIST OT guidance https://csrc.nist.gov/pubs/sp/800/82/r3/final

## Remaining uncertainties

This is a focused source review. Detailed connector APIs, full policy enforcement, tenant isolation, all provider paths, scoring conformance and production OT behavior remain unverified. No production-readiness claim is made. Exact maintenance and license obligations require review for the chosen extension and internal deployment model.

