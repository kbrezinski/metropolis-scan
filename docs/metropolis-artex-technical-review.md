# Metropolis Scan — progress and technical plan

Updated: 2026-12-25. ARTEX is the core, based on upstream revision `1a42d611f2415dbcf42896abe0bd2aab6a1568f2`. This document replaces the initial source-review plan.

| Document | Responsibility |
| --- | --- |
| [Public README](../README.md) | Currently implemented additions/changes and applicable limits. |
| [Test README](../work/test-results/README.md) | Test outcomes, restrictions, roadblocks and timestamped evidence. |
| This plan | Completed development, current work, priorities and deferred work. |

## Direction and current phase

| Item | Agreed direction / status |
| --- | --- |
| Product | Internal consulting tool for full IT/OT blue-team assessment; ARTEX remains the core. |
| Deployment | Local installation with selectable local/cloud AI; current end-to-end validation uses DeepSeek. |
| Operation | Autonomous within approved assessment scope/settings; scheduled and continuous evaluation are goals. Recommend changes and verify fixes; remediation execution is outside the agreed scope. |
| Current phase | **Initial authorized LAN assessment completed using existing ARTEX tools and DeepSeek.** Next: obtain identified OT targets or OT evidence before claiming OT coverage. Results and execution/reporting roadblocks are in the test README. That assessment needs no new features. The first [OT-specific additions](ot-assessment.md) are now built and tested on simulated equipment. |
| Foundation | ARTEX had no OT audit guidance; the [OT playbook](ot-assessment.md) fills that gap. No other functionality has been established as a prerequisite for the initial OT workflow. Use existing ARTEX against authorized targets/evidence; do not repeat baseline tests. Full product completeness and production OT compatibility are not established. |
| Capability preservation | Existing ARTEX behavior remains the default. Remaining limits are described in the linked capability documentation. |

## Existing ARTEX functionality — reuse

Source review confirms these paths. A missing named integration, absent configuration or untested deployment is not proof of a missing capability. No new code gap has been established for basic discovery, supplied-log analysis or access through existing tool interfaces.

| Capability | Existing implementation / decision |
| --- | --- |
| Read/search supplied logs | [Read, Grep, Glob, LS and Bash](../agent/filetools.go). Logs must be available in the permitted task workspace; reuse these tools. |
| Retrieve/process external data | [Command, Python-script and HTTP custom tools](../server/customtool.go). Configure existing interfaces for a concrete source before considering an adapter. |
| External tool integrations | [MCP assembly](../server/assembly.go). Reuse a suitable existing MCP server when available; do not create another connector framework. |
| External asset synchronization | [ScopeSentry sync](../server/sync_scopesentry.go) already imports assets through MCP into the company asset graph. |
| Scanning and structured scan import | [Existing scan readers](../agent/scan_ingest_tool.go): Nmap, Nuclei, httpx and ffuf. Supported formats are not a ceiling on what scripts/file tools can analyze. |
| Findings, assets, facts and reports | Existing tool/storage/Reporter/retest workflows; use them for observed IT/OT evidence. General log analysis is not a new Metropolis capability. |
| Credentials and model selection | [Task credentials](../agent/tools_creds.go) and existing provider profiles. Existing credential disclosure to agents/activity is documented in the test README. |
| Repeated work | [Existing scheduler](../server/scheduler.go) supplies interval/event triggers for custom agents. Source-specific collection state is a requirement to assess, not an assumed missing feature. |
| Scope, approvals and isolation | Preserve existing controls and tool bindings. Log access does not imply automatic visibility into all network traffic. |

File access, custom tools, MCP assembly, scheduling, credentials and ScopeSentry sync match the local ARTEX reference after line-ending normalization. Scan/import and asset tool paths have documented Metropolis modifications. This is source evidence for the listed capabilities, not a claim that every ARTEX feature has been audited or every source configured.

## Our additions and changes — completed implementation

Implemented does not mean production-validated. Detailed behavior and limits remain in the linked documents.

| Addition / change | Delivered capability | Remaining development gap |
| --- | --- | --- |
| [Native Nmap execution](native-nmap.md) | Stock options, NSE, raw/OS scans, CIDR and IPv6 through the existing runner/scope controls and XML importer. | Reuse as delivered; no OT-specific retest prerequisite or replacement scanner. |
| [Scan evidence quality](native-nmap.md#scan-evidence-diagnostics) | Discovery provenance, timeout/coverage diagnostics, and partial XML from timed-out native scans. Guidance is delivered only with Nmap results. | **Limits:** a timed-out scan keeps completed host groups only, within the existing 1 MiB output budget. Model conclusions still require evidence review. |
| [IT/OT asset context](ot-asset-context.md) | Site, zone, role, vendor/model, firmware, criticality and source/time on existing assets. | Use existing asset writes first; extend only for a specific unsupported requirement. |
| [Non-HTTP finding evidence](finding-aivss-profiles.md) | Task-owned activity quotes/digests and finding-page rendering. | Built-in non-HTTP proof verification is an optional future extension, not an assessment prerequisite; current source matching establishes provenance, not vulnerability validity. |
| [OT assessment](ot-assessment.md) | Playbook, protocol table, 20-area coverage report, "OT audit" template, gentle Modbus/DNP3/OPC UA checks, offline CISA advisory lookup, and weekly updates of five public catalogues and the Nuclei templates. | Not proven on real equipment. **Limits:** the no-write rule is an instruction, not a block; no controller end-of-life dates. |
| [Offline importer](../extensions/ot/README.md) | Normalized inventory/configuration observations through an adapter. | Dedicated normalizer accepts its documented format; existing ARTEX script/API/MCP paths remain available for other sources. |
| [Worker toolkit](../Dockerfile.worker) | Adds Nuclei with templates, httpx, subfinder, katana, dalfox, SQLmap and SSH/SMB Python libraries to isolated workers. | No OT-specific collector. |
| [Deployment backups](OPS.md#3-backup-and-restore) | Data archives cover named Docker volumes; new keys and skills archives. | Tool infrastructure recovery, not assessment of client backups. |
| [OWASP AIVSS integration](finding-aivss-profiles.md#aivss-integration) | Official calculator adapter, provenance and finding display. | Implemented; auditing workflow is goal 4 and the tool remains disabled. Not a demonstrated AI-agent vulnerability assessment. |

### Optional cleanup

| To do | Detail |
| --- | --- |
| Remove migration 0050 | Left over from the removed profiles feature; harmless and unused. Do this before updating to an ARTEX version that ships its own 0050: delete the file, drop the empty `task_assessment_profiles` table and its `schema_migrations` row, then rebuild. ARTEX will not start if only one side is removed. |

## Validation work — separate from development

Results and evidence are maintained only in the [test README](../work/test-results/README.md).

| Workstream | Progress | Remaining coverage |
| --- | --- | --- |
| Local stack, provider, scanning and scope | Completed for documented local/LAN and controlled-lab paths. | No all-tools or production OT claim. |
| Tool dispatch, HTTP findings/evidence/reports/retests | Completed for the controlled core workflow. | Broader tool/mode combinations remain untested. |
| Credentialed IT and deployment recovery | Completed for Linux SSH, standalone SMB and same-host restore/resume. | AD/Kerberos, native Windows/domain policy, off-host recovery and broader client authorization. |
| First OT-oriented LAN assessment | Completed on the authorized LAN using existing tools; see the test README. | OT identities and defensive telemetry remain unestablished. Treat execution/reporting issues as observed workflow roadblocks, not assumed missing assessment features. |
| Additional fixtures / baseline retests | Not planned for unchanged ARTEX functionality. | Only for a real change, defect or specifically required support claim. |
| Continuous operation | Partial lifecycle coverage; broader acceptance pending. | Scheduled runs, multi-worker behavior, stale/missing data and connector failure recovery. |

## Goals and to-do order

Ultimate goal: audit OT infrastructure. Where OT and IT overlap, use existing ARTEX functionality and fixtures unchanged; build only what is specific to OT and demonstrably absent. Before building any item, record what ARTEX already covers and the exact gap. Goal 1 has a first version; the others are not started.

| Order | To do | Reuse from ARTEX | Gap to fill | Done when |
| --- | --- | --- | --- | --- |
| 1 | **OT infrastructure auditing** — first version built | Scanning, scope/approvals, credentials, file/log analysis, evidence, findings and retests; stock Nmap scripts for S7, EtherNet/IP, BACnet, Fox, Omron and others; bundled Nuclei SCADA templates. | Built: [playbook, protocol table, coverage checklist, device checks, advisory lookup and template](ot-assessment.md). Remaining: checks for protocols marked "port only", and proof on real equipment. | An authorized real assessment is completed using the [steps below](#next-work--first-ot-assessment). |
| 2 | **Full audit report** | [Per-task report](../report/report.go) (summary, findings, coverage gaps), finding exports and Reporter write-ups. | The report is titled as a penetration test. It has no executive summary, IT/OT sections, scope/method/limitations section or cross-task view. | One report covers an engagement: scope, method, assets, findings, recommendations, constraints and untested areas. |
| 3 | **[Constraint and refusal visibility](#constraint-and-refusal-visibility)** | Stored task constraints and their Overview tab management, refusal detection, activity history and LLM records. | No single view of what limited the agent, who set each limit and what went unchecked. | Limits and refusals are visible per task with origin, source link and affected coverage. |
| 4 | **OWASP AIVSS 1.0 auditing** (AI-agent vulnerabilities; specification published 2026-12-22) | [AI application security skill](../skills/ai-app-security/SKILL.md) for testing; findings and evidence workflow. Already added by Metropolis: the [official calculator adapter](finding-aivss-profiles.md#aivss-integration) and finding display. | No workflow connects test evidence to AIVSS assessment inputs and scoring. Separate audit type from OT; needs an authorized AI agent to test. | A real tested finding is scored from its evidence, with human review status shown. |

### Later candidates

Not started and not needed for the current goals. None is in place today. Recheck the need, license and existing ARTEX paths before adding any.

| Candidate | Would add | Consider when |
| --- | --- | --- |
| [NVD](https://nvd.nist.gov) lookup | Vulnerabilities in ordinary IT software, which CISA ICS advisories mostly omit. | After the OT device checks are proven; needs careful version filtering. |
| Passive traffic analysis: [Zeek](https://github.com/zeek/zeek) with CISA's industrial protocol parsers, or tshark | Finds OT devices and communications from a supplied network capture, without sending traffic. | After the full audit report; first choice of this list. Test with a simulated capture. |
| [garak](https://github.com/NVIDIA/garak) or [promptfoo](https://github.com/promptfoo/promptfoo) (one, not both) | Bulk ready-made tests against AI systems; the existing AI security skill covers method only. | Goal 4, AIVSS auditing. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) or [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Finds passwords and keys in large configuration exports and backups. | Exports are too large for existing file search. |
| [Trivy](https://github.com/aquasecurity/trivy) or [OSV-Scanner](https://github.com/google/osv-scanner) | Matches software packages and containers to known vulnerabilities. | A client supplies package or container lists. |
| [OpenVAS](https://github.com/greenbone/openvas-scanner) | Broad IT vulnerability scanning. Large separate system; not for controllers. | A client requires it for IT systems. |

## Next work — first OT assessment

These steps are the real-assessment part of goal 1.

Use existing tools, task templates, skills, scope and approval controls. No new scanner, parser, connector, fixture or mandatory profile is a prerequisite for this assessment. New development requires a concrete gap, not an unconfigured integration or unavailable input.

| Order | Work | Completion criterion |
| --- | --- | --- |
| 1 | Obtain identified OT assets, inventory or existing OT logs/configuration evidence. The first LAN assessment is complete. | Establish which targets/evidence actually represent PLC/SCADA or OT infrastructure; reuse existing ARTEX tools. |
| 2 | Review observed execution/reporting roadblocks, then configure existing tasks/tools for the supplied OT inputs. | Account for interrupted scans, retry behavior and model classifications through existing controls/configuration first. No feature development or repeat baseline tests assumed. |
| 3 | Perform the authorized assessment. | Record observed services, communications/configuration evidence and supported findings; distinguish unknowns and unavailable coverage. |
| 4 | Review findings and recommendations through existing reporting/retest workflows. | Evidence-backed conclusions; verify fixes where authorized. Keep dated results in the test README, not this plan. |
| 5 | Only if blocked by a demonstrated capability gap, specify the smallest change. | Cite the requirement, existing source/configuration and actual shortfall before proposing code or fixtures. |

### Constraint and refusal visibility

**To do; not implemented.** Use the task 14 cases below to guide the new display, not to justify replacing existing ARTEX detection/logging. Historical outcomes and raw evidence remain in the [single test README](../work/test-results/README.md).

User need: ARTEX gave only a few refusal-related flags and no clear view of the constraints the agent was working under.

| Situation / example | What ARTEX currently shows | Gap to address in the dashboard |
| --- | --- | --- |
| Constraints the agent registered | The Overview tab lists allow/deny constraints for viewing and editing. The database and API record each one's origin; in task 14 all nine came from the `goals` agent, extracted from the task text. | The Overview tab does not show the origin. Show whether the operator or an agent added each constraint, so agent interpretations can be checked and corrected. |
| Limits outside the constraint list | Limits the planner writes into worker instructions are not registered as constraints. | Show these as review candidates beside the registered constraints. |
| Explicit provider refusal | [Stop-reason detection](../agent/providerstop.go) recognizes `refusal` / `content_filter`; [session summaries](../agent/terminalreason.go) can label an empty refusal turn. LLM Records lists OK/Error, not a dedicated refusal status. | Surface the provider signal by task/session even when the API call is OK or the response contains text; link to the original response. |
| Refusal or narrowing written as ordinary text | Stored as model output. No general automatic classification of “I cannot” or skipped work. | Flag review candidates separately from explicit provider signals. Keywords alone must not establish a refusal; show context and reviewer disposition. |
| Planner-added UDP exclusions in task 14 | The planner instruction prohibited UDP version/content probes, then attributed omitted work broadly to operator constraints. The original goal did not explicitly ban UDP version probing. | Compare the original instructions with planner/worker instructions. Identify the actor and affected check; distinguish model interpretation from an explicit user or assistant-harness restriction. |
| Assistant-selected ports, NSE and deadline | Run settings are recorded in task/tool inputs. They were not reduced ARTEX capabilities or provider policy. | Show who selected each restriction and its effect on coverage. Do not label assistant-selected settings as user requirements or inherited tool limits. |
| Timeout, zero-target command, path error or evidence-guard rejection | Existing tool/session activity records the event. A command may exit successfully while scanning zero targets; a guard can correctly reject unsupported evidence. | Separate runtime failure, invalid invocation and guard enforcement from provider refusal. Show whether the check ran, produced usable evidence or was recovered. |
| Expired certificate kept informational in task 14 | Certificate-validation failure was observed; the model retained it in facts/report text and registered no vulnerability finding. | Show observed issues and classification decisions alongside findings. Informational classification is not refusal, and an empty Findings page is not a clean assessment. |
| Raw LLM records start after the assessment began | Current recording state and retained responses are available; activity history covers different events. Neither proves that every historical call was recorded. | Show retained time ranges and complete/partial/unknown audit coverage. Missing records must remain unknown, not become “no refusals.” |
| Task goals complete with assessment gaps | Existing task completion indicates planner/goal completion, not exhaustive security coverage. | Link refusals, restrictions and failures to affected checks: completed, blocked, skipped, inconclusive or untested. Do not infer what omitted work would have found. |

Proposed smallest first step: show the existing origin beside each constraint. Then add a per-task toggle that expands a combined view of constraints, refusals and skipped checks. The toggle controls display only. It is separate from the existing settings that control whether constraints are sent to the planner and workers.

Minimum display: task/session/time, affected check or target, category and originating actor, explicit signal versus review candidate, source-record link, coverage impact, review disposition and recording coverage. Reuse [LLM records](../server/commands.go) and [activity capture](../agent/capture.go); determine whether any storage changes are needed only during implementation. Preserve execution behavior and defaults; this dashboard adds visibility, not new assessment restrictions.

### Targets and access needed

| Input | Needed to start? | Details |
| --- | --- | --- |
| OT targets / scope | Yes for live assessment | IPs/CIDRs, exclusions and site/zone; identify PLCs, SCADA/HMIs or engineering workstations where known. Prior LAN authorization remains recorded but does not identify which devices are OT targets. |
| Assessment objective and permitted actions | Yes | For example, exposure/service review, segmentation or logging review. State production/lab status, approved active actions, timing and operational stop contact/conditions. These are engagement settings, not added product restrictions. |
| Network reachability | For live tools | Route from the ARTEX execution environment to targets or approved management/log APIs; relevant VLAN/VPN/jump-host access if required. Supplied evidence can support an offline assessment instead. |
| Provider-data handling | Before sending client evidence | Whether the active DeepSeek provider may receive OT data/credentials, or an existing local-model option must be configured. Existing credentials may enter model context and saved tool activity. |
| Credentials | If required by selected checks | Authorized accounts/API tokens through ARTEX's credential/tool configuration, not chat. Credentials are not necessary for every discovery task. |
| Existing evidence / monitoring access | Optional; required for claims about observed communications/logging | Available inventory, diagrams, firewall/configuration exports, network/OT-monitor logs, or existing API/MCP access. Collect only what the assessment needs; do not assume passive traffic is visible from the ARTEX host. |

Source freshness, disclosure and collection failures are assessed through existing behavior/configuration first. No new assessment has been launched by updating this plan.

## Deferred and open items

| Item | Status |
| --- | --- |
| RFQ-specific delivery | Deferred by the user; not driving current implementation. |
| AI-agent vulnerability assessment | Now goal 4, last by user decision. Calculator examples do not establish access to a deployed agent or demonstrate its vulnerability. |
| Optional mobile, Ghidra, Kubernetes and multi-provider validation | Excluded from current validation by the user; existing features remain available. |
| Production OT deployment | Acceptance outstanding. No new production probes are authorized by this document. |
| Representative scale | Three sites / approximately 250 mixed IT/OT assets remains a planning assumption, not measured coverage. |
