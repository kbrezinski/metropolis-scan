# Native Nmap in ARTEX

`nmap_scan` runs a stock Nmap binary, built from the signed upstream release, through ARTEX's existing Docker runner. Native options and NSE are passed through; there is no scan-mode or NSE allowlist. The old convenience fields remain compatible. The original shell proxy scanner is unchanged; the existing XML importer adds evidence-quality diagnostics.

## Setup

`nmap_scan` needs the `artex-nmap:local` image, a build-only Compose service. Build it on first install and rebuild it after updates:

```bash
docker compose --profile build-only build artex-nmap
```

## Use

```json
{
  "args": ["-sS", "-sV", "--script", "banner", "--script-timeout", "10s", "-p", "22,80,443"],
  "targets": ["192.168.10.0/24"],
  "timeout_seconds": 600
}
```

`args` excludes the executable and accepts native options, NSE expressions/arguments, discovery/timing flags and target syntax. Targets may be supplied directly in `args` (including ranges, `-iL` and exclusions), or in the optional `targets` field. Explicit IP/CIDR/hostname targets in that field are checked before dispatch. Hostnames supplied there are resolved and pinned through ARTEX's existing domain/IP policy. Approved scope CIDRs stay compact; Nmap performs its own target expansion.

The current task working directory is mounted under `/workspace`. File lookup follows stock Nmap semantics; use explicit `./` or `/workspace/...` paths for NSE argument files where Nmap searches its data directories. Bundled NSE and task-local `.nse` scripts work, along with `--script-args-file`, input/exclusion files and native output files. Nmap runs as ARTEX's worker UID with NET_RAW, not unrestricted root. NSE is executable code; scope enforcement does not establish that a selected script is operationally safe for production OT.

There are no forced `-n`, `-Pn`, scan types, retry counts, service intensities or packet-rate ceilings. When no native XML output is requested, an XML destination is added for ARTEX's existing importer. Explicit `-oX`, `-oA`, normal/grepable output files and stdout are preserved. Help/version/interface/script-help output is returned as text. Resume is passed through without adding an XML option; its native files remain in the task workspace. The tool returns normal stdout/stderr and an XML artifact path when available. Use `ingest_scan_output` with `format=nmap-xml` for that artifact.

## Existing scope and approval controls

The ordinary ARTEX guard/target-approval path still applies. Scope and block rules are refreshed before dispatch. Docker bridge gateways and ARTEX management/metadata networks remain protected.

A namespace-local nftables egress policy permits direct destinations in the approved task CIDRs and pinned domain addresses, with existing IP/CIDR denies taking precedence. Native target files and NSE-discovered targets cannot expand those permissions. A CIDR containing a protected/denied address does not authorize traffic to that address. Packet filtering covers IPv4/IPv6, raw Ethernet and loopback. ARP/NDP routing is allowed; Docker's loopback DNS relay is blocked because daemon-side forwarding could bypass task scope. Scripts requiring external DNS, proxies or other dependencies need those direct endpoints within approved scope. Hostnames under wildcard domain scopes should be supplied through `targets` for ARTEX to resolve/pin; arbitrary dynamic DNS through Docker is not an escape route.

After firewall setup, both the collector and Nmap run with only NET_RAW under the worker UID and no-new-privileges. NSE cannot regain NET_ADMIN or rewrite the network policy. Cancellation, task stop/delete, runner recovery and execution timeout retain the existing scanner cleanup behavior. No host firewall is changed. Scope/profile edits gate subsequent dispatches; cancel or stop a running scan for immediate termination.

## Remaining limits

- Docker bridge network/interface and task filesystem isolation remain; this is not access to arbitrary Windows/host NICs or host files. Kubernetes native execution is not implemented.
- Direct destinations must satisfy existing scope/deny policy. Layer-2 protocols that cannot be represented by the IP scope policy are not implicitly authorized; ARP/NDP needed for routing is handled explicitly. An approved remote relay's downstream behavior is not independently attested by a direct-destination firewall.
- Existing ARTEX execution budget: 600 seconds by default, up to the runner's one-hour ceiling. Memory, process and temporary-filesystem budgets match the existing worker.
- Existing output/response budgets apply: 1 MiB each for stdout, stderr and XML, plus the runner client's total response budget. Truncation is reported rather than importing a partial scan as complete. Native workspace output files remain available separately.
- Native arguments and serialized scope policy must fit the existing 120 KiB single-argument/environment budget. This is a Linux transport constraint, not an asset-count or CIDR-size policy.

## Scan evidence diagnostics

Native results and the existing XML importer now expose `scan_quality`: reported-up hosts, host-up reasons, reset-only candidates, hosts with port results, host timeouts, incomplete coverage and warnings. Host observations and scanner options remain available unchanged. Discovery-only summaries mark ports untested; timed-out summaries mark missing states unknown. User-set `-Pn` status is not discovery evidence. Normal execution timeouts return explicit status 124; a separate kill (137) is not automatically classified as a timeout. Timeout termination allows a five-second kill grace within the existing runner lifecycle budget.

When a scan times out, the tool still returns an error, but the XML Nmap had written is saved as an importable artifact with `partial: true` and `incomplete: true`. **Limits:** Nmap writes a host only when its whole host group finishes, so hosts in the unfinished group are missing and must be treated as unknown. If no group finished, nothing is saved. Smaller groups (`--max-hostgroup`) keep more on timeout, at the cost of slower scans. Partial XML over the existing 1 MiB output budget is not returned, and XML is not collected when Nmap has to be force-killed (137) or the scan is cancelled.

Reporting guidance for negative conclusions is part of the `scan_quality` warnings, so only tasks that produce or import Nmap results see it; ARTEX's planner and worker prompts are unchanged. Workers keep ARTEX's default tools. An earlier Metropolis build bound `list_facts` to workers; a one-time migration removes that binding and keeps any later operator choice. Operator edits to the `nmap_scan` and `report_finding` descriptions and schemas survive restarts; defaults are refreshed once per Metropolis schema version. Validation results and test instructions: [single local test index](../work/test-results/README.md).
