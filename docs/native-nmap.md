# Native Nmap in ARTEX

`nmap_scan` runs the distribution's stock Nmap binary through ARTEX's existing Docker runner. Native options and NSE are passed through; there is no scan-mode or NSE allowlist. The old convenience fields remain compatible. The original shell proxy scanner and XML importer are unchanged.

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

There are no forced `-n`, `-Pn`, scan types, retry counts, service intensities or packet-rate ceilings. When no native XML output is requested, an XML destination is added for ARTEX's unchanged importer. Explicit `-oX`, `-oA`, normal/grepable output files and stdout are preserved. Help/version/interface/script-help output is returned as text. Resume is passed through without adding an XML option; its native files remain in the task workspace. The tool returns normal stdout/stderr and an XML artifact path when available. Use `ingest_scan_output` with `format=nmap-xml` for that artifact.

## Existing scope and approval controls

The ordinary ARTEX guard/target-approval path still applies. Assessment profiles are optional through the shared opt-in guard; no separate profile is required by this tool. Scope and block rules are refreshed before dispatch. Docker bridge gateways and ARTEX management/metadata networks remain protected.

A namespace-local nftables egress policy permits direct destinations in the approved task CIDRs and pinned domain addresses, with existing IP/CIDR denies taking precedence. Native target files and NSE-discovered targets cannot expand those permissions. A CIDR containing a protected/denied address does not authorize traffic to that address. Packet filtering covers IPv4/IPv6, raw Ethernet and loopback. ARP/NDP routing is allowed; Docker's loopback DNS relay is blocked because daemon-side forwarding could bypass task scope. Scripts requiring external DNS, proxies or other dependencies need those direct endpoints within approved scope. Hostnames under wildcard domain scopes should be supplied through `targets` for ARTEX to resolve/pin; arbitrary dynamic DNS through Docker is not an escape route.

After firewall setup, both the collector and Nmap run with only NET_RAW under the worker UID and no-new-privileges. NSE cannot regain NET_ADMIN or rewrite the network policy. Cancellation, task stop/delete, runner recovery and execution timeout retain the existing scanner cleanup behavior. No host firewall is changed. Scope/profile edits gate subsequent dispatches; cancel or stop a running scan for immediate termination.

## Remaining limits

- Docker bridge network/interface and task filesystem isolation remain; this is not access to arbitrary Windows/host NICs or host files. Kubernetes native execution is not implemented.
- Direct destinations must satisfy existing scope/deny policy. Layer-2 protocols that cannot be represented by the IP scope policy are not implicitly authorized; ARP/NDP needed for routing is handled explicitly. An approved remote relay's downstream behavior is not independently attested by a direct-destination firewall.
- Existing ARTEX execution budget: 600 seconds by default, up to the runner's one-hour ceiling. Memory, process and temporary-filesystem budgets match the existing worker.
- Existing output/response budgets apply: 1 MiB each for stdout, stderr and XML, plus the runner client's total response budget. Truncation is reported rather than importing a partial scan as complete. Native workspace output files remain available separately.
- Native arguments and serialized scope policy must fit the existing 120 KiB single-argument/environment budget. This is a Linux transport constraint, not an asset-count or CIDR-size policy.

## Local tests

The opt-in `TestDockerNativeNmap` suite creates three disposable dual-stack fixtures; two are approved and the third is outside scope. Tests cover connect/SYN/UDP, FIN/ACK, IPv6 SYN, discovery, bundled NSE `banner`, task-local NSE and argument files, native target/exclusion files, `-oA` outputs, informational output, direct scope/deny rejection, raw-frame confinement and cancellation/stop cleanup. A custom NSE script verifies permitted access, blocked access to the third host, blocked TCP/UDP use of Docker's DNS relay, and execution under UID 10001 with NET_RAW only.

Run with `ARTEX_SANDBOX_DOCKER_TEST=1`. File-based tests additionally need `ARTEX_NMAP_TEST_WORKSPACE` bind-mounted at the same absolute path in the test container and Docker host. Local test artifacts are under ignored `work/test-results/nmap-native-options/`. No client/physical OT network is scanned; OS fingerprints remain estimates. These tests do not prove every stock option or NSE script works against every target.
