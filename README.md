<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/metropolis-scan-dark.svg">
    <img src="docs/logo/metropolis-scan-light.svg" alt="Metropolis Scan" width="640">
  </picture>
</h1>

**IT/OT blue-team extensions to [ARTEX](https://github.com/BaaRai/ARTEX)**

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](INSTALL.md)

Metropolis Scan is a modified version of ARTEX, a self-hosted, LLM-driven
security testing platform. It adds an OT assessment playbook, industrial asset context, native Nmap scanning,
evidence for findings that have no HTTP traffic, and OWASP AIVSS scoring. Existing
ARTEX capabilities remain available.

> **Use it only on systems you own or are explicitly authorized to test.**
> It has not been validated on production OT networks, where active scanning can
> disrupt controllers.

[Quick start](#quick-start) · [Changes](#changes-to-artex) · [New capabilities](#new-capabilities) · [Project status](#project-status) · [Install guide](INSTALL.md) · [ARTEX README](README.ARTEX.md)

## Quick start

Requires Docker with Compose v2 and buildx, plus an Anthropic- or OpenAI-compatible
API key for exploration.

```bash
git clone https://github.com/kbrezinski/metropolis-scan.git
cd metropolis-scan
./install.sh            # press Enter at each question; on Windows use Git Bash
docker compose logs artex | grep "Setup token"
```

The first build takes a while. Vulnerability catalogues then download in the background and refresh weekly.
`./update.sh` updates an existing installation, including Nmap.

Open <http://localhost:8787> and enter the setup token. The [install guide](INSTALL.md)
covers Windows, other setups and troubleshooting; its clone commands fetch the
original ARTEX, so use the ones above for this version.

## Changes to ARTEX

| Change | Added capability | Limits |
| --- | --- | --- |
| [IT/OT asset context](docs/ot-asset-context.md) | Site, zone, role, vendor, firmware, criticality and provenance. | **Limits:** new `assessment_context` field only: 512 bytes per text value; source and timestamp required. |
| [Non-HTTP finding evidence](docs/finding-aivss-profiles.md) | Task-owned source quotes, digests and finding-page rendering. | **Limits:** new activity references only: each quote must match recorded activity from the same task. No quote-length or count limit. |
| [Scan evidence quality](docs/native-nmap.md#scan-evidence-diagnostics) | Discovery provenance, timeout/coverage diagnostics, evidence-aware summaries and [partial results from timed-out native scans](docs/native-nmap.md#scan-evidence-diagnostics); guidance on negative conclusions appears only with Nmap results. | **Limits:** after a timeout, only completed host groups are kept; hosts in the unfinished group are unknown. Partial XML over the existing 1 MiB output budget is not returned. |
| [Worker assessment toolkit](Dockerfile.worker) | Adds Nuclei with templates, httpx, subfinder, katana, dalfox, SQLmap and SSH/SMB Python libraries (Paramiko, Impacket) to the isolated worker. | None added. |
| [Deployment backups](docs/OPS.md#3-backup-and-restore) | `--with-data` also covers named Docker volumes; new `--with-keys` and `--with-skills` archives. | None added. |
| [AIVSS display](docs/finding-aivss-profiles.md) | Calculator scores and review information on findings; AI-agent assessment deferred. | None added. |

## New capabilities

| Addition | Capability | Limits |
| --- | --- | --- |
| [Native Nmap scanner](docs/native-nmap.md) | Native options, NSE, IPv4/IPv6, discovery, scan modes and task-local input/output files. | **Limits:** approved network scope, isolated Docker interfaces/filesystem, and existing runner execution/output and host-size budgets. |
| [OT assessment playbook](docs/ot-assessment.md) | Safe order of work, OT protocol table, 20-area coverage report mapped to NIST, IEC 62443, CIS, SANS and OWASP, and an "OT audit" task template. | **Limits:** the no-write rule is an instruction to the agent, not a technical block. |
| [OT device checks](docs/ot-assessment.md#device-checks) | Gentle Modbus, DNP3 and OPC UA identification for Nmap. | **Limits:** one Modbus unit ID per run; five default DNP3 addresses unless set; OPC UA endpoint lists up to 1 MiB. Tested on simulators only. |
| [OT advisory lookup](docs/ot-assessment.md#advisory-lookup) | Offline match of vendor, model and firmware to more than 4,000 CISA ICS advisories. | **Limits:** unclear versions are marked for review; manufacturers' own advisories are checked during the audit, not downloaded. |
| [IT vulnerability lookup](docs/ot-assessment.md#it-vulnerability-lookup) | Offline search of the national CVE database (NVD) by product and version, with known-exploited, public-exploit and EPSS flags. | **Limits:** cannot see installed patches; unclear versions are marked for review. |
| [Traffic recording analysis](docs/ot-assessment.md#traffic-recordings) | Devices, conversations and control commands from a supplied `.pcap`, without sending traffic. | **Limits:** reads recordings only, no live capture; Siemens S7-1200/1500 traffic is recognised but its commands are not decoded. |
| [Automatic catalogue updates](docs/ot-assessment.md#catalogues-and-automatic-updates) | Weekly refresh of Nuclei templates, CISA advisories, NVD, known exploited vulnerabilities, public-exploit lists, EPSS, end-of-life dates, MITRE ATT&CK for ICS and network-card makers; reports new Nmap releases. | **Limits:** needs outbound HTTPS; a download over 20% smaller than the last is rejected; no controller end-of-life dates; Nmap and the Nuclei program need `./update.sh`. |
| [Offline IT/OT importer](extensions/ot/README.md) | Imports normalized observations and inventory. | None added. |
| [OWASP AIVSS adapter](extensions/aivss) | Official calculator for supplied assessment inputs; tool currently disabled. | None added beyond the official calculator. |
| Validation tooling | Synthetic assessment fixtures and real local network-scan tests. | None added. |

## Project status

**Integration status:** source-specific SIEM/EDR and OT telemetry workflows are not configured in this project. Existing ARTEX file, command/script, HTTP and MCP tools remain available for log access and analysis; a dedicated connector is not necessarily required.

**Validation:** [Single local test index](work/test-results/README.md) with timestamped evidence folders (Git-ignored). Production OT validation remains outstanding.

## Credits and license

Metropolis Scan is based on [ARTEX](https://github.com/BaaRai/ARTEX) at revision
[`1a42d61`](https://github.com/BaaRai/ARTEX/tree/1a42d611f2415dbcf42896abe0bd2aab6a1568f2),
originally by [Autumn-27](https://github.com/Autumn-27) and maintained by its community,
and was modified in December 2026. The [change inventory](docs/artex-change-inventory.md)
lists the source files that differ. It is an independent project, not an official ARTEX release.

Licensed under [AGPL-3.0](LICENSE), as is ARTEX. The bundled OWASP AIVSS calculator keeps
its own [license](extensions/aivss/reference/LICENSE) and
[notices](extensions/aivss/reference/THIRD_PARTY_NOTICES.md).

Part of the Metropolis family: [Metropolis Core](https://github.com/kbrezinski/metropolis-core)
· [Metropolis Bench](https://github.com/kbrezinski/metropolis-bench)
