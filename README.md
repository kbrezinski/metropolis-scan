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
security testing platform. It adds industrial asset context, native Nmap scanning,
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
cp .env.example .env    # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

Open <http://localhost:8787> and enter the setup token. The [install guide](INSTALL.md)
covers Windows, other setups and troubleshooting; its clone commands fetch the
original ARTEX, so use the ones above for this version.

## Changes to ARTEX

| Change | Added capability |
| --- | --- |
| [IT/OT asset context](docs/ot-asset-context.md) | Site, zone, role, vendor, firmware, criticality and provenance. |
| [Non-HTTP finding evidence](docs/finding-aivss-profiles.md) | Task-owned source quotes, digests and finding-page rendering. |
| [Nmap integration](docs/native-nmap.md) | Dispatch through existing scope/approval controls and runner; reuse XML import. |
| [AIVSS display](docs/finding-aivss-profiles.md) | Calculator scores and review information on findings; AI-agent assessment deferred. |

## New capabilities

| Addition | Capability | Limits |
| --- | --- | --- |
| [Native Nmap scanner](docs/native-nmap.md) | Native options, NSE, IPv4/IPv6, discovery, scan modes and task-local input/output files. | **Limits:** approved network scope, isolated Docker interfaces/filesystem, and existing runner execution/output and host-size budgets. |
| [Offline IT/OT importer](extensions/ot/README.md) | Imports normalized observations and inventory. | None added. |
| [OWASP AIVSS adapter](extensions/aivss) | Official calculator for supplied assessment inputs; tool currently disabled. | None added beyond the official calculator. |
| Validation tooling | Synthetic assessment fixtures and real local network-scan tests. | None added. |

Optional tool/time restrictions and added replay suppression remain off by default; [explicit opt-in details](docs/finding-aivss-profiles.md).

## Project status

**Not implemented:** live SIEM/EDR connectors, vendor-specific export adapters and PLC/SCADA telemetry collection. These are development gaps, not intentional restrictions.

**Validation:** local scan, evidence, scope/approval and optional-control tests; [details](docs/native-nmap.md). Production OT validation remains outstanding.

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
