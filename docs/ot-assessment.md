# OT assessment

Adds OT method to ARTEX. Scanning, scope, approvals, evidence, findings, retests and reports are ARTEX's own.

| Piece | Location | Purpose |
| --- | --- | --- |
| Playbook | [`skills/ot-assessment`](../skills/ot-assessment/SKILL.md) | Safe order of work, evidence rules and coverage report. Visible to the pentest and worker agents by default. |
| Protocol table | [`protocols.md`](../skills/ot-assessment/references/protocols.md) | Port, identification check, what it sends, and which checks need approval first. |
| Coverage checklist | [`coverage.md`](../skills/ot-assessment/references/coverage.md) | 20 areas, evidence to request, and a map to NIST CSF 2.0, IEC 62443, CIS v8, SANS and OWASP OT Top 10. |
| Device checks | [`extensions/ot/nse`](../extensions/ot/nse) | `modbus-info`, `dnp3-info` and `opcua-info`, built into the Nmap image. |
| Advisory lookup | [`advisory_lookup.py`](../skills/ot-assessment/scripts/advisory_lookup.py) | Offline match of vendor, product and version to CISA ICS advisories. |
| Catalogue lookup | [`catalogs.py`](../skills/ot-assessment/scripts/catalogs.py) | Known exploitation, EPSS, support dates and ATT&CK for ICS, offline. |
| Task template | [`task-template.ot-audit.json`](../extensions/ot/task-template.ot-audit.json) | "OT audit" starting point for new tasks. |
| Practice site | [`fixtures/practice-site`](../extensions/ot/fixtures/practice-site), [`Dockerfile.ot-lab`](../scripts/fixtures/Dockerfile.ot-lab) | Simulated evidence and a simulated Modbus, DNP3 and OPC UA controller. |

## Device checks

| Check | Sends | Why it was added | Limits |
| --- | --- | --- | --- |
| `modbus-info` | One device identification request, one connection | Stock `modbus-discover` can open up to 246 connections | **Limits:** one unit ID per run (`modbus-info.unit`, default 1). |
| `dnp3-info` | One link-status request per address, one connection | Stock Nmap has no DNP3 check | **Limits:** tries addresses 1, 2, 3, 4 and 10 unless `dnp3-info.addresses` is set. Silence is inconclusive. |
| `opcua-info` | Hello, unsecured discovery channel, endpoint list | Stock Nmap has no OPC UA check | **Limits:** endpoint lists over 1 MiB are refused, not shortened. Does not log in, so it shows what a server offers, not what a user can do. |

None of them reads process values, writes or sends a control command. They were tested on simulators only, not on real equipment.

## Advisory lookup

| Verdict | Meaning |
| --- | --- |
| `affected` | The version is inside a published range, or all versions are listed. |
| `not_listed` | The version is outside every published range for the product. |
| `review` | The version is missing or its text cannot be compared. A person must decide. |

**Limits:** results are leads, matched on published names; a renamed vendor or product can be missed. No match does not mean no
vulnerability. Every result prints the date of its data.

## Catalogues and automatic updates

The `catalog-updater` service starts with ARTEX, refreshes every catalogue when it first runs, then every 7 days. It catches up
after downtime.

| Catalogue | Source | Used for |
| --- | --- | --- |
| Advisories | [cisagov/CSAF](https://github.com/cisagov/CSAF) | Matching vendor, model and firmware |
| Known exploited vulnerabilities | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Listing problems attackers already use first |
| EPSS | [FIRST EPSS](https://www.first.org/epss/) | Likelihood that a CVE will be attacked |
| End-of-life dates | [endoflife.date](https://endoflife.date) | Support dates for operating systems, virtualization, network and database products |
| ATT&CK for ICS | [MITRE](https://attack.mitre.org/matrices/ics/) | Current technique IDs and mitigations |
| Nuclei templates | [ProjectDiscovery](https://github.com/projectdiscovery/nuclei-templates) | Nuclei scans, in every task |
| Nmap | [nmap.org](https://nmap.org/dist/) | Reports a newer release; you install it (below) |

| To | Use |
| --- | --- |
| See the age of each catalogue | `docker compose exec catalog-updater python /app/extensions/ot/update_catalogs.py --status` |
| Update now | `docker compose exec catalog-updater python /app/extensions/ot/update_catalogs.py` |
| Change the interval, or turn it off | `ARTEX_CATALOG_UPDATE_DAYS` in `.env` (`0` is off), then `docker compose up -d` |

Each download is checked before it replaces the old copy: it must parse, must not be older, and must not be below a minimum
size or more than 20% smaller than the last one. A failed source keeps its old copy, records the error and is retried after
6 hours. Lookups warn when a catalogue is missing or was last refreshed more than 30 days ago.

Nuclei templates must also match the release checksum and load in ARTEX's own Nuclei. The release before the current one is
kept, so running scans are not disturbed. Without a downloaded set, Nuclei uses the templates built into the image.

### Updating Nmap

Nmap is a program inside a Docker image, and the updater deliberately has no control over Docker. When `--status` reports a
newer release, set `ARTEX_NMAP_VERSION` in `.env` to that version, then:

```bash
docker compose --profile build-only build artex-nmap
docker compose up -d catalog-updater
```

The build checks the Nmap project's signature and runs the OT device checks against a simulated controller. If either fails,
no image is produced and the current Nmap stays in use. The next scan uses the new version.

**Limits:** the updater needs outbound HTTPS. Only the advisories ship with the skill, so the other four are missing until the
first successful update. End-of-life dates are community-maintained and do not cover controllers. IT software vulnerabilities (NVD)
are not included. Nmap and the Nuclei program itself change only with an image
rebuild. The simulated-controller test is skipped on arm64, where its DNP3 package is unavailable.

Downloads go to `skills/ot-assessment/data/live/` and `skills/.catalogs/`, which Git ignores. To refresh the shipped advisory copy itself, run
[`build_advisory_index.py`](../extensions/ot/build_advisory_index.py) on a downloaded CSAF archive.

## Safety boundary

The playbook tells the agent never to write to, stop or reprogram a device. **This is an instruction, not a technical block.** ARTEX task
rules match assets, not commands. Network scope is enforced as usual. Use a test bench, read-only network access or a supervised
window for live controllers.

## Installing on an existing deployment

`docker compose up` uses the repository's `skills/` folder, so nothing extra is needed. If `/app/skills` is a named volume,
it is filled only once: upload a zip of `skills/ot-assessment` under **AI & Tools → Skill**. Load the task template once:

```bash
curl -X POST http://127.0.0.1:8787/api/task-templates -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" --data @extensions/ot/task-template.ot-audit.json
```
