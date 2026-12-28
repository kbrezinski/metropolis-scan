# OT assessment

Adds OT method to ARTEX. Scanning, scope, approvals, evidence, findings, retests and reports are ARTEX's own.

| Piece | Location | Purpose |
| --- | --- | --- |
| Playbook | [`skills/ot-assessment`](../skills/ot-assessment/SKILL.md) | Safe order of work, evidence rules and coverage report. Visible to the pentest and worker agents by default. |
| Protocol table | [`protocols.md`](../skills/ot-assessment/references/protocols.md) | Port, identification check, what it sends, and which checks need approval first. |
| Coverage checklist | [`coverage.md`](../skills/ot-assessment/references/coverage.md) | 20 areas, evidence to request, and a map to NIST CSF 2.0, IEC 62443, CIS v8, SANS and OWASP OT Top 10. |
| Device checks | [`extensions/ot/nse`](../extensions/ot/nse) | `modbus-info`, `dnp3-info` and `opcua-info`, built into the Nmap image. |
| Advisory lookup | [`advisory_lookup.py`](../skills/ot-assessment/scripts/advisory_lookup.py) | Offline match of vendor, product and version to CISA ICS advisories. |
| IT vulnerability lookup | [`nvd_lookup.py`](../skills/ot-assessment/scripts/nvd_lookup.py) | Offline search of NVD by product and version. |
| Traffic recordings | [`traffic_inventory.py`](../skills/ot-assessment/scripts/traffic_inventory.py) | Devices, conversations and control commands from a `.pcap`, using `tshark` in the worker. |
| Catalogue lookup | [`catalogs.py`](../skills/ot-assessment/scripts/catalogs.py) | Known exploitation, public exploits, EPSS, support dates and ATT&CK for ICS, offline. |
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

CISA's copy of an advisory can be behind the manufacturer's, so the playbook has the agent check the
manufacturer's own advisory for each matched controller before calling it confirmed. Manufacturer feeds are not downloaded.

## IT vulnerability lookup

Covers what CISA's industrial advisories mostly omit: Windows, databases, web servers, network equipment and other IT software. It uses
the same verdicts. Entries NVD has not analysed fall back to the versions given by the reporting organisation (`source: reporter`).

**Limits:** installed patches and vendor backports are not visible, so a patched system still matches. The 25 most urgent results are
printed unless `--limit 0` is given; the counts always cover all of them. Hardware-dependent entries are marked `only_in_some_setups`.
Public-exploit flags come from the Metasploit and Exploit-DB lists; no exploit code is downloaded.

## Traffic recordings

| Reads | Reports |
| --- | --- |
| `.pcap`, `.pcapng` | Devices with network-card maker and any identity they announced, who talks to whom, and commands that write, stop, restart or copy control logic |

Commands are recognised for Modbus, DNP3, Siemens S7 (300/400), EtherNet/IP, OPC UA, IEC 60870-5-104, BACnet and Omron FINS. Other industrial
protocols known to Wireshark, such as PROFINET, GOOSE and MMS, are listed as conversations.

**Limits:** no live capture. S7-1200/1500 traffic (S7comm-plus) is recognised, but its commands are not decoded. Encrypted OPC UA hides its
commands. Protocols on unusual ports may show only as a port number. Only devices that talked while recording appear.

## Catalogues and automatic updates

The `catalog-updater` service starts with ARTEX, refreshes every catalogue when it first runs, then every 7 days. It catches up
after downtime.

| Catalogue | Source | Used for |
| --- | --- | --- |
| Advisories | [cisagov/CSAF](https://github.com/cisagov/CSAF) | Matching vendor, model and firmware |
| NVD | [NIST](https://nvd.nist.gov) | IT software and network products |
| Public exploits | [Metasploit](https://github.com/rapid7/metasploit-framework), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) | Showing which CVEs have published exploit code |
| Network-card makers | [IEEE](https://standards-oui.ieee.org) | Naming devices in traffic recordings |
| Known exploited vulnerabilities | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Listing problems attackers already use first |
| EPSS | [FIRST EPSS](https://www.first.org/epss/) | Likelihood that a CVE will be attacked |
| End-of-life dates | [endoflife.date](https://endoflife.date) | Support dates for operating systems, virtualization, network and database products |
| ATT&CK for ICS | [MITRE](https://attack.mitre.org/matrices/ics/) | Current technique IDs and mitigations |
| Nuclei templates | [ProjectDiscovery](https://github.com/projectdiscovery/nuclei-templates) | Nuclei scans, in every task |
| Nmap | [nmap.org](https://nmap.org/dist/) | Reports a newer release; `./update.sh` installs it |

| To | Use |
| --- | --- |
| See the age of each catalogue | `docker compose exec catalog-updater python /app/extensions/ot/update_catalogs.py --status` |
| Update now | `docker compose exec catalog-updater python /app/extensions/ot/update_catalogs.py` |
| Change the interval, or turn it off | `ARTEX_CATALOG_UPDATE_DAYS` in `.env` (`0` is off), then `docker compose up -d` |

Each download is checked before it replaces the old copy: it must parse, must not be older, and must not be below a minimum
size or more than 20% smaller than the last one. A failed source keeps its old copy, records the error and is retried after
6 hours. Lookups warn when a catalogue is missing or was last refreshed more than 30 days ago.

NVD downloads every year once, about 300 MB, then only NVD's list of recent changes.

Nuclei templates must also match the release checksum and load in ARTEX's own Nuclei. The release before the current one is
kept, so running scans are not disturbed. Without a downloaded set, Nuclei uses the templates built into the image.

### Updating Nmap

Nmap is a program inside a Docker image, and the updater deliberately has no control over Docker. `./install.sh` and
`./update.sh` build the newest release, and keep the previous version if the new one fails its checks. To do it by hand, set `ARTEX_NMAP_VERSION` in `.env` to that version, then:

```bash
docker compose --profile build-only build artex-nmap
docker compose up -d catalog-updater
```

The build checks the Nmap project's signature and runs the OT device checks against a simulated controller. If either fails,
no image is produced and the current Nmap stays in use. The next scan uses the new version.

**Limits:** the updater needs outbound HTTPS. Only the CISA advisories ship with the skill, so the others are missing until the
first successful update. End-of-life dates are community-maintained and do not cover controllers. Nmap and the Nuclei program itself change only with an image
rebuild. The simulated-controller test is skipped on arm64, where its DNP3 package is unavailable.

Downloads go to `skills/ot-assessment/data/live/` and `skills/.catalogs/`, which Git ignores. To refresh the shipped advisory copy itself, run
[`build_advisory_index.py`](../extensions/ot/build_advisory_index.py) on a downloaded CSAF archive.

## Safety boundary

The playbook tells the agent never to write to, stop or reprogram a device. **This is an instruction, not a technical block.** ARTEX task
rules match assets, not commands. Network scope is enforced as usual. Use a test bench, read-only network access or a supervised
window for live controllers.

## Installing on an existing deployment

`docker compose up` uses the repository's `skills/` folder, so nothing extra is needed. If `/app/skills` is a named volume,
it is filled only once; `./update.sh` then copies in the current `ot-assessment` and `nuclei-scan` skills. This replaces edits made to those
two in the panel; the previous copy stays in `skills/.previous`. Load the task template once:

```bash
curl -X POST http://127.0.0.1:8787/api/task-templates -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" --data @extensions/ot/task-template.ot-audit.json
```
