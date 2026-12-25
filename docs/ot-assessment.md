# OT assessment

Adds OT method to ARTEX. Scanning, scope, approvals, evidence, findings, retests and reports are ARTEX's own.

| Piece | Location | Purpose |
| --- | --- | --- |
| Playbook | [`skills/ot-assessment`](../skills/ot-assessment/SKILL.md) | Safe order of work, evidence rules and coverage report. Visible to the pentest and worker agents by default. |
| Protocol table | [`protocols.md`](../skills/ot-assessment/references/protocols.md) | Port, identification check, what it sends, and which checks need approval first. |
| Coverage checklist | [`coverage.md`](../skills/ot-assessment/references/coverage.md) | 20 areas, evidence to request, and a map to NIST CSF 2.0, IEC 62443, CIS v8, SANS and OWASP OT Top 10. |
| Device checks | [`extensions/ot/nse`](../extensions/ot/nse) | `modbus-info`, `dnp3-info` and `opcua-info`, built into the Nmap image. |
| Advisory lookup | [`advisory_lookup.py`](../skills/ot-assessment/scripts/advisory_lookup.py) | Offline match of vendor, product and version to CISA ICS advisories. |
| Task template | [`task-template.ot-audit.json`](../extensions/ot/task-template.ot-audit.json) | "OT audit" starting point for new tasks. |
| Practice site | [`fixtures/practice-site`](../extensions/ot/fixtures/practice-site), [`Dockerfile.ot-lab`](../scripts/fixtures/Dockerfile.ot-lab) | Simulated evidence and a simulated Modbus, DNP3 and OPC UA controller. |

## Device checks

| Check | Sends | Why it was added | Limits |
| --- | --- | --- | --- |
| `modbus-info` | One device identification request, one connection | Stock `modbus-discover` can open up to 246 connections | **Limits:** one unit ID per run (`modbus-info.unit`, default 1). |
| `dnp3-info` | One link-status request per address, one connection | Stock Nmap 7.93 has no DNP3 check | **Limits:** tries addresses 1, 2, 3, 4 and 10 unless `dnp3-info.addresses` is set. Silence is inconclusive. |
| `opcua-info` | Hello, unsecured discovery channel, endpoint list | Stock Nmap 7.93 has no OPC UA check | **Limits:** endpoint lists over 1 MiB are refused, not shortened. Does not log in, so it shows what a server offers, not what a user can do. |

None of them reads process values, writes or sends a control command. They were tested on simulators only, not on real equipment.

## Advisory lookup

| Verdict | Meaning |
| --- | --- |
| `affected` | The version is inside a published range, or all versions are listed. |
| `not_listed` | The version is outside every published range for the product. |
| `review` | The version is missing or its text cannot be compared. A person must decide. |

**Limits:** results are leads, matched on published names; a renamed vendor or product can be missed. No match does not mean no
vulnerability. The data is a snapshot and every result prints its date.

To refresh it, pick a commit of [cisagov/CSAF](https://github.com/cisagov/CSAF), download its archive and rebuild:

```bash
curl -fL -o csaf.tar.gz https://codeload.github.com/cisagov/CSAF/tar.gz/<commit>
python extensions/ot/build_advisory_index.py csaf.tar.gz --commit <commit>
```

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
