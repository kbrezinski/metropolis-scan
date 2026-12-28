# OT assessment coverage checklist

Report every ID. **ARTEX** = can be done from supplied files or approved scans. **Person** = needs a site visit,
interview or decision; ARTEX can only provide questions and record answers.

| ID | Area | Points to cover | Ask for | Who |
| --- | --- | --- | --- | --- |
| OT-01 | Scope and governance | Sites, owners, safety limits, OT security policy, roles, applicable rules | Authorization, contacts, policies | Person |
| OT-02 | Asset inventory | PLC/PAC/RTU, HMI, servers, workstations, network and field gateways; undocumented and missing devices | Inventory, diagrams | ARTEX + Person |
| OT-03 | Hardware lifecycle | Model, firmware, support status, spares, single-source parts, replacement plan | Firmware list, maintenance records | ARTEX + Person |
| OT-04 | Software lifecycle | SCADA, HMI, historian, engineering tools, OS; versions, licences, support status | Software list, OS exports | ARTEX |
| OT-05 | Known vulnerabilities | Advisory lookup, affected versions, exposure, fixes or safeguards | Exact model and firmware | ARTEX |
| OT-06 | Zones and conduits | VLANs, firewall rules, IT/OT boundary, DMZ, dual-homed hosts, unmanaged links | Firewall, switch and VLAN exports | ARTEX + Person |
| OT-07 | Remote access | VPN, RDP, vendor access, cellular modems, jump hosts, MFA, session control | VPN and gateway exports, vendor list | ARTEX + Person |
| OT-08 | Protocols and interfaces | Unauthenticated or unencrypted protocols, who can reach them, gateways, serial links, wireless | Data-flow list, captures | ARTEX |
| OT-09 | Accounts and authentication | Shared, default, dormant and orphaned accounts; roles, least privilege, password rules, MFA, local fallback | Account and group exports | ARTEX + Person |
| OT-10 | Workstation and session security | Screen lock, idle timeout, shared terminals, removable media | Policy exports | ARTEX + Person |
| OT-11 | Hardening and configuration | Unneeded services, default settings, controller mode and write protection, project file security | Configuration exports | ARTEX + Person |
| OT-12 | Virtualization and servers | Hypervisor version, isolation, management access, redundancy, backup | Host and VM configuration | ARTEX + Person |
| OT-13 | Change and patch management | Logic changes, testing, approvals, patch cycle, compensating safeguards | Change and patch records | ARTEX + Person |
| OT-14 | Logging, monitoring and alarms | Coverage, time sync, retention, central collection, unusual events, alarm changes | Logs, alarm journal, SIEM configuration | ARTEX + Person |
| OT-15 | Backup and recovery | Controller logic, HMI, server and network backups; offline copy; tested restore; manual operation | Backup and restore records | ARTEX + Person |
| OT-16 | Incident response | OT-specific plan, contacts, isolation decisions, exercises | Plan, exercise records | Person |
| OT-17 | Physical security | Cabinets, rooms, ports, tamper evidence, environmental protection | Photos, site visit | Person |
| OT-18 | Supply chain | Vendor access, procurement rules, firmware authenticity, substitutes | Contracts, vendor list | Person |
| OT-19 | Threat scenarios | Realistic paths from exposure to process impact | Diagrams, process input, `catalogs.py attack` | ARTEX + Person |
| OT-20 | Remediation plan | Immediate, short-term and long-term actions; dependencies, downtime, owner, effort, 1-3 year roadmap | Operations input, budgets | ARTEX + Person |

## Standards mapping

A navigation aid, not a statement of compliance. Cite the clause in the client's licensed copy where one is required.

| IDs | NIST CSF 2.0 | IEC 62443 | CIS Controls v8 | SANS ICS 5 | OWASP OT Top 10 (2025) |
| --- | --- | --- | --- | --- | --- |
| OT-01 | GV | 2-1 | - | - | 8 |
| OT-02 | ID.AM | 2-1, 3-2 | 1 | 3 Visibility | 1 |
| OT-03, OT-04 | ID.AM, PR.PS | 2-1 | 1, 2 | 5 Vulnerability management | 2, 9 |
| OT-05 | ID.RA | 3-2 | 7 | 5 Vulnerability management | 2 |
| OT-06 | PR.IR | 3-2, 3-3 FR5 | 12 | 2 Defensible architecture | 7 |
| OT-07 | PR.AA | 3-3 FR1, FR2 | 6 | 4 Secure remote access | 5, 7 |
| OT-08 | PR.DS, PR.IR | 3-3 FR3, FR4, FR5 | 3, 12 | 2 Defensible architecture | 7, 9 |
| OT-09, OT-10 | PR.AA | 3-3 FR1, FR2 | 5, 6 | 4 Secure remote access | 5 |
| OT-11, OT-12 | PR.PS | 3-3 FR3, FR7 | 4 | 2 Defensible architecture | 10 |
| OT-13 | PR.PS, ID.IM | 2-1 | 4, 7 | 5 Vulnerability management | 2, 10 |
| OT-14 | DE.CM, DE.AE | 3-3 FR6 | 8, 13 | 3 Visibility | 6 |
| OT-15 | PR.DS, RC.RP | 3-3 FR7 | 11 | 1 Incident response | 4 |
| OT-16 | RS.MA | 2-1 | 17 | 1 Incident response | 6, 8 |
| OT-17 | PR.AA | 2-1 | - | - | 5 |
| OT-18 | GV.SC | 2-4 | 15 | - | 3 |
| OT-19, OT-20 | ID.RA, ID.IM | 3-2 | - | All | 4 |

- **NIST SP 800-82 Rev. 3** (final, 2023) is the overall OT method. A Rev. 4 draft was published in September 2026; cite a draft only if asked.
- **MITRE ATT&CK for ICS:** map findings to a technique only when the evidence supports it, and take the current ID from
  `catalogs.py attack`. Write "not mapped" rather than guessing.
- **Canada:** Cyber Centre Cyber Security Readiness Goals and ITSP.80.022 (network security zones).
- **Water and wastewater:** EPA water-sector cybersecurity checklist.

## Finding fields

Asset, site, category, title, CVE (or "none"), CVSS version, score and vector (or "not scored"), risk rating and
reason, how it could be exploited (described, not performed), evidence, recommended fix, interim safeguard, downtime needed, owner.
