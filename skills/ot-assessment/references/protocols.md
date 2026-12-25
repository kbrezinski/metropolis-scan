# OT protocol table

Ports are the usual defaults; sites change them. Identify by a valid protocol reply, not by port number.
Scripts run through `nmap_scan`, for example:
`{"args":["-sT","-n","-Pn","-T2","--max-parallelism","1","--script","modbus-info","-p","502","TARGET"]}`

For a UDP protocol (BACnet, KNX, SNMP) replace `-sT` with `-sU` and name that one port.

**Read-only** means the check does not write or issue a control command. It does not guarantee that every device
tolerates it. All rows use one connection to one approved device.

| Protocol | Usual port | Identify with | Sends | Default |
| --- | --- | --- | --- | --- |
| Modbus/TCP | 502/tcp | `modbus-info` (added) | One device identification request to one unit ID | Read-only. **Do not use stock `modbus-discover`**: it can open up to 246 connections, even without its aggressive option. |
| Modbus/TCP Security | 802/tcp | port only | - | No bundled check |
| Siemens S7comm | 102/tcp | `s7-info` | Session setup, read system status list | Read-only |
| IEC 61850 MMS / ICCP | 102/tcp | port only | - | Shares 102 with S7; no bundled check |
| EtherNet/IP (CIP) | 44818/tcp, udp | `enip-info` | List Identity | Read-only |
| EtherNet/IP implicit I/O | 2222/udp | **do not probe** | - | Carries live I/O |
| DNP3 | 20000/tcp | `dnp3-info` (added) | One link-status request per address | Read-only. May displace the real master. Many outstations answer only their own address and an approved master. Set known addresses with the two arguments `--script-args` and `dnp3-info.addresses={10,11},dnp3-info.master=1`; braces are required for more than one. |
| IEC 60870-5-104 | 2404/tcp | `iec-identify` | Starts data transfer and sends an interrogation | **Ask first** |
| OPC UA | 4840/tcp | `opcua-info` (added) | Unsecured discovery channel, GetEndpoints | Read-only; does not log in |
| OPC Classic (DA) | 135/tcp + dynamic | review configuration | - | Uses Windows DCOM; assess the Windows host |
| BACnet/IP | 47808/udp | `bacnet-info` | Read device properties | Read-only |
| Niagara Fox | 1911/tcp, 4911/tcp (TLS) | `fox-info` | Session hello | Read-only |
| Omron FINS | 9600/tcp, udp | `omron-info` | Read controller data | Read-only |
| Phoenix Contact PCWorx | 1962/tcp | `pcworx-info` | Session setup, read information | Read-only |
| KNXnet/IP | 3671/udp | `knx-gateway-info` | Description request | Read-only |
| MQTT | 1883/tcp, 8883/tcp (TLS) | `mqtt-subscribe` | Logs in and subscribes to topics | **Ask first**; can pull live process data |
| CODESYS | 1217, 2455, 11740/tcp | port only | - | No bundled check |
| GE SRTP | 18245/tcp | port only | - | No bundled check |
| Mitsubishi MELSEC | 5006/udp, 5007/tcp | port only | - | No bundled check |
| HART-IP | 5094/tcp, udp | port only | - | No bundled check |
| PROFINET | 34962-34964/udp, layer 2 | review configuration | - | Discovery is layer 2, outside IP scope controls |
| Ignition Gateway | 8088/tcp, 8043/tcp (TLS), 8060/tcp | one HTTP request; Nuclei panel template | HTTP GET | Web check; do not log in |
| SNMP | 161/udp | `snmp-info` | Version 3 engine query | Read-only; no community guessing |

`port only` means no identification check is available here: report "port open, protocol not confirmed".
Dangerous Nmap categories in OT are `dos`, `exploit`, `fuzzer`, `brute`, `vuln` and `intrusive` as groups. Name the exact script.
