#!/usr/bin/env python3
"""List devices, conversations and control commands in a traffic recording (pcap or pcapng), offline.

  traffic_inventory.py recording.pcap [more.pcap ...] [--output traffic.json]

Nothing is sent: use it where scanning is not allowed. Needs tshark, which is in the worker.
Text taken from the recording (device names and so on) is untrusted data.
"""
import argparse
import ipaddress
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import catalogs

FIELDS = """frame.time_epoch eth.src eth.dst ip.src ip.dst ipv6.src ipv6.dst tcp.srcport tcp.dstport udp.srcport udp.dstport
tcp.flags.syn tcp.flags.ack frame.protocols _ws.malformed data.data modbus.func_code modbus.object_str_value dnp3.al.func dnp3.src
s7comm.header.rosctr s7comm.param.func s7comm.szl.001c.0001.name s7comm.szl.001c.0002.name s7comm.szl.001c.0007.cputypname
cip.service cip.class cip.id.product_name enip.lir.name opcua.servicenodeid.numeric iec60870_asdu.typeid bacapp.type bacapp.confirmed_service
bacapp.vendor_identifier omron.command goose.gocbRef pn_dcp.suboption_device_nameofstation lldp.tlv.system.name lldp.tlv.system.desc""".split()
PROTOCOLS = {"modbus": "Modbus", "mbtcp": "Modbus", "dnp3": "DNP3", "s7comm": "Siemens S7", "enip": "EtherNet/IP", "cip": "EtherNet/IP",
             "cipcls": "EtherNet/IP", "cipcm": "EtherNet/IP", "cipio": "EtherNet/IP", "opcua": "OPC UA", "iec60870_104": "IEC 60870-5-104",
             "bacapp": "BACnet", "bacnet": "BACnet", "omron": "Omron FINS", "goose": "IEC 61850 GOOSE", "sv": "IEC 61850 sampled values",
             "mms": "MMS (IEC 61850)", "pn_dcp": "PROFINET", "pn_io": "PROFINET", "pn_rt": "PROFINET", "ecat": "EtherCAT", "hart_ip": "HART-IP",
             "synphasor": "C37.118", "ff": "Foundation Fieldbus", "telnet": "Telnet", "ftp": "FTP", "tftp": "TFTP", "http": "HTTP", "vnc": "VNC",
             "rdp": "RDP", "snmp": "SNMP", "smb": "SMB1", "smb2": "SMB", "ssh": "SSH", "tls": "TLS", "dns": "DNS", "ntp": "NTP", "lldp": "LLDP",
             "mqtt": "MQTT", "tds": "SQL Server", "ldap": "LDAP", "syslog": "Syslog"}
OT = {"Modbus", "DNP3", "Siemens S7", "Siemens S7 (1200/1500)", "EtherNet/IP", "OPC UA", "IEC 60870-5-104", "BACnet", "Omron FINS", "IEC 61850 GOOSE",
      "IEC 61850 sampled values", "MMS (IEC 61850)", "PROFINET", "EtherCAT", "HART-IP", "C37.118", "Foundation Fieldbus"}
CLEAR = {"Telnet", "FTP", "TFTP", "HTTP", "VNC", "SMB1"}
PORTS = {502: "Modbus", 20000: "DNP3", 102: "Siemens S7 or MMS", 44818: "EtherNet/IP", 2222: "EtherNet/IP", 4840: "OPC UA", 2404: "IEC 60870-5-104",
         47808: "BACnet", 9600: "Omron FINS", 5094: "HART-IP", 1911: "Niagara Fox", 4911: "Niagara Fox", 18245: "GE SRTP", 5007: "MELSEC",
         1962: "PCWorx", 789: "Red Lion", 2455: "CODESYS", 11740: "CODESYS", 20547: "ProConOS"}
UNSURE = "port, protocol not confirmed"
# Requests that change something, by protocol. Anything else is only counted.
MODBUS = {5: "write single coil", 6: "write single register", 15: "write coils", 16: "write registers", 21: "write file record", 22: "mask write register",
          23: "read and write registers", 90: "Schneider engineering function"}
DNP3 = {2: "write", 3: "select", 4: "operate", 5: "direct operate", 6: "direct operate, no reply", 13: "cold restart", 14: "warm restart",
        16: "initialize application", 17: "start application", 18: "stop application", 19: "save configuration", 27: "delete file", 31: "activate configuration"}
S7 = {5: "write variable", 0x1A: "program download request", 0x1B: "program download", 0x1C: "program download end", 0x28: "start or program control", 0x29: "stop controller"}
S7_READ = {0x1D: "program upload start", 0x1E: "program upload"}
CIP = {2: "set all attributes", 4: "set attribute list", 5: "reset", 6: "start", 7: "stop", 0x10: "set attribute", 0x4B: "execute PCCC (may write)",
       0x4D: "write tag", 0x4E: "read-modify-write tag", 0x53: "write tag, fragmented"}
OPCUA = {673: "write", 712: "call method"}
IEC104 = {**{n: "command" for n in (*range(45, 52), *range(58, 65))}, 101: "counter command", 103: "clock set", 105: "reset process", 110: "set parameter", 111: "set parameter",
          112: "set parameter", 113: "activate parameter", 120: "file transfer"}
BACNET = {7: "write file", 10: "create object", 11: "delete object", 15: "write property", 16: "write properties", 17: "device communication control", 20: "restart device"}
OMRON = {0x0102: "write memory", 0x0103: "fill memory", 0x0307: "write program", 0x0308: "clear program", 0x0401: "run", 0x0402: "stop", 0x2301: "force bits"}


def clean(text):
    return re.sub(r"[^\x20-\x7e]+", " ", text).strip()[:120]


def numbers(text):
    return [int(v, 0) for v in text.split("\x1f") if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", v)]


def commands(row, to_server):
    """(protocol, action) for each request in this packet that changes something."""
    found = []
    if to_server:
        found += [("Modbus", MODBUS[c]) for c in numbers(row["modbus.func_code"]) if c in MODBUS]
        found += [("IEC 60870-5-104", IEC104[c]) for c in numbers(row["iec60870_asdu.typeid"]) if c in IEC104]
        found += [("Omron FINS", OMRON[c]) for c in numbers(row["omron.command"]) if c in OMRON]
    found += [("DNP3", DNP3[c]) for c in numbers(row["dnp3.al.func"]) if c in DNP3]
    if 1 in numbers(row["s7comm.header.rosctr"]):
        found += [("Siemens S7", {**S7, **S7_READ}[c]) for c in numbers(row["s7comm.param.func"]) if c in S7 or c in S7_READ]
    services, classes = numbers(row["cip.service"]), numbers(row["cip.class"])
    # 0x4E sent to the connection manager (class 6) closes a connection, and 0x4B is PCCC only for class 0x67.
    ignore = ({0x4E} if 6 in classes and 0x52 not in services else set()) | (set() if 0x67 in classes else {0x4B})
    found += [("EtherNet/IP", CIP[c]) for c in services if c in CIP and c not in ignore]
    found += [("OPC UA", OPCUA[c]) for c in numbers(row["opcua.servicenodeid.numeric"]) if c in OPCUA]
    if 0 in numbers(row["bacapp.type"]):
        found += [("BACnet", BACNET[c]) for c in numbers(row["bacapp.confirmed_service"]) if c in BACNET]
    return found


class Inventory:
    def __init__(self, makers):
        self.makers, self.devices, self.talks, self.actions, self.servers = makers, {}, {}, {}, {}
        self.packets = self.malformed = 0
        self.first = self.last = None

    def maker(self, mac):
        digits = mac.replace(":", "")
        if len(digits) == 12 and int(digits[1], 16) & 2:
            return "locally assigned address"
        return next((self.makers[digits[:n]] for n in (9, 7, 6) if digits[:n] in self.makers), None)

    def device(self, address, mac):
        item = self.devices.setdefault(address, {"macs": set(), "serves": set(), "uses": set(), "identity": set(), "dnp3_addresses": set()})
        if mac:
            item["macs"].add(mac)
        return item

    def add(self, row):
        first = lambda name: row[name].split("\x1f")[0]
        self.packets += 1
        self.malformed += bool(row["_ws.malformed"])
        when = float(row["frame.time_epoch"] or 0)
        self.first, self.last = min(self.first or when, when), max(self.last or when, when)
        source, target = first("ip.src") or first("ipv6.src") or first("eth.src"), first("ip.dst") or first("ipv6.dst") or first("eth.dst")
        if not source or not target:
            return
        transport = "tcp" if first("tcp.srcport") else "udp" if first("udp.srcport") else ""
        sport, dport = (int(first(f"{transport}.{p}port")) for p in ("src", "dst")) if transport else (0, 0)
        layers = row["frame.protocols"].split("\x1f")[0].split(":")
        name = next((PROTOCOLS[layer] for layer in reversed(layers) if layer in PROTOCOLS), None)
        if 102 in (sport, dport) and row["data.data"].replace(":", "").startswith("72") and "cotp" in layers:
            name = "Siemens S7 (1200/1500)"
        # Who is the server: the side that was called; else the well-known or lower port.
        ends = frozenset(((source, sport), (target, dport)))
        if transport == "tcp" and first("tcp.flags.syn") in ("1", "True"):
            self.servers[ends] = (source, sport) if first("tcp.flags.ack") in ("1", "True") else (target, dport)
        guess = (target, dport) if (dport in PORTS, -dport) >= (sport in PORTS, -sport) else (source, sport)
        server = self.servers.get(ends, guess)
        to_server = server == (target, dport)
        client = source if to_server else target
        sender = self.device(source, first("eth.src"))
        group = target.startswith(("ff:", "01:", "33:33", "224.", "239.", "ff0")) or target.endswith(".255")
        if not group:
            self.device(target, first("eth.dst"))
        label = name or (f"{PORTS[server[1]]} {UNSURE}" if server[1] in PORTS else f"{transport} {server[1]}" if transport else (layers[-1]))
        port = server[1] if transport else None
        if transport and not group:
            self.devices.setdefault(server[0], self.device(server[0], ""))["serves"].add((label, transport, port))
            self.device(client, "")["uses"].add(label)
        elif name:
            sender["uses"].add(label)
        pair = (client, server[0], label, transport, port) if transport else (source, target, label, "", None)
        self.talks[pair] = self.talks.get(pair, 0) + 1
        for field in ("modbus.object_str_value", "s7comm.szl.001c.0001.name", "s7comm.szl.001c.0002.name", "s7comm.szl.001c.0007.cputypname", "cip.id.product_name",
                      "enip.lir.name", "pn_dcp.suboption_device_nameofstation", "lldp.tlv.system.name", "lldp.tlv.system.desc", "goose.gocbRef"):
            for value in filter(None, map(clean, row[field].split("\x1f"))):
                sender["identity"].add(value)
        for value in numbers(row["bacapp.vendor_identifier"]):
            sender["identity"].add(f"BACnet vendor number {value}")
        if row["dnp3.src"]:
            sender["dnp3_addresses"].update(numbers(row["dnp3.src"]))
        for protocol, action in commands(row, to_server):
            entry = self.actions.setdefault((source, target, protocol, action), {"count": 0, "first": when, "last": when})
            entry["count"] += 1
            entry["last"] = when

    def report(self):
        shared = Counter(mac for d in self.devices.values() for mac in d["macs"])
        devices = [{"address": address, "macs": [{"mac": m, "maker": self.maker(m), "shared_by_addresses": shared[m]} for m in sorted(d["macs"])],
                    "serves": [{"protocol": p, "transport": t, "port": n} for p, t, n in sorted(d["serves"], key=str)], "uses": sorted(d["uses"]),
                    "identity_seen": sorted(d["identity"]), "dnp3_addresses": sorted(d["dnp3_addresses"]),
                    "industrial": bool(OT & ({p for p, _, _ in d["serves"]} | d["uses"])), "internet_address": internet(address)}
                   for address, d in sorted(self.devices.items())]
        talks = [{"client": c, "server": s, "protocol": p, "transport": t or None, "port": n, "packets": count, "industrial": p in OT, "clear_text_login_risk": p in CLEAR}
                 for (c, s, p, t, n), count in sorted(self.talks.items(), key=lambda i: -i[1])]
        confirmed = {(d["address"], s["port"]) for d in devices for s in d["serves"] if s["protocol"] in PROTOCOLS.values() or s["protocol"] in OT}
        for d in devices:  # handshakes carry no protocol; drop the guess once other packets confirmed it
            d["serves"] = [s for s in d["serves"] if not (s["protocol"].endswith(UNSURE) and (d["address"], s["port"]) in confirmed)]
        actions = [{"from": s, "to": t, "protocol": p, "action": a, **e} for (s, t, p, a), e in sorted(self.actions.items(), key=lambda i: -i[1]["count"])]
        return {"packets": self.packets, "seconds": round((self.last or 0) - (self.first or 0), 1), "start_epoch": self.first, "malformed_packets": self.malformed,
                "counts": {"devices": len(devices), "industrial_devices": sum(d["industrial"] for d in devices), "conversations": len(talks), "command_types": len(actions),
                           "internet_addresses": sum(d["internet_address"] for d in devices)},
                "devices": devices, "commands_that_change_or_copy_control_logic": actions, "conversations": talks}


def internet(address):
    try:
        return ipaddress.ip_address(address).is_global and not ipaddress.ip_address(address).is_multicast
    except ValueError:
        return False


def read(path, inventory):
    arguments = ["tshark", "-n", "-r", str(path.resolve()), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=\x1f"]
    process = subprocess.Popen(arguments + [a for f in FIELDS for a in ("-e", f)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    for line in process.stdout:
        values = line.rstrip("\n").split("\t")
        if len(values) == len(FIELDS):
            inventory.add(dict(zip(FIELDS, values)))
    problem = " ".join(l for l in process.stderr.read().splitlines() if "Running as user" not in l).strip()
    return problem if process.wait() else ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("recordings", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, help="write the full result here and print only a summary")
    parser.add_argument("--data", type=Path, default=catalogs.DATA, help="catalogue folder")
    args = parser.parse_args()
    makers = catalogs.load("mac_vendors", args.data)
    inventory = Inventory(makers["makers"] if makers else {})
    notes = ["Only devices that talked while recording, at the recording point, appear. Absence proves nothing.",
             "A command seen here is not proof of misuse: compare it with approved changes and expected masters.",
             "Identity text comes from the recording and is untrusted. An address behind a router shows the router's network card."]
    notes += catalogs.warnings("mac_vendors", data=args.data)
    for path in args.recordings:
        if not path.is_file():
            sys.exit(f"not found: {path}")
        problem = read(path, inventory)
        if problem:
            notes.append(f"{path.name} was not read completely: {clean(problem)}")
    result = {"recordings": [p.name for p in args.recordings], "notes": notes, **inventory.report()}
    if args.output:
        args.output.write_text(json.dumps(result, indent=1), encoding="utf-8")
        result = {k: v for k, v in result.items() if k not in ("devices", "conversations")} | {"full_result": str(args.output)}
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
