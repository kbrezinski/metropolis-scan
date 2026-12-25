#!/usr/bin/python3
import base64
import ipaddress
import json
import os
import subprocess
import sys

def ip_json(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args], text=True))

# Second stage runs with the worker UID and NET_RAW only. Collect XML before
# the container exits, because Docker unmounts /tmp tmpfs at container stop.
# On timeout (124) the XML is partial but keeps every completed host group.
if os.environ.get("ARTEX_NMAP_STAGE") == "execute":
    result = subprocess.run(["timeout", "--kill-after=5s", os.environ["ARTEX_NMAP_TIMEOUT"], "/usr/bin/nmap", *sys.argv[1:]])
    xml_path = os.environ.get("ARTEX_NMAP_XML_PATH", "")
    if xml_path and xml_path != "-" and result.returncode in (0, 124):
        record = {"status": "missing"}
        try:
            limit = int(os.environ["ARTEX_NMAP_MAX_OUTPUT"])
            with open(xml_path, "rb") as source:
                raw = source.read(limit + 1)
            record = {"status": "truncated"} if len(raw) > limit else {"status": "ok", "data": base64.b64encode(raw).decode("ascii")}
        except FileNotFoundError:
            pass
        print("\n__ARTEX_NMAP_XML__:" + json.dumps(record), flush=True)
    sys.exit(result.returncode if result.returncode >= 0 else 128 - result.returncode)

policy = json.loads(os.environ["ARTEX_NMAP_POLICY"])
ip_rules = []
for family in (4, 6):
    keyword = "ip" if family == 4 else "ip6"
    for kind, verdict in (("deny", "drop"), ("allow", "accept")):
        addresses = policy.get(f"{kind}{family}") or []
        if addresses:
            ip_rules.append(f"{keyword} daddr {{ {', '.join(addresses)} }} {verdict}")
rules = ["table netdev artex_nmap {"]
nd_rules = []
arp = list(policy.get("allow4") or [])
ndp = list(policy.get("allow6") or [])
for family in (4, 6):
    for route in ip_json(f"-{family}", "route", "show", "default"):
        if route.get("gateway"):
            (arp if family == 4 else ndp).append(route["gateway"])
for interface in ip_json("-6", "addr", "show", "dev", "eth0"):
    ndp.extend(a["local"] for a in interface.get("addr_info", []))
if arp:
    nd_rules.append(f"arp daddr ip {{ {', '.join(arp)} }} accept")
# NDP may use solicited-node multicast, but its target must be an approved
# prefix, our own interface, or the routing gateway. No arbitrary IPv6 egress.
for prefix in ndp:
    network = ipaddress.ip_network(prefix, strict=False)
    mask = int(network.netmask)
    target = int(network.network_address)
    nd_rules.append(f"icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} @th,64,128 & 0x{mask:032x} == 0x{target:032x} accept")
for device in ("eth0", "lo"):
    rules.append(f'chain {device}_scope {{ type filter hook egress device "{device}" priority 0; policy drop;')
    if device == "eth0":
        rules.extend(nd_rules)
    rules.extend(ip_rules)
    rules.append("}")
rules.append("}")
# The embedded Docker resolver forwards from the daemon and could otherwise
# bypass task egress. Explicit approved DNS endpoints remain ordinary scoped IPs.
rules += ["table inet artex_dns {", "chain output { type filter hook output priority -300; policy accept;", "ip daddr 127.0.0.11 drop", "}", "}"]
subprocess.run(["nft", "-f", "-"], input="\n".join(rules)+"\n", text=True, check=True)
os.environ["NMAP_PRIVILEGED"] = "1"
os.environ["HOME"] = "/tmp"
os.environ["ARTEX_NMAP_STAGE"] = "execute"
argv = ["setpriv", "--reuid=10001", "--regid=10001", "--clear-groups", "--bounding-set=-all,+net_raw", "--inh-caps=+net_raw", "--ambient-caps=+net_raw", "--no-new-privs", "/usr/bin/python3", __file__, *sys.argv[1:]]
os.execvp(argv[0], argv)
