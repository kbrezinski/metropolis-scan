#!/bin/sh
# Runs the OT identification checks against the simulated controller on loopback.
set -eu
export PYTHONUNBUFFERED=1
python /ot-lab.py > /tmp/lab.log 2>&1 &
lab=$!
for _ in $(seq 30); do
  python -c 'import socket
for p in (502, 4840, 20000): socket.create_connection(("127.0.0.1", p), 1).close()' 2>/dev/null && break
  sleep 1
done
nmap -Pn -n -sT -p 502,4840,20000 --script modbus-info,opcua-info,dnp3-info 127.0.0.1 | tee /tmp/scan.txt
kill "$lab"
for wanted in "Product code: BMXP342020" "Revision: 3.20" "Application: SIMULATED Water Plant OPC UA" "Outstation address: 10"; do
  grep -q "$wanted" /tmp/scan.txt || { echo "missing from scan: $wanted"; cat /tmp/lab.log; exit 1; }
done
if grep WRITE_ATTEMPT /tmp/lab.log; then echo "a check tried to write"; exit 1; fi
nmap -Pn -n -sT -sV -p 4840 127.0.0.1 >/dev/null
echo "OT checks passed on $(nmap --version | head -1)"
