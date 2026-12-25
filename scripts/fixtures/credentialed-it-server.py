#!/usr/bin/env python3
"""Real SSH and SMB services for a disposable authorized credential test."""
import json
import logging
import subprocess
import threading
from impacket.smbserver import SimpleSMBServer
from impacket.ntlm import compute_lmhash, compute_nthash

with open("/lab-credentials.json") as source:
    account = json.load(source)
subprocess.run(["chpasswd"], input=account["username"]+":"+account["password"]+"\n", text=True, check=True)
subprocess.run(["ssh-keygen", "-A"], check=True, stdout=subprocess.DEVNULL)
sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-p", "2222", "-o", "PasswordAuthentication=yes", "-o", "PermitRootLogin=no", "-o", "UsePAM=no", "-o", "LogLevel=ERROR"])
logging.disable(logging.CRITICAL)
server = SimpleSMBServer(listenAddress="0.0.0.0", listenPort=4455)
server.setSMB2Support(True)
server.addShare("LAB", "/lab-share", "Disposable lab evidence", readOnly="yes")
server.addCredential(account["username"], 0, compute_lmhash(account["password"]), compute_nthash(account["password"]))
threading.Thread(target=server.start, daemon=True).start()
sshd.wait()
