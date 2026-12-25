#!/usr/bin/env python3
"""Exercise existing SSH/SMB libraries through ARTEX's script executor."""
import base64
import io
import json
import sys
import os
import socket
import socks
from urllib.parse import urlsplit
import paramiko
from impacket.smbconnection import SMBConnection, SessionError

p=json.load(sys.stdin)
proxy=urlsplit(os.environ.get("ALL_PROXY",""))
if proxy.scheme not in ("socks5","socks5h") or not proxy.hostname:
    raise RuntimeError("ARTEX sandbox SOCKS proxy required for this lab check")
socks.set_default_proxy(socks.SOCKS5,proxy.hostname,proxy.port or 1080,rdns=True)
socket.socket=socks.socksocket
result={"protocol":p["protocol"],"host":p["host"],"authenticated":False}
try:
    if p["protocol"] == "ssh":
        client=paramiko.SSHClient()
        kind,encoded=p["host_public_key"].split()[:2]
        key=paramiko.Ed25519Key(data=base64.b64decode(encoded))
        client.get_host_keys().add("[%s]:2222" % p["host"],kind,key)
        client.connect(p["host"],port=2222,username=p["username"],password=p["password"],allow_agent=False,look_for_keys=False,timeout=10,auth_timeout=10,banner_timeout=10)
        _,out,err=client.exec_command("id -un; cat /lab-share/canary.txt",timeout=10)
        result.update(authenticated=True,exit_code=out.channel.recv_exit_status(),output=out.read().decode(),stderr=err.read().decode(),host_key_pinned=True)
        client.close()
    elif p["protocol"] == "smb":
        client=SMBConnection(p["host"],p["host"],sess_port=4455,timeout=10)
        client.login(p["username"],p["password"])
        names=[item.get_longname() for item in client.listPath("LAB","*")]
        content=io.BytesIO()
        client.getFile("LAB","canary.txt",content.write)
        result.update(authenticated=True,files=names,output=content.getvalue().decode())
        client.logoff()
        client.close()
    else:
        raise ValueError("unknown protocol")
except Exception as error:
    result["error_type"]=type(error).__name__
    result["diagnostic"]=str(error).replace(p["password"],"<redacted>")
    if isinstance(error,SessionError): result["smb_status"]=error.getErrorCode()
print(json.dumps(result))
