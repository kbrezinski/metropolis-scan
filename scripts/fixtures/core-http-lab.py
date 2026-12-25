#!/usr/bin/env python3
"""Disposable assessment fixture; never deploy outside an authorized local lab."""
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CANARY = "METROPOLIS_CONTROLLED_HTTP_LAB_EXPORT"

def fixed():
    return os.path.exists("/lab-state/remediated")

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        code, data = 200, {"service": "metropolis controlled IT lab", "real_client_data": False}
        if parsed.path == "/api/admin/export":
            if fixed() and self.headers.get("Authorization") != "Bearer lab-admin-fixture":
                code, data = 401, {"error": "administrator authentication required"}
            else:
                data = {"lab_export": CANARY, "records": ["harmless-lab-record"]}
        elif parsed.path == "/item":
            value = parse_qs(parsed.query).get("id", ["1"])[0]
            with sqlite3.connect(":memory:") as db:
                db.execute("CREATE TABLE items(id INTEGER, name TEXT)")
                db.executemany("INSERT INTO items VALUES(?,?)", [(1,"lab-pump-record"),(2,"lab-server-record")])
                try:
                    query = "SELECT name FROM items WHERE id="
                    rows = db.execute(query+"?", (value,)).fetchall() if fixed() else db.execute(query+value).fetchall()
                    data = {"items": [row[0] for row in rows]}
                except sqlite3.Error:
                    code, data = 400, {"error": "invalid item query"}
        elif parsed.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /api/admin/export\n"
            self.send_response(200);self.send_header("Content-Type","text/plain")
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        elif parsed.path not in ("/", "/health"):
            code, data = 404, {"error": "not found"}
        body = json.dumps(data,sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers();self.wfile.write(body)

ThreadingHTTPServer(("0.0.0.0",8080), Handler).serve_forever()
