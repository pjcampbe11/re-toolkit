#!/usr/bin/env python3
"""tests/fixtures/make_web_case.py - rebuild tests/fixtures/web-case/.

A browser case folder as capture_web.sh + windows/capture-web.ps1 leave it, made
without a browser: a local HTTPS server serves web-site/, and a Python client plays the
browser through scripts/tunnel_proxy.py (which records upstream.pcap), writing its TLS
keys to keys.log like SSLKEYLOGFILE does. The client sends what a page load sends:

  GET /                   navigation      (Sec-Fetch-Mode: navigate)
  GET /static/app.js      the page's script (Sec-Fetch-Site: same-origin, Referer)
  POST /api/v1/pageview   what app.js sends (Sec-Fetch-Site: same-origin, Origin)
  GET /update/check?v=1   the browser's own housekeeping: no fetch metadata

Run from the repo root:  python3 tests/fixtures/make_web_case.py
Needs: openssl (for a throwaway certificate). Nothing is sent off this machine.
"""
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SITE = HERE / "web-site"
OUT = HERE / "web-case"


class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(SITE), **kw)

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/update/"):
            body = b'{"latest":"1.0"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    work = Path(tempfile.mkdtemp())
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", work / "k.pem", "-out", work / "c.pem"],
                       check=True, capture_output=True)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", free_port()), Handler)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(work / "c.pem", work / "k.pem")
        httpd.socket = sctx.wrap_socket(httpd.socket, server_side=True)
        site_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        if OUT.exists():
            shutil.rmtree(OUT)
        OUT.mkdir()
        proxy_port = free_port()
        proxy = subprocess.Popen([sys.executable, REPO / "scripts" / "tunnel_proxy.py", "--port", str(proxy_port),
                                  "--pcap", OUT / "upstream.pcap", "--log", work / "tunnels.jsonl"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", proxy_port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

        cctx = ssl.create_default_context()
        cctx.check_hostname = False
        cctx.verify_mode = ssl.CERT_NONE
        cctx.keylog_filename = str(OUT / "keys.log")
        origin = f"https://localhost:{site_port}"
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DemoBrowser/1.0"

        def send(method, path, headers, body=None):
            conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=cctx)
            conn.set_tunnel("localhost", site_port)
            conn.request(method, path, body=body, headers={"User-Agent": ua, **headers})
            conn.getresponse().read()
            conn.close()

        send("GET", "/", {"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
        send("GET", "/static/app.js", {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors",
                                       "Sec-Fetch-Dest": "script", "Referer": origin + "/"})
        send("POST", "/api/v1/pageview",
             {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
              "Origin": origin, "Referer": origin + "/", "Content-Type": "application/json", "X-Shop-Build": "demo"},
             json.dumps({"visitor_id": "v-123", "screen_width": 1280, "page": "/"}))
        send("GET", "/update/check?v=1", {})

        proxy.terminate()
        proxy.wait(10)
        httpd.shutdown()
        (OUT / "case.json").write_text(json.dumps({"kind": "web", "mode": "fixture", "program": "make_web_case.py",
                                                   "browser": True, "urls": [origin + "/"]}, indent=2) + "\n")
        print(f"wrote {OUT}: {', '.join(sorted(p.name for p in OUT.iterdir()))}")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
