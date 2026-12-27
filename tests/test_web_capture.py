"""Browser capture from another machine: tunnel_proxy.py, capture_web.sh, web_assets.py,
trace_web.sh, the page/browser split in requests_from_pcap.py, and capture-web.ps1.

The live path (a real browser on Windows) is covered by docs/web-capture.md's "How this
was verified"; here every piece runs for real against a local HTTPS server, through the
proxy, with the client writing its TLS keys like SSLKEYLOGFILE does.
"""
from __future__ import annotations

import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import FIX, PY, REPO, SCRIPTS, jsonl, require, run, script

sys.path.insert(0, str(SCRIPTS))
import requests_from_pcap  # noqa: E402
import tunnel_proxy  # noqa: E402
import web_assets  # noqa: E402

WEB_CASE = FIX / "web-case"


# ---- helpers ---------------------------------------------------------------------------
def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port: int, timeout: float = 10) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"nothing listening on {port}")


BIG = (b"// big bundle\n" + b"var chunk = '" + b"x" * 200 + b"';\n") * 6000   # ~1.3 MB, many segments


class Site(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body, ctype = (BIG, "application/javascript") if self.path.startswith("/big.js") else (b"hello", "text/plain")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def https_site(tmp_path_factory):
    require("openssl")
    d = tmp_path_factory.mktemp("site")
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
         "-keyout", d / "k.pem", "-out", d / "c.pem"])
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "c.pem", d / "k.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


@pytest.fixture()
def proxy(tmp_path):
    port = free_port()
    proc = subprocess.Popen([PY, SCRIPTS / "tunnel_proxy.py", "--port", str(port), "--pcap", tmp_path / "up.pcap",
                             "--log", tmp_path / "tunnels.jsonl", "--stop-file", tmp_path / "stop"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    wait_port(port)
    yield port, tmp_path
    if proc.poll() is None:
        proc.terminate()
        proc.wait(10)


def stop_proxy(tmp_path: Path) -> None:
    (tmp_path / "stop").touch()
    end = time.time() + 10
    while time.time() < end:
        if (tmp_path / "tunnels.jsonl").exists() and (tmp_path / "tunnels.jsonl").read_text().strip():
            time.sleep(1)  # the watcher polls every 0.5 s
            return
        time.sleep(0.1)


def client_ctx(keylog: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.keylog_filename = str(keylog)
    return ctx


# ---- the proxy -------------------------------------------------------------------------
def test_connect_tunnel_is_recorded_losslessly(https_site, proxy):
    """A 1.3 MB download through CONNECT comes back byte-identical out of the pcap."""
    require("tshark", "editcap")
    port, d = proxy
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=client_ctx(d / "keys.log"))
    conn.set_tunnel("localhost", https_site)
    conn.request("GET", "/big.js")
    got = conn.getresponse().read()
    conn.close()
    assert got == BIG
    stop_proxy(d)
    run(["editcap", "-F", "pcapng", "--inject-secrets", f"tls,{d / 'keys.log'}", d / "up.pcap", d / "cap.pcapng"])
    lost = run(["tshark", "-n", "-r", d / "cap.pcapng", "-Y", "tcp.analysis.lost_segment"]).stdout
    assert lost.strip() == ""
    script("web_assets.py", d / "cap.pcapng", "--out", d / "assets")
    assert (d / "assets" / f"localhost_{https_site}" / "big.js").read_bytes() == BIG
    tunnels = jsonl((d / "tunnels.jsonl").read_text())
    assert tunnels[0]["kind"] == "connect" and tunnels[0]["ok"] and tunnels[0]["bytes_down"] > len(BIG)


def test_socks5_and_health_check(https_site, proxy):
    port, d = proxy
    # Health check: answered by the proxy itself and not logged.
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(b"GET http://tunnel-proxy.check/ HTTP/1.1\r\nHost: tunnel-proxy.check\r\n\r\n")
    assert b"tunnel_proxy" in s.recv(512)
    s.close()
    # A bare port probe (connect, close) is not logged either.
    socket.create_connection(("127.0.0.1", port)).close()
    # SOCKS5 CONNECT by host name, then TLS through it.
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    name = b"localhost"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + https_site.to_bytes(2, "big"))
    assert s.recv(10)[:2] == b"\x05\x00"
    tls = client_ctx(d / "keys.log").wrap_socket(s, server_hostname="localhost")
    tls.sendall(b"GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    data = b""
    while chunk := tls.recv(4096):
        data += chunk
    tls.close()
    assert data.endswith(b"hello")
    stop_proxy(d)
    tunnels = jsonl((d / "tunnels.jsonl").read_text())
    assert [t["kind"] for t in tunnels] == ["socks5"]


def test_non_loopback_listen_needs_allow_remote():
    proc = script("tunnel_proxy.py", "--listen", "0.0.0.0", "--port", str(free_port()), check=False)
    assert proc.returncode != 0 and "--allow-remote" in proc.stderr


def test_recorder_writes_valid_ipv6_packets(tmp_path):
    """Windows PCs often reach sites over IPv6; checksums and addresses must be right."""
    require("tshark")
    rec = tunnel_proxy.StreamRecorder(str(tmp_path / "v6.pcap"))
    flow = rec.open(("2001:db8::1%5", 50000), ("2001:db8::2", 80))
    rec.data(flow, True, b"GET /a.js HTTP/1.1\r\nHost: v6.test\r\n\r\n")
    rec.data(flow, False, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    rec.close(flow)
    rec.fh.close()
    out = run(["tshark", "-n", "-r", tmp_path / "v6.pcap", "-o", "tcp.check_checksum:TRUE",
               "-T", "fields", "-e", "ipv6.src", "-e", "tcp.checksum.status", "-e", "http.request.uri"]).stdout
    rows = [line.split("\t") for line in out.splitlines()]
    assert len(rows) == 8 and {r[1] for r in rows} == {"1"}          # 1 = checksum good
    assert any(r[2] == "/a.js" for r in rows) and rows[0][0] == "2001:db8::1"
    assert tunnel_proxy.fmt_addr(("2001:db8::1", 443, 0, 0)) == "[2001:db8::1]:443"


# ---- page vs browser -------------------------------------------------------------------
@pytest.mark.parametrize("headers,expected", [
    ({"sec-fetch-site": "same-origin", "referer": "https://shop.test/cart"}, ("page", "https://shop.test")),
    ({"sec-fetch-site": "cross-site", "origin": "https://news.test"}, ("page", "https://news.test")),
    ({"sec-fetch-site": "none", "sec-fetch-mode": "navigate"}, ("page", None)),
    ({"sec-fetch-site": "none", "sec-fetch-mode": "no-cors"}, ("other", None)),   # browser housekeeping
    ({"user-agent": "okhttp/4"}, ("other", None)),                                 # a native app
])
def test_initiator(headers, expected):
    rec = requests_from_pcap.finish({"path": "/x"}, b"", headers, 0)
    assert (rec["initiator"], rec["page_origin"]) == expected


# ---- assets ----------------------------------------------------------------------------
def test_safe_names_and_types():
    assert str(web_assets.safe_name("cdn.test", "/../../etc/passwd")) == "cdn.test/etc/passwd"
    assert str(web_assets.safe_name("a.test", "/")) == "a.test/index"
    assert str(web_assets.safe_name("a.test", "/app.js?v=3")).startswith("a.test/app.q")
    assert web_assets.wanted("application/javascript", "/x", False)
    assert web_assets.wanted("application/json", "/config.json", False)
    assert not web_assets.wanted("application/json", "/api/user", False)   # API answer, not code
    assert not web_assets.wanted("image/png", "/a.png", False)


# ---- the committed case ----------------------------------------------------------------
def test_trace_web_on_the_fixture_case(tmp_path):
    require("tshark", "editcap", "yara")
    out = tmp_path / "res"
    proc = script("trace_web.sh", WEB_CASE, "--out", out, "--no-rea")
    assert "1 requests, 1 carry data" in proc.stdout            # the browser's own request, split off
    assert "/static/app.js" in proc.stdout and "2 code files saved" in proc.stdout
    matches = (out / "trace" / "matches.json").read_text()
    assert "static/app.js" in matches
    reqs = jsonl((out / "trace" / "requests.jsonl").read_text())
    assert {r["path"] for r in reqs} == {"/", "/static/app.js", "/api/v1/pageview"}
    assert "/update/check" in (out / "browser-traffic.txt").read_text()
    assert not (WEB_CASE / "capture.pcapng").exists()          # --out kept the fixture clean


def test_trace_web_include_browser(tmp_path):
    require("tshark", "editcap", "yara")
    proc = script("trace_web.sh", WEB_CASE, "--out", tmp_path / "res", "--no-rea", "--include-browser")
    assert "/update/check" in proc.stdout


def test_trace_web_without_keys_says_so(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    shutil.copy(WEB_CASE / "upstream.pcap", case)
    proc = script("trace_web.sh", case, check=False)
    assert proc.returncode != 0 and "keys.log" in proc.stderr


# ---- capture_web.sh --------------------------------------------------------------------
def test_capture_web_dry_run_and_guards():
    out = script("capture_web.sh", "--dry-run", "--case", "/tmp/x").stdout
    assert "tunnel_proxy.py" in out and "--pcap /tmp/x/upstream.pcap" in out and "tcpdump" not in out
    out = script("capture_web.sh", "--dry-run", "--no-proxy", "--case", "/tmp/x").stdout
    assert "tcpdump -i any" in out and "tunnel_proxy" not in out
    proc = script("capture_web.sh", "--listen", "0.0.0.0", check=False)
    assert proc.returncode != 0 and "--allow-remote" in proc.stderr


def test_capture_web_records_without_root(https_site, tmp_path):
    """The default mode needs no root: proxy up, a tunnel, a clean stop, a manifest."""
    require("tshark")
    port = free_port()
    case = tmp_path / "case"
    proc = subprocess.Popen(["bash", SCRIPTS / "capture_web.sh", "--case", case, "--port", str(port),
                             "--duration", "6"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    wait_port(port)
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=client_ctx(case / "keys.log"))
    conn.set_tunnel("localhost", https_site)
    conn.request("GET", "/hi")
    assert conn.getresponse().read() == b"hello"
    conn.close()
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0, out
    manifest = json.loads((case / "manifest.json").read_text())
    assert manifest["mode"] == "recording proxy" and manifest["pcap_bytes"] > 1000
    assert oct((case).stat().st_mode & 0o777) == "0o700"
    assert "keys.log is already there" in out


# ---- capture-web.ps1 -------------------------------------------------------------------
def test_powershell_script_parses():
    """Syntax check with PowerShell's own parser (pwsh ships on GitHub's Ubuntu runners)."""
    if not shutil.which("pwsh"):
        pytest.skip("pwsh not installed (CI has it)")
    ps1 = REPO / "windows" / "capture-web.ps1"
    cmd = ("$e=$null; [System.Management.Automation.Language.Parser]::ParseFile("
           f"'{ps1}', [ref]$null, [ref]$e) | Out-Null; $e | ForEach-Object {{ $_.ToString() }}; exit $e.Count")
    proc = run(["pwsh", "-NoProfile", "-Command", cmd], check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_powershell_script_is_51_safe():
    """Windows PowerShell 5.1 is what every Windows PC has: none of 7.x's syntax."""
    import re
    code = []
    for line in (REPO / "windows" / "capture-web.ps1").read_text().splitlines():
        line = line.split(" # ")[0] if not line.lstrip().startswith("#") else ""
        # Drop string literals: '&&' inside a bash command sent to WSL/SSH is fine.
        code.append(re.sub(r"'[^']*'|\"[^\"]*\"", "''", line))
    text = "\n".join(code)
    for bad in ("&&", "||", " ?? ", "?.", "-Parallel", "ForEach-Object -Parallel"):
        assert bad not in text, bad
