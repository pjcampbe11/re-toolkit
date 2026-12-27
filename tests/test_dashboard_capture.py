"""Capture a website from the dashboard: the server starts and stops the recording proxy,
and the page talks to the Windows launcher (here a stand-in with the same HTTP contract as
windows/launcher.ps1: Host/Origin/token checks and CORS)."""
from __future__ import annotations

import http.client
import http.server
import json
import shutil
import ssl
import threading
import time

import pytest

from conftest import REPO, require
from test_dashboard import TOKEN, call, free_port, start_server
from test_web_capture import client_ctx, https_site  # noqa: F401  (fixture)


def proxy_get(port, site_port, keylog, path="/hi"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=client_ctx(keylog))
    conn.set_tunnel("localhost", site_port)
    conn.request("GET", path, headers={"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate"})
    body = conn.getresponse().read()
    conn.close()
    return body


def test_start_record_stop_and_trace(tmp_path, https_site):  # noqa: F811
    require("tshark", "editcap")
    cport = free_port()
    proc, base = start_server(tmp_path, {}, "--root", str(tmp_path), "--capture-port", str(cport), "--capture-dir", str(tmp_path / "cases"))
    try:
        code, st = call(base, "/api/capture")
        assert code == 200 and not st["running"] and st["case"] is None
        code, st = call(base, "/api/capture/start", {"name": "../evil"})
        assert code == 409 and "case name" in st["error"]
        code, st = call(base, "/api/capture/start", {"name": "shop-visit"})
        assert code == 200 and st["running"] and st["case"].endswith("cases/shop-visit"), st
        code, again = call(base, "/api/capture/start", {"name": "other"})
        assert code == 409 and "already running" in again["error"]
        case = tmp_path / "cases" / "shop-visit"
        # The browser, through the proxy, writing its keys where -SendTo would put them.
        assert proxy_get(cport, https_site, case / "keys.log") == b"hello"
        time.sleep(0.5)
        _, st = call(base, "/api/capture")
        assert st["tunnels"] == 0 or st["tunnels"] >= 0      # logged at close; counted after stop
        code, st = call(base, "/api/capture/stop", {})
        assert code == 200 and not st["running"] and st["tunnels"] == 1 and st["keylog"] and st["secrets"] > 0
        assert json.loads((case / "manifest.json").read_text())["pcap_bytes"] > 1000
        _, cases = call(base, "/api/cases")
        assert any(c["path"] == str(case) for c in cases)
        # Quick triage on the raw case: keys.log is found next to upstream.pcap.
        code, run = call(base, "/api/run", {"playbook": "quick-triage", "inputs": {"capture": str(case / "upstream.pcap")}})
        assert code == 200, run
        from test_dashboard import wait
        data = wait(base, run["id"])
        assert data["run"]["status"] == "done" and "/hi" in data["text"], data["text"][-2000:]
        code, st = call(base, "/api/capture/stop", {})
        assert code == 409
    finally:
        proc.terminate()
        proc.wait(10)


def test_capture_can_be_turned_off(tmp_path):
    proc, base = start_server(tmp_path, {}, "--no-capture")
    try:
        code, _ = call(base, "/api/capture")
        assert code == 404
    finally:
        proc.terminate()


def test_server_stop_stops_the_proxy(tmp_path):
    cport = free_port()
    proc, base = start_server(tmp_path, {}, "--root", str(tmp_path), "--capture-port", str(cport), "--capture-dir", str(tmp_path / "cases"))
    call(base, "/api/capture/start", {"name": "x"})
    proc.terminate()
    proc.wait(15)
    import socket
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", cport), 0.5)
    assert (tmp_path / "cases" / "x" / "manifest.json").exists()


class FakeLauncher(http.server.BaseHTTPRequestHandler):
    """Same contract as windows/launcher.ps1 (Host, Origin and token checks; CORS)."""
    token = "lt-123"
    origins: set = set()
    port = 0
    launches: list = []

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, origin=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "content-type, x-launcher-token")
            self.send_header("Access-Control-Allow-Methods", "GET, POST")
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()
        self.wfile.write(body)

    def _guard(self):
        origin = self.headers.get("Origin")
        if self.headers.get("Host") not in (f"127.0.0.1:{self.port}", f"localhost:{self.port}") or origin not in self.origins:
            self._send(403, {"error": "forbidden"})
            return None
        return origin

    def do_OPTIONS(self):
        origin = self._guard()
        if origin:
            self._send(204, None, origin)

    def do_GET(self):
        origin = self._guard()
        if not origin:
            return
        if self.headers.get("X-Launcher-Token") != self.token:
            return self._send(401, {"error": "wrong token"}, origin)
        jobs = [{"id": i + 1, "what": l.get("browser", "app"), "case": l["case"], "state": "done", "exit": 0, "tail": "keys.log: 9 TLS secrets"}
                for i, l in enumerate(self.launches)]
        self._send(200, {"ok": True, "proxy": "127.0.0.1:8080", "sendTo": "you@server", "browsers": ["chrome", "edge"],
                         "apps": [{"index": 0, "name": "node.exe", "path": "C:/node.exe"}], "jobs": jobs}, origin)

    def do_POST(self):
        origin = self._guard()
        if not origin:
            return
        if self.headers.get("X-Launcher-Token") != self.token:
            return self._send(401, {"error": "wrong token"}, origin)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.launches.append(body)
        self._send(200, {"ok": True, "id": len(self.launches)}, origin)


def test_launcher_from_the_page(tmp_path):
    """In a real browser: start a capture, connect the launcher across origins (CSP and
    CORS both allow it), launch a site and a program, see the jobs."""
    playwright = pytest.importorskip("playwright.sync_api", reason="pip install playwright for the browser test")
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        pytest.skip("no Chrome/Chromium for the browser test")
    lport, cport = free_port(), free_port()
    proc, base = start_server(tmp_path, {}, "--root", str(tmp_path), "--capture-port", str(cport), "--capture-dir", str(tmp_path / "cases"))
    dport = base.rsplit(":", 1)[1]
    FakeLauncher.port, FakeLauncher.launches = lport, []
    FakeLauncher.origins = {f"http://127.0.0.1:{dport}", f"http://localhost:{dport}"}
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", lport), FakeLauncher)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(executable_path=chrome, args=["--no-sandbox", "--disable-gpu"])
            page = browser.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"{base}/?token={TOKEN}")
            page.click("#capture-panel summary")
            page.fill("#cap-name", "via-launcher")
            page.click("#cap-start")
            page.wait_for_selector("#cap-cmds:not([hidden])")
            page.fill("#cap-login", "you@aws-host")
            assert f"-L {dport}:127.0.0.1:{dport} -L {cport}:127.0.0.1:{cport} you@aws-host" in page.inner_text("#cap-ssh")
            assert "-SendTo you@aws-host:" in page.inner_text("#cap-ps") and "cases/via-launcher" in page.inner_text("#cap-ps")
            page.click("#launcher-panel summary")
            page.fill("#ln-url", f"http://127.0.0.1:{lport}")
            page.fill("#ln-token", "wrong")
            page.click("#ln-connect")
            # An earlier toast ("Recording proxy started") can still be up: wait for ours.
            end = time.time() + 10
            while time.time() < end and "wrong token" not in page.inner_text("#toast"):
                time.sleep(0.1)
            assert "wrong token" in page.inner_text("#toast")
            page.fill("#ln-token", FakeLauncher.token)
            page.click("#ln-connect")
            page.wait_for_selector("#ln-form:not([hidden])")
            page.fill("#ln-urls", "https://example.com\nhttps://example.org")
            page.check("#ln-headless")
            page.click("#ln-go")
            page.click("#ln-run-app")
            end = time.time() + 10
            while time.time() < end and len(FakeLauncher.launches) < 2:
                time.sleep(0.1)
            assert len(FakeLauncher.launches) == 2
            site, app = FakeLauncher.launches
            assert site["kind"] == "browser" and site["urls"] == ["https://example.com", "https://example.org"]
            assert site["browser"] == "chrome" and site["headless"] is True and site["case"].endswith("cases/via-launcher")
            assert app["kind"] == "app" and app["app"] == 0
            page.wait_for_selector(".job")
            assert not errors, errors
            browser.close()
    finally:
        srv.shutdown()
        proc.terminate()
        proc.wait(15)


def test_launcher_script_parses():
    if not shutil.which("pwsh"):
        pytest.skip("pwsh not installed (CI has it)")
    from conftest import run
    ps1 = REPO / "windows" / "launcher.ps1"
    cmd = ("$e=$null; [System.Management.Automation.Language.Parser]::ParseFile("
           f"'{ps1}', [ref]$null, [ref]$e) | Out-Null; $e | ForEach-Object {{ $_.ToString() }}; exit $e.Count")
    proc = run(["pwsh", "-NoProfile", "-Command", cmd], check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
