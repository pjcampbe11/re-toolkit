"""dashboard/server.py: security checks, inputs validation, and every playbook end to end."""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from conftest import FIX, REPO

TOKEN = "test-token-for-the-suite"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = free_port()
    runs = tmp_path_factory.mktemp("runs")
    env = {k: v for k, v in os.environ.items() if k != "VT_API_KEY"}
    # The Windows-symbols playbook reads a symbol store with the PDB already in it
    # (tests/fixtures/pe/symbols), so it never touches the network.
    env["_NT_SYMBOL_PATH"] = f"srv*{FIX / 'pe' / 'symbols'}*https://msdl.microsoft.com/download/symbols"
    proc = subprocess.Popen([sys.executable, str(REPO / "dashboard" / "server.py"), "--port", str(port),
                             "--token", TOKEN, "--root", str(REPO), "--root", str(FIX.parent.parent), "--root", "/usr/bin",
                             "--runs", str(runs)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True)
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base}/static/style.css", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    yield base
    proc.terminate()
    proc.wait(timeout=5)


def call(base, path, body=None, headers=None, method=None):
    h = {"X-RE-Toolkit-Token": TOKEN}
    if body is not None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers=h, method=method or ("POST" if body is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = r.read()
            return r.status, (json.loads(data) if r.headers.get_content_type() == "application/json" else data.decode())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode()


# ---- security ---------------------------------------------------------------------------
def test_api_needs_the_token(server):
    assert call(server, "/api/status", headers={"X-RE-Toolkit-Token": "wrong"})[0] == 401
    req = urllib.request.Request(server + "/api/status")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 401


def test_index_needs_the_token_in_the_url(server):
    assert call(server, "/", headers={"X-RE-Toolkit-Token": ""})[0] == 403
    status, body = call(server, f"/?token={TOKEN}", headers={"X-RE-Toolkit-Token": ""})
    assert status == 200 and "RE Toolkit" in body


def test_dns_rebinding_host_header_is_refused(server):
    assert call(server, "/api/status", headers={"Host": "attacker.example"})[0] == 403


def test_post_needs_header_token_and_json(server):
    # token only in the URL: refused for POST
    req = urllib.request.Request(f"{server}/api/run?token={TOKEN}", data=b"{}",
                                 headers={"Content-Type": "application/json"}, method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 401
    # a form post, what a CSRF page can send without a preflight: refused
    req = urllib.request.Request(f"{server}/api/run", data=b"playbook=preflight",
                                 headers={"X-RE-Toolkit-Token": TOKEN, "Content-Type": "application/x-www-form-urlencoded"},
                                 method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 415


def test_security_headers(server):
    with urllib.request.urlopen(urllib.request.Request(server + "/api/status", headers={"X-RE-Toolkit-Token": TOKEN})) as r:
        assert "default-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Frame-Options"] == "DENY"


def test_paths_outside_roots_are_refused(server):
    status, body = call(server, "/api/run", {"playbook": "quick-triage", "inputs": {"capture": "/etc/passwd"}})
    assert status == 400 and "outside the allowed folders" in body["error"]
    status, body = call(server, "/api/browse?path=/etc")
    assert status == 400


def test_relative_paths_and_bad_values_are_refused(server):
    assert call(server, "/api/run", {"playbook": "quick-triage", "inputs": {"capture": "demo.har"}})[0] == 400
    assert call(server, "/api/run", {"playbook": "capture-cmd", "inputs": {"pid": "1; rm -rf /"}})[0] == 400
    assert call(server, "/api/run", {"playbook": "vt-plan", "inputs": {"hashes": ["nothex"]}})[0] == 400
    assert call(server, "/api/run", {"playbook": "no-such-playbook", "inputs": {}})[0] == 400


def test_missing_inputs_fail_before_anything_runs(server):
    status, body = call(server, "/api/run", {"playbook": "find-the-code", "inputs": {}})
    assert status == 400 and "needs a capture" in body["error"]


def test_live_virustotal_refused_without_server_side_key(server):
    status, body = call(server, "/api/run", {"playbook": "vt-live",
                                             "inputs": {"capture": str(FIX / "demo.har")}})
    assert status == 400 and "VT_API_KEY" in body["error"]


def test_run_file_view_cannot_escape_the_run_folder(server):
    status, run = call(server, "/api/run", {"playbook": "capture-cmd", "inputs": {}})
    assert status == 200
    wait(server, run["id"])
    assert call(server, f"/api/runs/{run['id']}/file?name=../../../etc/passwd")[0] == 404


# ---- playbooks ----------------------------------------------------------------------------
def wait(base, run_id, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        status, data = call(base, f"/api/runs/{run_id}/log?offset=0")
        if data["run"]["status"] not in ("queued", "running"):
            return data
        time.sleep(0.3)
    raise AssertionError("run did not finish")


PLAYBOOK_INPUTS = {
    "code-graph": {"apps": [str(FIX / "demo-app")]},
    "windows-symbols": {"apps": [str(FIX / "pe" / "demo.dll")]},
    # /usr/bin/true is a real x86-64 ELF capa can analyze in seconds.
    "binary-triage": {"apps": ["/usr/bin/true"]},
    "web-trace": {"capture": str(FIX / "web-case" / "upstream.pcap")},
    "web-trace-all": {"capture": str(FIX / "web-case" / "upstream.pcap")},
    "web-quick": {"capture": str(FIX / "web-case" / "upstream.pcap")},
}
DEFAULT_INPUTS = {"capture": str(FIX / "demo_tls_dsb.pcapng"),
                  "apps": [str(FIX / "demo-app"), str(FIX / "archives" / "sample.apk")], "pid": "4242"}
EXPECTED_FILES = {
    "full-trace": {"report.md", "requests.jsonl", "matches.md", "yara.txt", "hunt.yar", "vt_plan.json"},
    "quick-triage": {"requests.jsonl"},
    "find-the-code": {"requests.jsonl", "matches.md", "report.md", "unpacked/unpack-manifest.json"},
    "before-you-capture": {"yara.txt", "unpacked/unpack-manifest.json"},
    "package-deep-dive": {"yara.txt", "vt_plan.json"},
    "secrets-and-pinning": {"yara.txt"},
    "sdk-inventory": {"yara.txt"},
    "code-graph": {"graph-report.md"},
    "hunt-rule": {"hunt.yar", "yara.txt"},
    "vt-plan": {"vt_plan.json"},
    "preflight": set(),
    "capture-cmd": set(),
    "web-capture-cmd": set(),
    "web-trace": {"capture.pcapng", "assets-index.json", "browser-traffic.txt", "trace/report.md",
                  "trace/matches.json"},
    "web-trace-all": {"capture.pcapng", "trace/report.md", "trace/requests.jsonl"},
    "web-quick": {"requests.jsonl", "assets-index.json"},
    "model-review-preview": {"llm_prompts.jsonl"},
    "attack-map": {"mitre.md", "mitre.json", "attack-enterprise.json", "report.md"},
    "maltego-export": {"maltego.csv"},
    "binary-triage": {"yara.txt", "mitre.md"},
    "windows-symbols": {"pdb.jsonl"},
    "full-trace-deep": {"report.md", "mitre.md", "maltego.csv"},
}
NEEDS_CAPA = {"binary-triage", "full-trace-deep"}


def test_playbook_file_matches_the_tests(server):
    _, books = call(server, "/api/playbooks")
    assert {b["id"] for b in books} == set(EXPECTED_FILES) | {"vt-live", "model-review"}


@pytest.mark.parametrize("playbook", sorted(EXPECTED_FILES))
def test_playbook_runs_clean(server, playbook):
    if playbook in NEEDS_CAPA and not shutil.which("capa"):
        pytest.skip("capa not installed (CI installs it with setup_re.sh --only capa)")
    inputs = PLAYBOOK_INPUTS.get(playbook, DEFAULT_INPUTS)
    status, run = call(server, "/api/run", {"playbook": playbook, "inputs": inputs})
    assert status == 200, run
    data = wait(server, run["id"])
    assert data["run"]["status"] == "done", data["text"][-3000:]
    _, files = call(server, f"/api/runs/{run['id']}/files")
    names = {f["name"] for f in files}
    assert EXPECTED_FILES[playbook] <= names, names
    if playbook == "capture-cmd":
        assert "--pid 4242" in data["text"] and "never captures" in data["text"]
    if playbook == "web-capture-cmd":
        assert "tunnel_proxy.py" in data["text"] and "-SshTunnel" in data["text"]
    if playbook == "web-quick":
        # keys.log next to upstream.pcap was picked up without a key log input, and the
        # browser's own request (/update/check) was left out.
        _, reqs = call(server, f"/api/runs/{run['id']}/file?name=requests.jsonl")
        text = reqs if isinstance(reqs, str) else json.dumps(reqs)
        assert "/api/v1/pageview" in text and "/update/check" not in text
    if playbook == "web-trace-all":
        _, reqs = call(server, f"/api/runs/{run['id']}/file?name=trace/requests.jsonl")
        text = reqs if isinstance(reqs, str) else json.dumps(reqs)
        assert "/update/check" in text
    if playbook == "web-trace":
        _, matches = call(server, f"/api/runs/{run['id']}/file?name=trace/matches.json")
        assert "static/app.js" in json.dumps(matches)
    if playbook == "hunt-rule":
        _, yara = call(server, f"/api/runs/{run['id']}/file?name=yara.txt")
        assert "REToolkit_telemetry_demo_test" in yara
    if playbook == "code-graph":
        _, report = call(server, f"/api/runs/{run['id']}/file?name=graph-report.md")
        assert "sendTelemetry()" in report
        assert not (FIX / "demo-app" / "graphify-out").exists()   # user's tree untouched


def test_browser_cases_are_listed(server):
    """/api/cases finds capture_web.sh case folders under the roots, with their state."""
    _, cases = call(server, "/api/cases")
    fixture = [c for c in cases if c["path"].endswith("tests/fixtures/web-case")]
    assert fixture, cases
    c = fixture[0]
    assert c["capture"].endswith("upstream.pcap") and c["keylog"] and c["secrets"] > 0
    assert c["browser"] is True and c["urls"] and c["bytes"] > 1000


def test_status_lists_the_web_capture_tools(server):
    _, status = call(server, "/api/status")
    assert {"editcap", "tcpdump"} <= set(status["tools"])


def test_cancel(server):
    status, run = call(server, "/api/run", {"playbook": "full-trace", "inputs": DEFAULT_INPUTS})
    assert status == 200
    time.sleep(0.3)
    call(server, f"/api/runs/{run['id']}/cancel", {})
    data = wait(server, run["id"])
    assert data["run"]["status"] in ("cancelled", "done")   # it may finish before the cancel lands


def test_bad_playbook_file_is_rejected_at_start(tmp_path):
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps({"playbooks": [{"id": "x", "name": "x", "steps": [{"type": "shell", "cmd": "id"}]}]}))
    proc = subprocess.run([sys.executable, str(REPO / "dashboard" / "server.py"), "--playbooks", str(bad),
                           "--port", str(free_port())], capture_output=True, text=True, timeout=10)
    assert proc.returncode != 0 and "unknown step type 'shell'" in proc.stderr


# ---- model review ---------------------------------------------------------------------------
def start_server(tmp_path, env_extra, *flags):
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RE_TOOLKIT_LLM", "VT_API_KEY"))}
    env.update(env_extra)
    proc = subprocess.Popen([sys.executable, str(REPO / "dashboard" / "server.py"), "--port", str(port),
                             "--token", TOKEN, "--root", str(REPO), "--runs", str(tmp_path / "runs"), *flags],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True)
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base}/static/style.css", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    return proc, base


def test_model_review_playbook_with_a_local_model(tmp_path):
    from test_llm import Fake
    fake = Fake("ollama")
    proc, base = start_server(tmp_path, {"RE_TOOLKIT_LLM_PROVIDER": "ollama", "RE_TOOLKIT_LLM_MODEL": "qwen2.5:1.5b",
                                         "RE_TOOLKIT_LLM_BASE_URL": fake.url})
    try:
        _, status = call(base, "/api/status")
        assert status["llm"]["ready"] and status["llm"]["local"] and "key" not in json.dumps(status["llm"]).replace("key_set", "")
        code, run = call(base, "/api/run", {"playbook": "model-review", "inputs": DEFAULT_INPUTS})
        assert code == 200, run
        data = wait(base, run["id"])
        assert data["run"]["status"] == "done", data["text"][-2000:]
        _, report = call(base, f"/api/runs/{run['id']}/file?name=report.md")
        assert "## Model review (opinion, not a finding)" in report
        assert fake.requests, "the model was never called"
    finally:
        proc.terminate()
        fake.close()


def test_remote_model_refused_without_server_flag(tmp_path):
    proc, base = start_server(tmp_path, {"RE_TOOLKIT_LLM_PROVIDER": "anthropic", "RE_TOOLKIT_LLM_MODEL": "m",
                                         "ANTHROPIC_API_KEY": "x"})
    try:
        _, status = call(base, "/api/status")
        assert status["llm"]["local"] is False and status["llm"]["ready"] is False
        code, body = call(base, "/api/run", {"playbook": "model-review", "inputs": DEFAULT_INPUTS})
        assert code == 400 and "--allow-remote-llm" in body["error"]
    finally:
        proc.terminate()


def test_model_review_without_a_model_is_refused(server):
    code, body = call(server, "/api/run", {"playbook": "model-review", "inputs": DEFAULT_INPUTS})
    assert code == 400 and "RE_TOOLKIT_LLM_MODEL" in body["error"]
