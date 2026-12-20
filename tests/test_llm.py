"""llm_review.py against fake Ollama, OpenAI-compatible and Anthropic servers.

The fakes check what a real server would: the URL, the headers (key placement,
anthropic-version), and the payload shape. They also record every request body, so
the tests can prove what left the machine: field names yes, values no, secrets never.
A real local model is exercised in CI (the llm job runs Ollama with a small model).
"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import FIX, REPO, script

sys.path.insert(0, str(REPO / "scripts"))
import llm_review  # noqa: E402

GOOD = {"verdict": "confirmed", "location": "src/telemetry.js:31", "function": "sendTelemetry",
        "trigger": "called from main() at startup",
        "field_sources": [{"field": "device_id", "source": "deviceId argument from main()"}],
        "reasoning": "builds POST /v1/collect with these fields", "next_step": "none"}


class Fake:
    """A tiny HTTP server that answers like one provider and records requests."""

    def __init__(self, kind, answer=GOOD, fail_first=None, status=200):
        self.kind, self.answer, self.fail_first, self.status = kind, answer, fail_first, status
        self.requests = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                # Header names are case-insensitive (urllib sends "X-api-key"): store lower-case.
                fake.requests.append({"path": self.path, "body": body,
                                      "headers": {k.lower(): v for k, v in self.headers.items()}})
                if fake.status != 200:
                    return self._send(fake.status, {"error": {"message": "nope"}})
                if fake.fail_first and len(fake.requests) == 1:
                    return self._send(400, {"error": {"message": f"unsupported field {fake.fail_first}"}})
                text = fake.answer if isinstance(fake.answer, str) else json.dumps(fake.answer)
                if fake.kind == "ollama":
                    assert self.path == "/api/chat"
                    return self._send(200, {"model": body["model"], "done": True,
                                            "message": {"role": "assistant", "content": text}})
                if fake.kind == "openai":
                    assert self.path == "/v1/chat/completions"
                    return self._send(200, {"choices": [{"message": {"role": "assistant", "content": text}}]})
                if fake.kind == "anthropic":
                    assert self.path == "/v1/messages"
                    return self._send(200, {"type": "message", "content": [{"type": "text", "text": text}],
                                            "stop_reason": "end_turn"})

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


@pytest.fixture(scope="module")
def trace_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("llm") / "trace"
    script("trace.sh", "--pcap", FIX / "demo_tls_dsb.pcapng", "--app", FIX / "demo-app", "--out", out, "--no-rea")
    return out


def run_review(trace, *args, env=None):
    base = {k: v for k, v in os.environ.items()
            if not k.startswith(("RE_TOOLKIT_LLM", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"))}
    base.update(env or {})
    return subprocess.run([sys.executable, str(REPO / "scripts" / "llm_review.py"), str(trace),
                           "--app", str(FIX / "demo-app"), *args], capture_output=True, text=True, env=base)


def all_sent(fake) -> str:
    return json.dumps([r["body"] for r in fake.requests])


# ---- each backend speaks its own protocol -----------------------------------------------
def test_ollama(trace_dir):
    fake = Fake("ollama")
    try:
        proc = run_review(trace_dir, "--provider", "ollama", "--base-url", fake.url, "--model", "qwen2.5:1.5b")
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    first = fake.requests[0]["body"]
    assert first["model"] == "qwen2.5:1.5b" and first["stream"] is False
    assert first["format"]["required"] == llm_review.SCHEMA["required"]     # schema enforced
    assert first["messages"][0]["role"] == "system"
    review = json.loads((trace_dir / "llm_review.json").read_text())
    assert review["local"] is True and len(review["results"]) == 3
    tele = next(r for r in review["results"] if r["request"] == "frame 21")
    assert tele["answer"]["verdict"] == "confirmed" and "location_note" not in tele["answer"]


def test_openai_compatible_with_key_in_bearer_header(trace_dir):
    fake = Fake("openai")
    try:
        proc = run_review(trace_dir, "--provider", "openai", "--base-url", fake.url + "/v1", "--model", "m",
                          env={"OPENAI_API_KEY": "sk-test-not-real"})
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    r = fake.requests[0]
    assert r["headers"]["authorization"] == "Bearer sk-test-not-real"
    assert r["body"]["response_format"] == {"type": "json_object"}
    assert "sk-test-not-real" not in proc.stdout + proc.stderr
    assert "sk-test-not-real" not in (trace_dir / "llm_review.json").read_text()


def test_openai_compatible_local_server_needs_no_key(trace_dir):
    fake = Fake("openai")
    try:
        proc = run_review(trace_dir, "--provider", "openai", "--base-url", fake.url + "/v1", "--model", "local")
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    assert "authorization" not in fake.requests[0]["headers"]


def test_anthropic_headers_and_schema(trace_dir):
    fake = Fake("anthropic")
    try:
        proc = run_review(trace_dir, "--provider", "anthropic", "--base-url", fake.url, "--model", "claude-sonnet-5-5",
                          env={"ANTHROPIC_API_KEY": "ak-test-not-real"})
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    r = fake.requests[0]
    assert r["headers"]["x-api-key"] == "ak-test-not-real"
    assert r["headers"]["anthropic-version"] == "2026-10-21"
    assert "temperature" not in r["body"]                       # removed in 2026-10-21
    assert r["body"]["output_config"]["format"]["type"] == "json_schema"
    assert r["body"]["system"].startswith("You review evidence")


def test_retry_without_optional_fields_on_400(trace_dir):
    fake = Fake("openai", fail_first="response_format")
    try:
        proc = run_review(trace_dir, "--provider", "openai", "--base-url", fake.url + "/v1", "--model", "m",
                          "--max-requests", "1")
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    assert "response_format" in fake.requests[0]["body"]
    assert "response_format" not in fake.requests[1]["body"] and "temperature" not in fake.requests[1]["body"]


def test_bad_key_stops_the_run(trace_dir):
    fake = Fake("anthropic", status=401)
    try:
        proc = run_review(trace_dir, "--provider", "anthropic", "--base-url", fake.url, "--model", "x",
                          env={"ANTHROPIC_API_KEY": "ak-wrong"})
    finally:
        fake.close()
    assert len(fake.requests) == 1                       # no hammering with a bad key
    assert "refused the key" in proc.stderr


# ---- what leaves the machine --------------------------------------------------------------
def test_no_captured_values_are_sent(tmp_path, trace_dir):
    """Even if requests.jsonl holds body previews (requests_from_pcap.py --preview), only
    names, paths and code excerpts go to the model: never captured values."""
    t = tmp_path / "trace"
    t.mkdir()
    rows = [json.loads(x) for x in (trace_dir / "requests.jsonl").read_text().splitlines()]
    for r in rows:
        r["body_preview"] = "CAPTURED-VALUE-MUST-NOT-LEAVE"
    (t / "requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (t / "matches.json").write_text((trace_dir / "matches.json").read_text())
    fake = Fake("ollama")
    try:
        proc = run_review(t, "--provider", "ollama", "--base-url", fake.url, "--model", "m")
    finally:
        fake.close()
    assert proc.returncode == 0, proc.stderr
    sent = all_sent(fake)
    assert "CAPTURED-VALUE-MUST-NOT-LEAVE" not in sent
    assert "body_sha256" not in sent and "tcp_stream" not in sent
    assert "device_id" in sent and "/v1/collect" in sent          # names and paths do go


def test_secrets_in_code_are_redacted(tmp_path, trace_dir):
    app = tmp_path / "app"
    (app / "src").mkdir(parents=True)
    fake_key = "AK" + "IA" + "Z" * 16
    (app / "src" / "telemetry.js").write_text(
        (FIX / "demo-app" / "src" / "telemetry.js").read_text().replace("'inst-7f3a'", f"'{fake_key}'"))
    t = tmp_path / "trace"
    t.mkdir()
    (t / "requests.jsonl").write_text((trace_dir / "requests.jsonl").read_text())
    (t / "matches.json").write_text(script("match_source.py", t / "requests.jsonl", app, "--only-data").stdout)
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "llm_review.py"), str(t), "--app", str(app),
                           "--dry-run"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    prompts = (t / "llm_prompts.jsonl").read_text()
    assert fake_key not in prompts and "[REDACTED:aws-access-key-id]" in prompts
    assert "2 secret(s) redacted" in proc.stdout   # the file is a candidate for two requests


def test_remote_endpoint_needs_allow_remote(trace_dir):
    proc = run_review(trace_dir, "--provider", "openai", "--base-url", "https://api.example.com/v1",
                      "--model", "m", env={"OPENAI_API_KEY": "x"})
    assert proc.returncode != 0 and "--allow-remote" in proc.stderr
    proc = run_review(trace_dir, "--provider", "anthropic", "--model", "m", env={"ANTHROPIC_API_KEY": "x"})
    assert proc.returncode != 0 and "not a local endpoint" in proc.stderr


def test_dry_run_sends_nothing_and_shows_destination(trace_dir):
    proc = run_review(trace_dir, "--provider", "anthropic", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "REMOTE: needs --allow-remote" in proc.stdout
    lines = (trace_dir / "llm_prompts.jsonl").read_text().splitlines()
    assert len(lines) == 3 and "<<<BEGIN UNTRUSTED CODE>>>" in json.loads(lines[0])["user"]


def test_is_local():
    for url in ("http://127.0.0.1:11434", "http://localhost:1234/v1", "http://[::1]:8080", "http://10.0.0.5:11434",
                "http://192.168.1.20:1234", "http://169.254.1.1"):
        assert llm_review.is_local(url), url
    for url in ("https://api.openai.com/v1", "https://api.anthropic.com", "http://gpu.lan:11434", "http://8.8.8.8"):
        assert not llm_review.is_local(url), url


def test_missing_keys_are_clear_errors(trace_dir):
    proc = run_review(trace_dir, "--provider", "anthropic", "--model", "m", "--allow-remote")
    assert proc.returncode != 0 and "ANTHROPIC_API_KEY" in proc.stderr
    proc = run_review(trace_dir, "--provider", "ollama")
    assert proc.returncode != 0 and "--model" in proc.stderr


# ---- model output is untrusted ------------------------------------------------------------
def test_parse_chatty_and_fenced_replies():
    fenced = "Sure!\n```json\n" + json.dumps(GOOD) + "\n```"
    assert llm_review.parse_answer(fenced, ["src/telemetry.js:31"])["verdict"] == "confirmed"
    chatty = "Here you go: " + json.dumps(GOOD) + " hope that helps"
    assert llm_review.parse_answer(chatty, ["src/telemetry.js:31"])["parsed"] is True


def test_garbage_and_invented_locations_are_flagged():
    junk = llm_review.parse_answer("I think it's fine", [])
    assert junk == {"verdict": "unknown", "parsed": False, "raw": "I think it's fine"}
    invented = llm_review.parse_answer(json.dumps({**GOOD, "location": "src/made_up.js:9"}), ["src/telemetry.js:31"])
    assert invented["location_note"].startswith("not a candidate")
    weird = llm_review.parse_answer(json.dumps({**GOOD, "verdict": "DEFINITELY"}), [])
    assert weird["verdict"] == "unknown" and "verdict_note" in weird


def test_report_includes_model_section_marked_as_opinion(trace_dir):
    fake = Fake("ollama")
    try:
        run_review(trace_dir, "--provider", "ollama", "--base-url", fake.url, "--model", "m")
    finally:
        fake.close()
    md = script("build_report.py", trace_dir).stdout
    assert "## Model review (opinion, not a finding)" in md
    assert "confirmed" in md and "sendTelemetry" in md
