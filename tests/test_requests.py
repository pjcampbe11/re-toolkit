"""requests_from_pcap.py: what left, from pcapng (embedded keys), keylog and HAR input."""
import json
import shutil
import subprocess

from conftest import FIX, jsonl, require, script

EXPECTED = {
    # (method, host, path): (proto, reasons, fields)
    ("GET", "cfg.demo.test", "/config"): ("query", ["app_version", "locale"]),
    ("POST", "telemetry.demo.test", "/v1/collect"): ("body", ["device_id", "events", "install_id"]),
    ("PUT", "crash.demo.test", "/api/crash-reports"): ("body+authorization", ["device_id", "stack"]),
    ("GET", "cfg.demo.test", "/healthz"): ("", []),
}


def check_records(records):
    assert len(records) == 4
    seen = {}
    for r in records:
        key = (r["method"], r["host"], r["path"])
        assert key in EXPECTED, key
        reasons, fields = EXPECTED[key]
        assert "+".join(r["data_reasons"]) == reasons, (key, r["data_reasons"])
        assert sorted(r["query_params"] + r["body_keys"]) == fields
        assert r["carries_data"] is bool(reasons)
        seen[key] = r
    return seen


def test_pcapng_with_embedded_keys_decrypts_http1_and_http2():
    require("tshark")
    records = jsonl(script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng").stdout)
    seen = check_records(records)
    tele = seen[("POST", "telemetry.demo.test", "/v1/collect")]
    assert tele["proto"] == "http2"
    assert tele["sni"] == "telemetry.demo.test"
    assert tele["header_names"] == ["content-type", "x-sdk-version"]
    assert tele["body_bytes"] > 0 and len(tele["body_sha256"]) == 64
    assert seen[("GET", "cfg.demo.test", "/config")]["proto"] == "http1"
    assert [r["frame"] for r in records] == sorted(r["frame"] for r in records)


def test_no_values_leak_by_default():
    """Query values, body text, cookies and tokens must not appear without --preview."""
    out = script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng").stdout
    for secret in ("dev-0000-demo", "inst-7f3a", "fixture-not-a-real-token", "3.1.4", "en-US", "TypeError"):
        assert secret not in out, secret
    assert "body_preview" not in out


def test_preview_shows_body_only_when_asked():
    out = script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng", "--preview", "40", "--only-data").stdout
    tele = [r for r in jsonl(out) if r["path"] == "/v1/collect"][0]
    assert tele["body_preview"].startswith('{"device_id":"dev-0000-demo"')


def test_separate_keylog_file(tmp_path):
    """Strip the embedded keys, then decrypt with --keylog: ecapture keylog mode's shape."""
    require("tshark", "editcap")
    keys = tmp_path / "keys.log"
    # tshark can export the DSB it reads; editcap --discard-all-secrets removes it.
    subprocess.run(["tshark", "-r", FIX / "demo_tls_dsb.pcapng", "--export-tls-session-keys", keys],
                   capture_output=True, check=True)
    bare = tmp_path / "bare.pcapng"
    subprocess.run(["editcap", "--discard-all-secrets", FIX / "demo_tls_dsb.pcapng", bare],
                   capture_output=True, check=True)
    assert jsonl(script("requests_from_pcap.py", bare).stdout) == []   # no keys: nothing readable
    check_records(jsonl(script("requests_from_pcap.py", bare, "--keylog", keys).stdout))


def test_har_from_mitmproxy():
    check_records(jsonl(script("requests_from_pcap.py", FIX / "demo.har").stdout))


def test_har_detected_by_content_not_extension(tmp_path):
    renamed = tmp_path / "export.json"
    shutil.copy(FIX / "demo.har", renamed)
    check_records(jsonl(script("requests_from_pcap.py", renamed).stdout))


def test_hand_written_har_http2_and_cookie():
    records = jsonl(script("requests_from_pcap.py", FIX / "demo_session.har").stdout)
    assert [r["proto"] for r in records] == ["http2", "http1", "http1"]
    assert records[1]["data_reasons"] == ["query", "cookie"]
    assert records[2]["carries_data"] is False
    assert all(r["sni"] is None for r in records)


def test_summary_and_only_data():
    out = script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng", "--summary", "--only-data").stdout
    assert "3 requests, 3 carry data" in out
    assert "/healthz" not in out


def test_missing_tshark_is_a_clear_error(tmp_path):
    proc = script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng", "--tshark", "/nonexistent/tshark", check=False)
    assert proc.returncode != 0 and "tshark not found" in proc.stderr


def test_rea_agrees_with_the_parser():
    """Two independent readers of the same capture must agree on URIs and SNI."""
    require("rea")
    proc = subprocess.run(["rea", "inspect-pcap-capture", str(FIX / "demo_tls_dsb.pcapng"), "--json"],
                          capture_output=True, text=True, check=True)
    n = json.loads(proc.stdout)["normalized_result"]
    assert n["coverage"] == "complete"
    assert sorted(n["tls_sni_values"]) == ["cfg.demo.test", "crash.demo.test", "telemetry.demo.test"]
    reduced = sorted(u.split("://", 1)[1].split("?")[0] for u in n["http_request_uris"])
    assert reduced == ["cfg.demo.test/config", "cfg.demo.test/healthz",
                       "crash.demo.test/api/crash-reports", "telemetry.demo.test/v1/collect"]


def test_timestamps_from_old_and_new_tshark():
    """tshark <= 4.4 writes frame.time_epoch as seconds; 4.6 (Ubuntu 26.04) as ISO 8601."""
    import sys
    sys.path.insert(0, str(FIX.parent.parent / "scripts"))
    import requests_from_pcap as r
    assert r.epoch_to_rfc3339("1797708251.916659357") == "2026-12-19T19:24:11.916659Z"
    assert r.epoch_to_rfc3339("2026-12-19T19:24:11.916659357Z") == "2026-12-19T19:24:11.916659Z"
    assert r.epoch_to_rfc3339("2026-12-19T13:24:11.5-06:00") == "2026-12-19T19:24:11.500000Z"
    assert r.epoch_to_rfc3339(None) is None
