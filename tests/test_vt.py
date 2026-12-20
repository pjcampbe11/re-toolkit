"""vt_enrich.py, with the VirusTotal API replaced by a fake (no key, no network)."""
import json
import sys

import pytest

from conftest import REPO, script

sys.path.insert(0, str(REPO / "scripts"))
import vt_enrich  # noqa: E402

GOOD_DOMAIN = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10},
    "reputation": 5, "categories": {"a": "analytics", "b": "analytics"}, "registrar": "R"}}}
BAD_FILE = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 40, "suspicious": 2, "harmless": 0, "undetected": 20},
    "names": ["x.so"], "type_description": "ELF", "first_submission_date": 1,
    "popular_threat_classification": {"suggested_threat_label": "trojan.fake"}}}}


class FakeVT:
    """Records every URL it's asked for. Answers by URL fragment."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, key):
        assert key == "test-key"
        self.calls.append(url)
        for fragment, answer in self.answers.items():
            if fragment in url:
                return answer() if callable(answer) else answer
        return 404, {"error": {"code": "NotFoundError"}}


def requests_file(tmp_path, records):
    p = tmp_path / "requests.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in records))
    return p


def test_collect_skips_internal_names_and_private_ips(tmp_path):
    req = requests_file(tmp_path, [
        {"frame": 1, "host": "api.example.com", "sni": "api.example.com", "dst": "93.184.216.34"},
        {"frame": 2, "host": "svc.internal", "dst": "10.0.0.5"},
        {"frame": 3, "host": "cfg.demo.test", "dst": "127.0.0.1"},
        {"frame": 4, "host": "localhost:8080", "dst": "::1"},
    ])
    found, skipped = vt_enrich.collect(str(req), [], [])
    assert [(k, v) for k, v, _ in found] == [("domain", "api.example.com"), ("ip", "93.184.216.34")]
    assert {s["value"] for s in skipped} == {"svc.internal", "10.0.0.5", "cfg.demo.test", "127.0.0.1",
                                              "localhost", "::1"}


def test_binaries_only_skips_source(tmp_path):
    (tmp_path / "a.js").write_text("console.log(1)")
    (tmp_path / "b.so").write_bytes(b"\x7fELF\x00\x00binary")
    found, _ = vt_enrich.collect(None, [str(tmp_path)], [], binaries_only=True)
    assert [w for _, _, w in found] == [[str(tmp_path / "b.so")]]


def test_enrich_summarises_and_caches(tmp_path):
    fake = FakeVT({"/domains/api.example.com": (200, GOOD_DOMAIN), "/files/": (200, BAD_FILE)})
    cache = vt_enrich.Cache(tmp_path / "c", ttl_hours=24)
    inds = [("domain", "api.example.com", ["frame 1"]), ("file", "a" * 64, ["x.so"])]
    results, used = vt_enrich.enrich(inds, "test-key", cache, per_minute=0, fetch=fake, sleep=lambda s: None)
    assert used == 2
    dom, fil = results
    assert dom["verdict"] == "clean-so-far" and dom["categories"] == ["analytics"]
    assert fil["verdict"] == "malicious" and fil["threat_label"] == "trojan.fake"
    assert fil["link"] == "https://www.virustotal.com/gui/file/" + "a" * 64
    # Second run: served from cache, zero API calls.
    again, used2 = vt_enrich.enrich(inds, "test-key", cache, per_minute=0, fetch=fake, sleep=lambda s: None)
    assert used2 == 0 and all(r["cached"] for r in again)
    assert "test-key" not in "".join(p.read_text() for p in (tmp_path / "c").iterdir())


def test_unknown_hash_is_a_result_not_an_error(tmp_path):
    fake = FakeVT({})
    results, _ = vt_enrich.enrich([("file", "b" * 64, ["app"])], "test-key",
                                  vt_enrich.Cache(tmp_path, 0), per_minute=0, fetch=fake, sleep=lambda s: None)
    assert results[0]["status"] == "not_found"
    assert "Not uploaded" in results[0]["note"]


def test_rate_limit_backs_off_and_retries(tmp_path):
    replies = iter([(429, None), (200, GOOD_DOMAIN)])
    fake = FakeVT({"/domains/": lambda: next(replies)})
    sleeps = []
    results, used = vt_enrich.enrich([("domain", "api.example.com", ["f"])], "test-key",
                                     vt_enrich.Cache(tmp_path, 0), per_minute=4, fetch=fake, sleep=sleeps.append)
    assert used == 2 and results[0]["status"] == "found"
    assert 60 in sleeps   # a full minute after a 429


def test_pacing_respects_per_minute(tmp_path):
    fake = FakeVT({"/domains/": (200, GOOD_DOMAIN)})
    sleeps = []
    inds = [("domain", f"d{i}.example.com", ["f"]) for i in range(3)]
    vt_enrich.enrich(inds, "test-key", vt_enrich.Cache(tmp_path, 0), per_minute=4, fetch=fake, sleep=sleeps.append)
    assert len(sleeps) == 2 and all(14 < s <= 15.5 for s in sleeps)


def test_bad_key_stops_with_a_clear_message(tmp_path):
    fake = FakeVT({"/domains/": (401, {"error": {"code": "WrongCredentialsError"}})})
    with pytest.raises(SystemExit) as exc:
        vt_enrich.enrich([("domain", "api.example.com", ["f"])], "test-key", vt_enrich.Cache(tmp_path, 0),
                         per_minute=0, fetch=fake, sleep=lambda s: None)
    assert "refused the API key" in str(exc.value)


def test_budget_cap(tmp_path):
    fake = FakeVT({"/domains/": (200, GOOD_DOMAIN)})
    inds = [("domain", f"d{i}.example.com", ["f"]) for i in range(5)]
    results, used = vt_enrich.enrich(inds, "test-key", vt_enrich.Cache(tmp_path, 0), per_minute=0,
                                     fetch=fake, sleep=lambda s: None, max_requests=2)
    assert used == 2 and [r["status"] for r in results].count("skipped") == 3


def test_no_upload_code_exists():
    src = (REPO / "scripts" / "vt_enrich.py").read_text()
    assert "POST" not in src and "/files/upload" not in src and "method=" not in src


def test_cli_dry_run_needs_no_key(tmp_path):
    req = requests_file(tmp_path, [{"frame": 1, "host": "api.example.com", "dst": "93.184.216.34"}])
    proc = script("vt_enrich.py", "--requests", req, "--dry-run", "--cache-dir", tmp_path / "c",
                  env={"PATH": "/usr/bin:/bin"})
    plan = json.loads(proc.stdout)
    assert plan["requests_needed"] == 2 and plan["approx_minutes"] == 0.5


def test_cli_refuses_without_key(tmp_path):
    req = requests_file(tmp_path, [{"frame": 1, "host": "api.example.com"}])
    proc = script("vt_enrich.py", "--requests", req, check=False, env={"PATH": "/usr/bin:/bin"})
    assert proc.returncode != 0 and "VT_API_KEY" in proc.stderr
