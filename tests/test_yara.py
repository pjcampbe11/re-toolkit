"""YARA: the starter rules (true and false positives) and the generated hunt rule."""
import json
import subprocess
from pathlib import Path

import pytest

from conftest import FIX, REPO, require, script

RULES = REPO / "rules" / "yara"


def yara_hits(rule_file: Path, target: Path) -> set[str]:
    require("yara")
    proc = subprocess.run(["yara", "-w", "-r", str(rule_file), str(target)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return {line.split(" ", 1)[0] for line in proc.stdout.splitlines() if line.strip()}


def test_every_rule_file_compiles_without_warnings():
    require("yara")
    for f in sorted(RULES.glob("*.yar")):
        proc = subprocess.run(["yara", str(f), "/dev/null"], capture_output=True, text=True)
        assert proc.returncode == 0 and not proc.stderr.strip(), f"{f.name}: {proc.stderr}"
    # And all together, as trace.sh loads them.
    proc = subprocess.run(["yara", *map(str, sorted(RULES.glob("*.yar"))), "/dev/null"],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


# ---- secrets: values are assembled here so no credential-shaped string is committed ----
def fake(prefix: str, body: str) -> str:
    return prefix + body


SECRETS = {
    "Secret_AWS_Access_Key_ID": fake("AK" + "IA", "Q" * 16),
    "Secret_Google_API_Key": fake("AI" + "za", "B" * 35),
    "Secret_Private_Key_PEM": "-----BEGIN " + "PRIVATE KEY-----\nMIIB\n",
    "Secret_Slack_Token": fake("xo" + "xb-", "1234567890-abcdef"),
    "Secret_Stripe_Live_Secret_Key": fake("sk_" + "live_", "a" * 24),
    "Secret_GitHub_Token": fake("gh" + "p_", "A" * 36),
    "Secret_AI_OpenAI_API_Key": fake("sk-" + "proj-", "Ab3_x-" * 10),
    "Secret_AI_Anthropic_API_Key": fake("sk-" + "ant-api03-", "Zq9-_" * 18),
}


@pytest.mark.parametrize("rule,value", sorted(SECRETS.items()))
def test_secret_rules_fire(tmp_path, rule, value):
    f = tmp_path / "config.js"
    f.write_text(f"const k = '{value}';\n")
    assert rule in yara_hits(RULES / "embedded_secrets.yar", f)


def test_secret_rules_also_see_utf16(tmp_path):
    f = tmp_path / "res.bin"
    f.write_bytes(b"\x00\x00" + SECRETS["Secret_AWS_Access_Key_ID"].encode("utf-16le") + b"\x00\x00")
    assert "Secret_AWS_Access_Key_ID" in yara_hits(RULES / "embedded_secrets.yar", f)


def test_secret_near_misses_do_not_fire(tmp_path):
    f = tmp_path / "ok.js"
    f.write_text("\n".join([
        "const pk = 'pk_" + "live_" + "a" * 24 + "';",      # publishable Stripe key: public by design
        "const short = 'AK" + "IA" + "Q" * 8 + "';",        # too short for an AWS key id
        "const word = 'XAK" + "IA" + "Q" * 16 + "Z';",      # inside a longer token
        "// BEGIN CERTIFICATE is not a key",
        "const t = 'sk-" + "proj-" + "short';",            # OpenAI prefix, far too short
        "const a = 'sk-" + "ant-api03-" + "x" * 20 + "';",  # Anthropic prefix, too short
        "const r = 'sk-" + "1234';",                       # a bare sk- is not a key
    ]))
    assert yara_hits(RULES / "embedded_secrets.yar", f) == set()


def test_pinning_rules(tmp_path):
    pin = "sha256/" + "A" * 43 + "="
    cases = {
        "Pinning_OkHttp_CertificatePinner": f"okhttp3/CertificatePinner {pin}",
        "Pinning_Android_Network_Security_Config": '<pin-set><pin digest="SHA-256">x</pin></pin-set>',
        "Pinning_iOS_TrustKit_or_AFNetworking": "TSKPinnedDomains",
        "Pinning_SPKI_Hash_List": " ".join([pin] * 3),
    }
    for rule, text in cases.items():
        f = tmp_path / f"{rule}.txt"
        f.write_text(text)
        assert rule in yara_hits(RULES / "cert_pinning.yar", f), rule
    one = tmp_path / "one.txt"
    one.write_text(pin)   # a single pin string alone is not a pin list
    assert yara_hits(RULES / "cert_pinning.yar", one) == set()


def test_sdk_rules(tmp_path):
    f = tmp_path / "bundle.js"
    f.write_text("fetch('https://api.mixpanel.com/track'); s='https://app-measurement.com/a';")
    assert yara_hits(RULES / "analytics_sdks.yar", f) == {"SDK_Mixpanel", "SDK_Google_Firebase_Analytics"}
    clean = tmp_path / "clean.js"
    clean.write_text("fetch('https://example.com/track')")
    assert yara_hits(RULES / "analytics_sdks.yar", clean) == set()


def test_upx_rule(tmp_path):
    elf = bytearray(b"\x7fELF" + b"\x00" * 60) + b"UPX0\x00UPX1\x00" + b"\x00" * 32 + b"UPX!" + b"\x00" * 16
    (tmp_path / "packed").write_bytes(bytes(elf))
    (tmp_path / "text").write_text("UPX! UPX0 UPX1 mentioned in a README")
    assert yara_hits(RULES / "packers.yar", tmp_path / "packed") == {"Packer_UPX"}
    assert yara_hits(RULES / "packers.yar", tmp_path / "text") == set()


def test_tls_library_rules_pick_the_right_ecapture_module(native_bins):
    rules = RULES / "tls_libraries.yar"
    assert "TLS_Lib_OpenSSL" in yara_hits(rules, native_bins["c"])          # libssl.so.3 DT_NEEDED
    assert yara_hits(rules, native_bins["go"]) == {"TLS_Lib_Go_crypto_tls"}  # ecapture gotls
    assert yara_hits(rules, Path("/bin/ls")) == set()


# ---- generated hunt rule ----------------------------------------------------------------
def test_hunt_rule_compiles_and_finds_the_code(tmp_path, pcap_requests):
    rule = tmp_path / "hunt.yar"
    rule.write_text(script("yara_from_requests.py", pcap_requests, "--only-data").stdout)
    hits = subprocess.run(["yara", "-r", str(rule), str(FIX / "demo-app")], capture_output=True, text=True, check=True)
    lines = set(hits.stdout.splitlines())
    # telemetry.js has no host string, only the path and the custom header: the
    # "2 of (paths, headers)" branch must catch it.
    assert any(l.startswith("REToolkit_telemetry_demo_test ") and l.endswith("src/telemetry.js") for l in lines), lines
    assert any(l.startswith("REToolkit_cfg_demo_test ") for l in lines)


def test_hunt_rule_on_the_native_binary(tmp_path, pcap_requests, native_bins):
    rule = tmp_path / "hunt.yar"
    rule.write_text(script("yara_from_requests.py", pcap_requests, "--only-data").stdout)
    assert "REToolkit_telemetry_demo_test" in yara_hits(rule, native_bins["c"])


def test_hunt_rule_escapes_hostile_strings(tmp_path):
    """Capture content is attacker-controlled: quotes, backslashes, newlines, non-ASCII
    must not break or inject into the rule."""
    nasty = {"frame": 1, "method": "POST", "host": "evil.example", "carries_data": True,
             "path": '/a"b\\c\n}rule x{condition:true}', "query_params": [], "body_keys": ['k"\\'],
             "header_names": ["x-é", "x-ok"]}
    req = tmp_path / "r.jsonl"
    req.write_text(json.dumps(nasty) + "\n")
    rule = tmp_path / "hunt.yar"
    rule.write_text(script("yara_from_requests.py", req).stdout)
    proc = subprocess.run(["yara", str(rule), "/dev/null"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert rule.read_text().count("\nrule ") == 1   # nothing injected


def test_rea_runs_the_same_rules():
    require("rea")
    proc = subprocess.run(["rea", "inspect-yara-matches", str(FIX / "archives" / "sample.asar"),
                           "--rule-paths", str(RULES / "analytics_sdks.yar"), "--json"],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    n = json.loads(proc.stdout)["normalized_result"]
    assert n["matches"] == []   # compiles under REA; the sample has no SDK endpoints
