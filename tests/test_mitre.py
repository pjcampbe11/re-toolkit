"""MITRE ATT&CK / ATLAS mapping: every ID is real, and the mapping logic is right.

rules/mitre/ids.json is built from MITRE's own STIX (ATT&CK) and YAML (ATLAS) data by
scripts/build_mitre_table.py. These tests fail if any file in the repo names an ID
that isn't in it, or one MITRE has revoked or deprecated.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mitre_map  # noqa: E402

TABLE = json.loads((ROOT / "rules" / "mitre" / "ids.json").read_text())
IDS = TABLE["ids"]
ID_RE = re.compile(r"(?<![\w.])(AML\.(?:T|M|TA)\d{4}(?:\.\d{3})?|T[A]?\d{4}(?:\.\d{3})?|M1\d{3})(?![\w])")


def referenced_ids() -> dict[str, set[str]]:
    """Every MITRE-looking ID in the repo's rules, scripts and docs, by file."""
    found: dict[str, set[str]] = {}
    globs = ["rules/**/*.yar", "rules/mitre/mapping.json", "docs/**/*.md", "README.md",
             "scripts/*.py", "scripts/*.sh", "dashboard/playbooks.json"]
    for pattern in globs:
        for f in ROOT.glob(pattern):
            ids = set(ID_RE.findall(f.read_text(errors="replace")))
            if ids:
                found[str(f.relative_to(ROOT))] = ids
    return found


def test_table_has_all_three_sources():
    assert {"attack-enterprise", "attack-mobile", "atlas"} <= set(TABLE["sources"])
    domains = {v["domain"] for v in IDS.values()}
    assert domains == {"enterprise", "mobile", "atlas"}
    assert len(IDS) > 1000


def test_every_referenced_id_exists_and_is_current():
    bad = []
    for path, ids in referenced_ids().items():
        for i in ids:
            if i not in IDS:
                bad.append(f"{path}: {i} not in MITRE data")
            elif IDS[i]["retired"]:
                bad.append(f"{path}: {i} is revoked or deprecated")
    assert not bad, "\n".join(bad)


def test_some_files_actually_reference_ids():
    refs = referenced_ids()
    assert "rules/mitre/mapping.json" in refs
    assert "rules/yara/embedded_secrets.yar" in refs


def mapped(reqs, yara=(), capa=(), mobile=False):
    m = mitre_map.Mapper(IDS, json.loads(mitre_map.MAPPING.read_text()), mobile)
    m.requests(reqs)
    m.yara(list(yara))
    m.capa(list(capa))
    return {r["id"]: r["evidence"] for r in m.rows()}, m.unknown


def req(**kw):
    base = {"method": "POST", "host": "api.example.test", "path": "/v1", "sni": "api.example.test",
            "body_keys": [], "query_params": [], "carries_data": True}
    return base | kw


def test_tokens():
    assert mitre_map.tokens("deviceId") >= {"device", "id", "deviceid"}
    assert mitre_map.tokens("os_version") >= {"os", "version", "osversion"}


def test_field_keywords_and_false_positive_guards():
    got, _ = mapped([req(body_keys=["hostname", "os_version", "user_agent", "screen_resolution", "api_keys", "locale"])])
    assert "T1082" in got and "T1614.001" in got
    assert "T1033" not in got            # user_agent is not the user
    assert "T1113" not in got            # screen_resolution is not a screenshot
    assert "T1056.001" not in got        # api_keys are not keystrokes


def test_tls_only_when_seen():
    got, _ = mapped([req(sni=None)])
    assert "T1071.001" in got and "T1573.002" not in got
    got, _ = mapped([req(sni=None, scheme="https")])
    assert "T1573.002" in got


def test_ai_api_maps_to_atlas_and_web_service_exfil_needs_data():
    got, _ = mapped([req(host="api.openai.com", path="/v1/responses")])
    assert "AML.T0040" in got
    got, _ = mapped([req(host="discord.com", path="/api/webhooks/1/x", carries_data=False)])
    assert "T1102" in got and "T1567" not in got
    got, _ = mapped([req(host="discord.com", path="/api/webhooks/1/x", carries_data=True)])
    assert "T1567" in got


def test_mobile_only_when_asked():
    got, _ = mapped([req(body_keys=["latitude"])])
    assert "T1430" not in got
    got, _ = mapped([req(body_keys=["latitude"])], mobile=True)
    assert "T1430" in got and "T1437.001" in got


def test_yara_and_capa_and_unknown_ids():
    got, unknown = mapped([], yara=[("Secret_AI_OpenAI_API_Key", "app.js"), ("Packer_UPX", "bin")],
                          capa=[("/bin/x", "encode data using XOR", ["T1027", "T9999"])])
    assert {"T1552.001", "AML.T0055", "T1027.002", "T1027"} <= set(got)
    assert unknown == {"T9999"}          # never emitted, reported instead


def test_cli_writes_navigator_layer(tmp_path):
    (tmp_path / "requests.jsonl").write_text(json.dumps(req(body_keys=["hostname"])) + "\n")
    (tmp_path / "capa").mkdir()
    (tmp_path / "capa" / "x.json").write_text(json.dumps({
        "meta": {"sample": {"path": "/usr/bin/x"}},
        "rules": {"contain obfuscated stackstrings": {"meta": {"attack": [{"id": "T1027.008"}]}}}}))
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "mitre_map.py"), str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    layer = json.loads((tmp_path / "attack-enterprise.json").read_text())
    # Navigator layer format 4.5: required fields and versions object.
    assert layer["domain"] == "enterprise-attack" and layer["name"]
    assert layer["versions"]["layer"] == "4.5"
    assert tuple(map(int, layer["versions"]["navigator"].split("."))) >= (4, 9, 0)
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert {"T1071.001", "T1573.002", "T1082", "T1027.008"} <= ids
    assert all(i in IDS and IDS[i]["domain"] == "enterprise" for i in ids)
    md = (tmp_path / "mitre.md").read_text()
    assert "Application Layer Protocol: Web Protocols" in md
