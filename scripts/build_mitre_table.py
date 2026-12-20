#!/usr/bin/env python3
"""build_mitre_table.py - build rules/mitre/ids.json from MITRE's own published data.

Every ATT&CK and ATLAS ID this repo mentions (YARA rule metadata, the report's mapping,
docs/mitre.md) is checked against this table by the test suite, so a typo or a retired
ID fails CI instead of reaching readers.

Sources (MITRE's official repositories):
  ATT&CK Enterprise  https://github.com/mitre-attack/attack-stix-data  enterprise-attack/enterprise-attack.json
  ATT&CK Mobile      same repo                                         mobile-attack/mobile-attack.json
  ATLAS              https://github.com/mitre-atlas/atlas-data         dist/v6/ATLAS-<release>.yaml
                     (dist/ATLAS.yaml is deprecated upstream; the v6 files replace it)

The table keeps ID, name, domain, type and URL for techniques, sub-techniques, tactics
and mitigations, plus whether ATT&CK marks the object revoked or deprecated. That's
~2,000 small rows instead of ~60 MB of STIX.

Usage:
  python3 scripts/build_mitre_table.py                     # download, write the table
  python3 scripts/build_mitre_table.py --from-dir /tmp/m   # use files already downloaded
  python3 scripts/build_mitre_table.py --atlas-release 2026.11
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "rules" / "mitre" / "ids.json"
ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{d}-attack/{d}-attack.json"
ATLAS = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-{r}.yaml"
ATLAS_MANIFEST = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml"


def get(url: str, cache: Path | None, name: str) -> bytes:
    if cache and (cache / name).exists():
        return (cache / name).read_bytes()
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        (cache / name).write_bytes(data)
    return data


def attack_rows(stix: dict, domain: str) -> tuple[dict, str]:
    rows, version = {}, ""
    kinds = {"attack-pattern": "technique", "x-mitre-tactic": "tactic", "course-of-action": "mitigation"}
    for o in stix["objects"]:
        if o["type"] == "x-mitre-collection":
            version = o.get("x_mitre_version", "")
        if o["type"] not in kinds:
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref or "external_id" not in ref:
            continue
        rows[ref["external_id"]] = {
            "name": o["name"], "domain": domain, "type": kinds[o["type"]], "url": ref.get("url", ""),
            "retired": bool(o.get("revoked") or o.get("x_mitre_deprecated")),
        }
    return rows, version


def atlas_rows(doc: dict) -> tuple[dict, str]:
    rows = {}
    for section, kind in (("tactics", "tactic"), ("techniques", "technique"), ("mitigations", "mitigation")):
        for ident, obj in (doc.get(section) or {}).items():
            path = {"tactic": "tactics", "technique": "techniques", "mitigation": "mitigations"}[kind]
            rows[ident] = {"name": obj["name"], "domain": "atlas", "type": kind,
                           "url": f"https://atlas.mitre.org/{path}/{ident}",
                           "retired": obj.get("status", "") in ("deprecated", "revoked")}
    return rows, str(doc.get("collection", {}).get("version", ""))


def main() -> int:
    ap = argparse.ArgumentParser(description="build rules/mitre/ids.json from MITRE data")
    ap.add_argument("--from-dir", type=Path, help="read/cache the source files here")
    ap.add_argument("--atlas-release", help="ATLAS release, e.g. 2026.11 (default: newest in the manifest)")
    args = ap.parse_args()
    import yaml  # PyYAML: python3-yaml on Ubuntu; only this builder needs it

    release = args.atlas_release
    if not release:
        manifest = yaml.safe_load(get(ATLAS_MANIFEST, args.from_dir, "atlas-manifest.yaml"))
        release = max((m["release"] for m in manifest), key=lambda r: tuple(map(int, r.split("."))))
    table, versions = {}, {}
    for d in ("enterprise", "mobile"):
        rows, v = attack_rows(json.loads(get(ATTACK.format(d=d), args.from_dir, f"{d}-attack.json")), d)
        table.update(rows)
        versions[f"attack-{d}"] = v
    rows, v = atlas_rows(yaml.safe_load(get(ATLAS.format(r=release), args.from_dir, f"ATLAS-{release}.yaml")))
    table.update(rows)
    versions["atlas"] = v
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"sources": versions, "ids": dict(sorted(table.items()))}, indent=0, sort_keys=False) + "\n")
    print(f"wrote {OUT}: {len(table)} IDs; {versions}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
