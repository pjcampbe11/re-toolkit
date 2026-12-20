#!/usr/bin/env python3
"""mitre_map.py - map a trace folder's findings to MITRE ATT&CK and ATLAS.

Reads what trace.sh wrote, applies rules/mitre/mapping.json, and writes:

  mitre.json                 every technique with its evidence (which request, field,
                             YARA rule or capa rule), domain and URL
  mitre.md                   the same as a table, for report.md
  attack-enterprise.json     ATT&CK Navigator layer (format 4.5) for Enterprise
  attack-mobile.json         ATT&CK Navigator layer for Mobile (only if --mobile)

Inputs it uses when present (at least one is needed):
  requests.jsonl   destinations, field names, header names (requests_from_pcap.py)
  yara.txt         "RuleName path" lines from trace.sh's YARA step
  capa.json        capa -j output (or capa/*.json, one per binary): capa already maps
                   each capability rule to ATT&CK and MBC; those IDs are carried over
  llm_review.json  if a model review ran, its ATLAS risk and controls are listed

What a mapping means: the technique the observed behavior corresponds to if the software
is malicious or abused. A telemetry SDK sending a device model maps to System
Information Discovery; that's a description, not an accusation. Every ID used is checked
against rules/mitre/ids.json (built from MITRE's own data by build_mitre_table.py).

Usage:
  python3 scripts/mitre_map.py trace/              # Enterprise + ATLAS
  python3 scripts/mitre_map.py trace/ --mobile     # also the Mobile matrix (APK/IPA work)
  python3 scripts/mitre_map.py trace/ --stdout     # print mitre.md only
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "rules" / "mitre" / "mapping.json"
IDS = ROOT / "rules" / "mitre" / "ids.json"
NAVIGATOR_VERSION = "5.3.2"   # ATT&CK Navigator release current when this was written
LAYER_FORMAT = "4.5"          # layer file format spec v4.5 (layers/spec/v4.5/layerformat.md)


def tokens(name: str) -> set[str]:
    """Split a field name into lower-case words: deviceId / device_id / device-id ->
    {device, id}; also keep the whole name so 'hostname' or 'osversion' match."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    parts = {p.lower() for p in re.split(r"[^A-Za-z0-9]+", spaced) if p}
    return parts | {re.sub(r"[^a-z0-9]", "", name.lower())}


def load_requests(trace: Path) -> list[dict]:
    path = trace / "requests.jsonl"
    if not path.exists():
        return []            # binary-only triage: YARA and capa still map
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load_yara(trace: Path) -> list[tuple[str, str]]:
    path = trace / "yara.txt"
    if not path.exists():
        return []
    hits = []
    for line in path.read_text().splitlines():
        rule, _, target = line.partition(" ")
        if rule:
            hits.append((rule, target))
    return hits


def load_capa(trace: Path) -> list[tuple[str, str, list[str]]]:
    """(binary, capa rule name, [ATT&CK IDs]) for every capa rule that carries ATT&CK."""
    files = [trace / "capa.json"] if (trace / "capa.json").exists() else sorted((trace / "capa").glob("*.json"))
    out = []
    for f in files:
        try:
            doc = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        sample = doc.get("meta", {}).get("sample", {}).get("path", f.stem)
        for name, rule in (doc.get("rules") or {}).items():
            ids = [a["id"] for a in rule.get("meta", {}).get("attack", []) if a.get("id")]
            if ids:
                out.append((sample, name, ids))
    return out


class Mapper:
    def __init__(self, table: dict, mapping: dict, mobile: bool):
        self.table, self.mapping, self.mobile = table, mapping, mobile
        self.hits: dict[str, list[str]] = defaultdict(list)      # id -> evidence lines
        self.unknown: set[str] = set()

    def add(self, ids: list[str], evidence: str) -> None:
        for i in ids:
            if i not in self.table:
                self.unknown.add(i)          # never emit an ID MITRE doesn't publish
                continue
            if evidence not in self.hits[i]:
                self.hits[i].append(evidence)

    def ids_for(self, entry: dict) -> list[str]:
        ids = list(entry.get("enterprise", [])) + list(entry.get("atlas", []))
        if self.mobile:
            ids += entry.get("mobile", [])
        return ids

    def requests(self, reqs: list[dict]) -> None:
        m = self.mapping
        for r in reqs:
            where = f"{r.get('method', '?')} {r.get('host', '?')}{r.get('path', '')}"
            self.add(self.ids_for(m["every_request"]), f"request: {where}")
            if r.get("sni") or str(r.get("url", "")).startswith("https://") or r.get("scheme") == "https":
                self.add(self.ids_for(m["tls_request"]), f"TLS: {where}")
            fields = list(r.get("body_keys", [])) + list(r.get("query_params", []))
            for field in fields:
                toks = tokens(field)
                for rule in m["field_keywords"]:
                    if toks & set(rule["keywords"]):
                        self.add(self.ids_for(rule), f"field `{field}` in {where}")
            target = f"{r.get('host', '')}{r.get('path', '')}".lower()
            for rule in m["host_patterns"]:
                if any(p in target for p in rule["patterns"]):
                    ids = self.ids_for(rule)
                    if not r.get("carries_data"):
                        ids = [i for i in ids if i != "T1567"]   # no data, no exfiltration
                    self.add(ids, f"destination {where}")

    def yara(self, hits: list[tuple[str, str]]) -> None:
        for rule_name, target in hits:
            for rule in self.mapping["yara_rules"]:
                if rule_name.startswith(rule["prefix"]):
                    self.add(self.ids_for(rule), f"YARA `{rule_name}` in {target}")

    def capa(self, rows: list[tuple[str, str, list[str]]]) -> None:
        for sample, name, ids in rows:
            ids = [i for i in ids if self.table.get(i, {}).get("domain") != "mobile" or self.mobile]
            self.add(ids, f"capa `{name}` in {Path(sample).name}")

    def llm(self, trace: Path) -> None:
        if (trace / "llm_review.json").exists():
            lr = self.mapping["llm_review"]
            self.add(lr["risk"], "model review ran: code excerpts were sent to a model (risk)")
            self.add(lr["controls"], "model review: controls applied by llm_review.py")

    def rows(self) -> list[dict]:
        out = []
        for i in sorted(self.hits, key=lambda x: (self.table[x]["domain"], x)):
            t = self.table[i]
            out.append({"id": i, "name": t["name"], "domain": t["domain"], "type": t["type"],
                        "url": t["url"], "retired": t["retired"], "evidence": self.hits[i]})
        return out


def full_name(table: dict, ident: str) -> str:
    """'T1071.001' -> 'Application Layer Protocol: Web Protocols'."""
    name = table[ident]["name"]
    if "." in ident and not ident.startswith("AML.M"):
        parent = ident.rsplit(".", 1)[0]
        if parent in table:
            return f"{table[parent]['name']}: {name}"
    return name


def layer(rows: list[dict], domain: str, attack_version: str, title: str) -> dict:
    techs = []
    for r in rows:
        if r["domain"] != domain or r["type"] != "technique":
            continue
        techs.append({"techniqueID": r["id"], "score": len(r["evidence"]),
                      "comment": "; ".join(r["evidence"][:5]) + (" ..." if len(r["evidence"]) > 5 else ""),
                      "showSubtechniques": False})
    top = max((t["score"] for t in techs), default=1)
    return {
        "name": title, "domain": f"{domain}-attack",
        "versions": {"attack": attack_version.split(".")[0], "navigator": NAVIGATOR_VERSION, "layer": LAYER_FORMAT},
        "description": "Generated by RE Toolkit mitre_map.py. Score = number of pieces of evidence.",
        "techniques": techs,
        "gradient": {"colors": ["#fff2cc", "#e06666"], "minValue": 0, "maxValue": max(top, 1)},
        "layout": {"layout": "side", "showID": True, "showName": True, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
    }


def markdown(rows: list[dict], table: dict) -> str:
    if not rows:
        return "No ATT&CK or ATLAS mappings.\n"
    lines = ["| ID | Technique | Matrix | Evidence |", "| --- | --- | --- | --- |"]
    labels = {"enterprise": "ATT&CK Enterprise", "mobile": "ATT&CK Mobile", "atlas": "ATLAS"}
    for r in rows:
        ev = r["evidence"]
        shown = "<br>".join(e.replace("|", "\\|") for e in ev[:4]) + (f"<br>... and {len(ev) - 4} more" if len(ev) > 4 else "")
        kind = " (mitigation)" if r["type"] == "mitigation" else ""
        lines.append(f"| [{r['id']}]({r['url']}) | {full_name(table, r['id'])}{kind} | {labels[r['domain']]} | {shown} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="map a trace folder to MITRE ATT&CK and ATLAS")
    ap.add_argument("trace", type=Path)
    ap.add_argument("--mobile", action="store_true", help="also map to ATT&CK Mobile (Android/iOS apps)")
    ap.add_argument("--stdout", action="store_true", help="print the markdown table only")
    args = ap.parse_args()

    ids_doc = json.loads(IDS.read_text())
    table, sources = ids_doc["ids"], ids_doc["sources"]
    mapper = Mapper(table, json.loads(MAPPING.read_text()), args.mobile)
    mapper.requests(load_requests(args.trace))
    mapper.yara(load_yara(args.trace))
    mapper.capa(load_capa(args.trace))
    mapper.llm(args.trace)
    if not any((args.trace / f).exists() for f in ("requests.jsonl", "yara.txt", "capa.json", "capa")):
        print(f"{args.trace}: no requests.jsonl, yara.txt or capa output to map", file=sys.stderr)
        return 2
    rows = mapper.rows()
    md = markdown(rows, table)
    if mapper.unknown:
        print(f"warning: ignored IDs not in MITRE's published data: {', '.join(sorted(mapper.unknown))}", file=sys.stderr)
    if args.stdout:
        print(md, end="")
        return 0
    (args.trace / "mitre.json").write_text(json.dumps({"sources": sources, "techniques": rows}, indent=2) + "\n")
    (args.trace / "mitre.md").write_text(md)
    (args.trace / "attack-enterprise.json").write_text(json.dumps(
        layer(rows, "enterprise", sources["attack-enterprise"], f"RE Toolkit: {args.trace.name}"), indent=2) + "\n")
    if args.mobile:
        (args.trace / "attack-mobile.json").write_text(json.dumps(
            layer(rows, "mobile", sources["attack-mobile"], f"RE Toolkit: {args.trace.name} (mobile)"), indent=2) + "\n")
    counts = defaultdict(int)
    for r in rows:
        counts[r["domain"]] += 1
    summary = ", ".join(f"{n} {d}" for d, n in sorted(counts.items())) or "none"
    print(f"  {len(rows)} technique(s)/mitigation(s): {summary}; Navigator layer in {args.trace / 'attack-enterprise.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
