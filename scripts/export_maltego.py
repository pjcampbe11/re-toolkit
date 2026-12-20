#!/usr/bin/env python3
"""export_maltego.py - a trace's destinations as a table Maltego Graph (Desktop) imports.

Maltego's "Import Graph - 3rd Party Table" wizard (Import | Export tab) reads CSV or
XLSX, lets you map each column to an entity type, and connects the entities in a row
(Maltego docs: docs.maltego.com, "Import Graph - 3rd Party Table"). This writes one row
per captured request, left to right:

  Code location -> URL -> Domain -> IP address

so after import each code location links to the endpoints it calls, and from the Domain
and IP entities you run your usual transforms (DNS, WHOIS, passive DNS, certificates,
your threat-intel feeds) to pivot outward.

Column -> suggested entity type in the wizard:
  code_location   maltego.Phrase       (file:line, binary@0xOFFSET, or the app name)
  url             maltego.URL          (scheme://host/path; the query string is dropped)
  domain          maltego.Domain       (the SNI / Host)
  ip              maltego.IPv4Address  (or maltego.IPv6Address; empty if not captured)
  method, fields_sent, carries_data: map as properties on the URL entity, or skip

Field VALUES are never exported: fields_sent lists names only, as everywhere else.

Usage:
  python3 scripts/export_maltego.py trace/                 # writes trace/maltego.csv
  python3 scripts/export_maltego.py trace/ --out graph.csv
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
from pathlib import Path

COLUMNS = ["code_location", "url", "domain", "ip", "method", "fields_sent", "carries_data"]


def code_locations(trace: Path) -> dict[str, str]:
    """frame number -> best code location from match_source.py's matches.json."""
    path = trace / "matches.json"
    if not path.exists():
        return {}
    out = {}
    for r in json.loads(path.read_text()).get("results", []):
        cands = r.get("candidates") or []
        if cands and cands[0].get("best_hit"):
            frame = str(r.get("request", "")).replace("frame", "").strip()
            out[frame] = cands[0]["best_hit"].get("at") or cands[0]["file"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="export a trace for Maltego's table import")
    ap.add_argument("trace", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--app", default="", help="label for requests with no code match (default: unmatched)")
    args = ap.parse_args()
    req_file = args.trace / "requests.jsonl"
    if not req_file.exists():
        raise SystemExit(f"{req_file} missing: run trace.sh first")
    locs = code_locations(args.trace)
    out = args.out or args.trace / "maltego.csv"
    rows, seen = [], set()
    for line in req_file.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        host = (r.get("host") or "").strip()
        if not host:
            continue
        scheme = "https" if (r.get("sni") or r.get("scheme") == "https") else (r.get("scheme") or "http")
        path = (r.get("path") or "/").split("?", 1)[0]
        ip = r.get("dst") or ""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            ip = ""
        row = {
            "code_location": locs.get(str(r.get("frame")), args.app or "unmatched"),
            "url": f"{scheme}://{host}{path}",
            "domain": host.split(":")[0],
            "ip": ip,
            "method": r.get("method") or "",
            "fields_sent": " ".join(sorted(set(r.get("body_keys", []) + r.get("query_params", [])))),
            "carries_data": "yes" if r.get("carries_data") else "no",
        }
        key = tuple(row.values())
        if key not in seen:
            seen.add(key)
            rows.append(row)
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    print(f"  {len(rows)} row(s) -> {out}  (Maltego: Import | Export > Import Graph - 3rd Party Table)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
