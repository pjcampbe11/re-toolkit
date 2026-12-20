#!/usr/bin/env python3
"""
build_report.py - join the trace outputs into one report.md, one section per request.

trace.sh calls this last. It reads whatever is in the trace folder and skips what
isn't there, so a run without VirusTotal or without REA still gets a report:

  requests.jsonl   what left (requests_from_pcap.py)             required
  matches.json     candidate code locations (match_source.py)     optional
  yara.txt         YARA hits on the app (starter rules + hunt)    optional
  rea_pcap.json    REA's independent read of the same capture     optional
  rea_har.json     same, for HAR input                            optional
  vt.json          VirusTotal results (vt_enrich.py)              optional
  vt_plan.json     what VirusTotal WOULD be asked (--dry-run)     optional
  llm_review.json  a model's review of the candidates             optional

Usage:  python3 scripts/build_report.py TRACE_DIR > TRACE_DIR/report.md
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def load_json(path: Path):
    return json.loads(path.read_text()) if path.exists() else None


def load_yara(path: Path) -> list[tuple[str, str]]:
    """yara's default output is 'RULE PATH' per line."""
    if not path.exists():
        return []
    hits = []
    for line in path.read_text().splitlines():
        rule, _, target = line.partition(" ")
        if rule and target:
            hits.append((rule, target))
    return hits


def rea_crosscheck(rea: dict | None, requests: list[dict]) -> list[str]:
    """Compare REA's reading of the capture with ours. Two independent readers of the
    same file should agree; a gap means one of them mis-parsed something."""
    if not rea:
        return ["REA cross-check not run (rea not installed, --no-rea, or keylog input)."]
    n = rea.get("normalized_result") or {}

    def reduce(url: str) -> str:
        """scheme://host/path?query -> host/path(+'?' if it had a query)"""
        rest = url.split("://", 1)[-1]
        base, sep, _ = rest.partition("?")
        return base + ("?" if sep else "")

    ours = set()
    for r in requests:
        host = (r.get("host") or r.get("sni") or "").split(":")[0]
        ours.add(f"{host}{r.get('path') or ''}{'?' if r.get('query_params') else ''}")

    if "records" in n:  # HAR, via inspect_web_network_capture
        theirs = {reduce((rec.get("reported") or {}).get("request", {}).get("url", ""))
                  for rec in n["records"]}
        label = f"REA read the same HAR independently (inspect_web_network_capture, {n.get('format')})."
        lines = [label, f"- Requests: REA {len(theirs)}, this toolkit {len(ours)}"
                 + (" (match)" if theirs == ours else "")]
    else:  # pcap/pcapng, via inspect_pcap_capture
        theirs = {reduce(u) for u in n.get("http_request_uris") or []}
        rea_sni = set(n.get("tls_sni_values") or [])
        ours_sni = {r["sni"] for r in requests if r.get("sni")}
        lines = [f"REA read the same capture independently (tshark via inspect_pcap_capture). "
                 f"Coverage: {n.get('coverage')}.",
                 f"- HTTP request URIs: REA {len(theirs)}, this toolkit {len(ours)}"
                 + (" (match)" if theirs == ours else ""),
                 f"- TLS server names: REA {len(rea_sni)}, this toolkit {len(ours_sni)}"
                 + (" (match)" if rea_sni == ours_sni else "")]
    for u in sorted(theirs - ours):
        lines.append(f"  - only REA saw: `{u}`")
    for u in sorted(ours - theirs):
        lines.append(f"  - only this toolkit saw: `{u}`")
    return lines


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = Path(sys.argv[1])
    req_path = d / "requests.jsonl"
    if not req_path.exists():
        sys.exit(f"{req_path} missing: run requests_from_pcap.py first")
    requests = [json.loads(x) for x in req_path.read_text().splitlines() if x.strip()]
    matches = load_json(d / "matches.json") or {"results": []}
    by_frame = {m["request"]: m for m in matches["results"]}
    yara_hits = load_yara(d / "yara.txt")
    vt = load_json(d / "vt.json")
    vt_plan = load_json(d / "vt_plan.json")
    vt_by_value = {r["value"]: r for r in (vt or {}).get("results", [])}

    flagged = [r for r in requests if r.get("carries_data")]
    hosts = sorted({r.get("host") or r.get("sni") for r in flagged if r.get("host") or r.get("sni")})

    out = ["# RE Toolkit trace report", ""]
    out.append(f"{len(requests)} HTTP requests in the capture; **{len(flagged)} carry data** "
               f"to {len(hosts)} host(s): {', '.join(f'`{h}`' for h in hosts) or 'none'}.")
    out.append("")
    out.append("Values (tokens, ids, body text) are left out on purpose. Field names are shown; "
               "re-run requests_from_pcap.py with --preview N to see values locally.")
    out.append("")

    out.append("## Requests that carry data")
    out.append("")
    for r in flagged:
        key = f"frame {r['frame']}"
        out.append(f"### {key}: {r['method']} `{r.get('host')}{r.get('path')}`")
        out.append("")
        out.append(f"- When / how: {r.get('time')}, {r['proto']}, to {r.get('dst')}:{r.get('dport')}"
                   + (f", SNI `{r['sni']}`" if r.get("sni") else ""))
        if r.get("sni") and r.get("host") and r["sni"] != r["host"].split(":")[0]:
            out.append(f"- **SNI and Host differ** (`{r['sni']}` vs `{r['host']}`): fronting, a proxy, or a shared connection. Check it.")
        out.append(f"- Why flagged: {', '.join(r['data_reasons'])}")
        fields = r.get("query_params", []) + r.get("body_keys", [])
        out.append(f"- Fields sent: {', '.join(f'`{f}`' for f in fields) or 'none named (opaque body)'}"
                   + (f"; body {r['body_bytes']} bytes, sha256 `{r['body_sha256'][:16]}...`" if r.get("body_sha256") else ""))
        m = by_frame.get(key)
        if m and m["candidates"]:
            best = m["candidates"][0]
            out.append(f"- Most likely code: **`{best['best_hit']['at']}`** "
                       f"(score {best['score']}, matched {', '.join(best['matched'])})")
            for c in m["candidates"][1:]:
                out.append(f"  - also: `{c['best_hit']['at']}` (score {c['score']}, matched {', '.join(c['matched'])})")
            if m.get("not_found"):
                out.append(f"  - not found in the code: {', '.join(f'`{n}`' for n in m['not_found'])}")
        elif matches["results"]:
            out.append("- Most likely code: no candidates. Strings may be built at runtime, obfuscated, or packed.")
        host = (r.get("host") or "").split(":")[0]
        if host in vt_by_value:
            v = vt_by_value[host]
            out.append(f"- VirusTotal (`{host}`): {v.get('verdict') or v.get('status')}"
                       + (f", {v.get('malicious')} malicious / {v.get('suspicious')} suspicious" if v.get("status") == "found" else "")
                       + f" ([link]({v.get('link')}))")
        out.append("")

    out.append("## YARA on the app")
    out.append("")
    if yara_hits:
        for rule, target in yara_hits:
            out.append(f"- `{rule}`: `{target}`")
    else:
        out.append("No YARA hits, or YARA wasn't run.")
    out.append("")

    out.append("## VirusTotal")
    out.append("")
    if vt:
        out.append(f"{vt.get('api_requests_used', 0)} API requests used. Lookup only; nothing was uploaded.")
        out.append("")
        for v in vt["results"]:
            label = v["value"] if v["kind"] != "file" else v["value"][:16] + "..."
            out.append(f"- {v['kind']} `{label}`: {v.get('verdict') or v.get('status')}"
                       + (f" ({v.get('malicious')}/{v.get('suspicious')} mal/sus)" if v.get("status") == "found" else "")
                       + (f", {v.get('note')}" if v.get("note") else ""))
    elif vt_plan:
        out.append(f"Not run (no `--vt`). Would use {vt_plan['requests_needed']} API requests, "
                   f"about {vt_plan['approx_minutes']} min on the free tier. "
                   f"{len(vt_plan['not_sent'])} reserved/internal indicators would not be sent.")
    else:
        out.append("Not run.")
    out.append("")

    llm = load_json(d / "llm_review.json")
    if llm:
        out.append("## Model review (opinion, not a finding)")
        out.append("")
        out.append(f"`{llm['model']}` via {llm['provider']} ({'local' if llm['local'] else 'remote'}) "
                   "read the code excerpts for each request. Treat this as a second pair of eyes; "
                   "details in llm_review.md.")
        out.append("")
        for r in llm["results"]:
            a = r.get("answer") or {}
            loc = f" at `{a['location']}`" if a.get("location") else ""
            note = f" ({a['location_note']})" if a.get("location_note") else ""
            fn = f", function `{a['function']}`" if a.get("function") else ""
            out.append(f"- {r['request']} `{r['summary']}`: **{a.get('verdict', 'unknown')}**{loc}{fn}{note}"
                       + (f"; error: {r['error']}" if r.get("error") else ""))
        out.append("")

    capa_dir = d / "capa"
    capa_files = sorted(capa_dir.glob("*.json")) if capa_dir.is_dir() else []
    if capa_files:
        out.append("## capa: what the binaries can do")
        out.append("")
        for f in capa_files:
            doc = load_json(f) or {}
            rules = doc.get("rules") or {}
            sample = (doc.get("meta", {}).get("sample", {}).get("path")) or f.stem
            net = sorted(n for n, r in rules.items() if "communication" in (r.get("meta", {}).get("namespace") or ""))
            out.append(f"- `{sample}`: {len(rules)} capabilities" + (f"; network: {', '.join(net[:8])}" if net else ""))
        out.append("")

    mitre = (d / "mitre.md").read_text() if (d / "mitre.md").exists() else ""
    if mitre:
        out.append("## MITRE ATT&CK / ATLAS")
        out.append("")
        out.append("What the observed behavior corresponds to if the software is malicious or abused; "
                   "a description, not a verdict. Open `attack-enterprise.json` in ATT&CK Navigator "
                   "(Open Existing Layer > Upload from local) for the matrix view.")
        out.append("")
        out.append(mitre.rstrip())
        out.append("")
    if (d / "maltego.csv").exists():
        out.append("Maltego: `maltego.csv` imports with Import | Export > Import Graph - 3rd Party Table "
                   "(column mapping in docs/integrations.md).")
        out.append("")

    out.append("## Cross-check")
    out.append("")
    rea = load_json(d / "rea_pcap.json") or load_json(d / "rea_har.json")
    out.extend(rea_crosscheck(rea, requests))
    out.append("")
    out.append("## Next")
    out.append("")
    out.append("Open Codex in the app's folder and give it `prompts/codex-trace.md` with this folder's path. "
               "It confirms each candidate by following the call path ($graphify for source, REA's "
               "Ghidra/IDA/Hopper providers for binaries) instead of starting from scratch.")
    print("\n".join(out))


if __name__ == "__main__":
    main()
