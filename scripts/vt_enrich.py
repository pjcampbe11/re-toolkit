#!/usr/bin/env python3
"""
vt_enrich.py - VirusTotal reputation for what the app talked to and what it's made of.

Looks up, through the VirusTotal API v3:
  - every destination host in requests.jsonl (Host / :authority, and TLS SNI)
  - every public destination IP in requests.jsonl
  - the SHA-256 of every file you point --files at (the app's binaries, libraries,
    extracted APK contents, dropped payloads)

LOOKUP ONLY. This script has no upload code at all.
  Uploading a file to VirusTotal shares it with VirusTotal's paying customers, who can
  download it. For a private or internal app that's a data leak. A hash lookup reveals
  only the hash. "Not found" on a hash is a result, not an error: it usually means
  the binary is private or new, which is worth knowing on its own. If you decide a
  sample should be uploaded, do it yourself in the web UI, on purpose.

API key
  Read from the VT_API_KEY environment variable (or --key-file). Never pass it on the
  command line: it ends up in shell history and `ps`. It's never written to output,
  logs or the cache.

Quota
  The free Public API allows 4 requests a minute and 500 a day, and its terms don't
  allow commercial use. The default pacing (one request every 15.5 seconds) stays under
  the minute limit; --per-minute raises it for a premium key. Results are cached in
  .vt-cache/ for 24 hours (--cache-ttl) so re-running a report doesn't spend quota
  twice. --dry-run shows what would be looked up and how many requests it would cost.

Skipped on purpose (never sent to VirusTotal)
  Reserved and internal names (.test .example .invalid .local .localhost .internal
  .lan .home.arpa) and private, loopback, link-local and other non-public IPs. Looking
  those up leaks your internal naming to a third party and returns nothing useful.

Usage
  export VT_API_KEY=...            # or: --key-file ~/.config/vt/key
  python3 scripts/vt_enrich.py --requests requests.jsonl --dry-run
  python3 scripts/vt_enrich.py --requests requests.jsonl --files ./app/bin --summary
  python3 scripts/vt_enrich.py --hash 0123...cdef > vt.json

Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
RESERVED_SUFFIXES = (".test", ".example", ".invalid", ".local", ".localhost",
                     ".internal", ".lan", ".home.arpa", ".corp")


# ----------------------------------------------------------------------------------------
# Collecting indicators
# ----------------------------------------------------------------------------------------
def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_public_domain(name: str) -> bool:
    name = name.lower().rstrip(".")
    if not name or "." not in name or is_ip(name):
        return False
    return not (name.endswith(RESERVED_SUFFIXES) or name in {"localhost"})


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_binary_file(path: Path) -> bool:
    """NUL byte in the first 8 KiB: compiled code, archives, images. Source and config
    files are text; VirusTotal rarely knows anything about them, so --binaries-only
    skips them to save quota."""
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return False


def collect(requests_path: str | None, files: list[str], hashes: list[str],
            binaries_only: bool = False):
    """Return (indicators, skipped). An indicator is (kind, value, where_seen)."""
    found: dict[tuple[str, str], set] = {}
    skipped: list[dict] = []

    def add(kind, value, where):
        found.setdefault((kind, value), set()).add(where)

    if requests_path:
        for line in Path(requests_path).read_text().splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            where = f"frame {r.get('frame')}"
            for name in {r.get("host"), r.get("sni")}:
                if not name:
                    continue
                name = str(name).split(":")[0].lower()
                if is_ip(name):
                    continue  # IP in Host header: handled via dst below
                if is_public_domain(name):
                    add("domain", name, where)
                else:
                    skipped.append({"value": name, "reason": "reserved or internal name"})
            dst = r.get("dst")
            if dst:
                if is_public_ip(dst):
                    add("ip", dst, where)
                else:
                    skipped.append({"value": dst, "reason": "non-public address"})
    for root in files:
        root_path = Path(root)
        paths = [root_path] if root_path.is_file() else sorted(p for p in root_path.rglob("*") if p.is_file())
        for p in paths:
            if p.name == "unpack-manifest.json":
                continue
            if binaries_only and not is_binary_file(p):
                continue
            add("file", sha256_file(p), str(p))
    for h in hashes:
        h = h.strip().lower()
        if len(h) in (32, 40, 64) and all(c in "0123456789abcdef" for c in h):
            add("file", h, "command line")
        else:
            sys.exit(f"not an MD5/SHA-1/SHA-256 hash: {h}")
    # De-duplicate skipped entries.
    uniq = {(s["value"], s["reason"]) for s in skipped}
    skipped = [{"value": v, "reason": why} for v, why in sorted(uniq)]
    return [(k, v, sorted(w)) for (k, v), w in sorted(found.items())], skipped


# ----------------------------------------------------------------------------------------
# VirusTotal client
# ----------------------------------------------------------------------------------------
def endpoint(kind: str, value: str) -> tuple[str, str]:
    """API URL and web UI link for one indicator."""
    path = {"domain": "domains", "ip": "ip_addresses", "file": "files"}[kind]
    gui = {"domain": "domain", "ip": "ip-address", "file": "file"}[kind]
    return f"{API}/{path}/{value}", f"{GUI}/{gui}/{value}"


def http_get(url: str, key: str, timeout: int = 30) -> tuple[int, dict | None]:
    """GET with the key in the x-apikey header (VirusTotal's documented auth)."""
    req = urllib.request.Request(url, headers={"x-apikey": key, "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        try:
            body = json.loads(err.read() or b"{}")
        except ValueError:
            body = None
        return err.code, body


def summarise(kind: str, value: str, status: int, body: dict | None, gui: str) -> dict:
    """Keep the fields an analyst reads; drop the rest of the (large) VT object."""
    out = {"kind": kind, "value": value, "link": gui}
    if status == 404:
        out["status"] = "not_found"
        out["note"] = ("VirusTotal has never seen this file. Likely private or new. "
                       "Not uploaded by this tool." if kind == "file"
                       else "No VirusTotal record.")
        return out
    attrs = ((body or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    out.update({
        "status": "found",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attrs.get("reputation"),
        "last_analysis_date": attrs.get("last_analysis_date"),
    })
    if kind == "domain":
        out["categories"] = sorted(set((attrs.get("categories") or {}).values()))
        out["registrar"] = attrs.get("registrar")
    elif kind == "ip":
        out["as_owner"] = attrs.get("as_owner")
        out["country"] = attrs.get("country")
    elif kind == "file":
        out["names"] = (attrs.get("names") or [])[:5]
        out["type"] = attrs.get("type_description")
        out["first_seen"] = attrs.get("first_submission_date")
        threat = attrs.get("popular_threat_classification") or {}
        out["threat_label"] = threat.get("suggested_threat_label")
    out["verdict"] = ("malicious" if out["malicious"] >= 3 else
                      "suspicious" if out["malicious"] or out["suspicious"] else "clean-so-far")
    return out


class Cache:
    """One JSON file per indicator under .vt-cache/. Stores summaries, never the key."""

    def __init__(self, directory: Path, ttl_hours: float):
        self.dir, self.ttl = directory, ttl_hours * 3600

    def _path(self, kind: str, value: str) -> Path:
        return self.dir / f"{kind}-{hashlib.sha256(value.encode()).hexdigest()[:32]}.json"

    def get(self, kind: str, value: str) -> dict | None:
        p = self._path(kind, value)
        if self.ttl <= 0 or not p.exists():
            return None
        item = json.loads(p.read_text())
        return item["result"] if time.time() - item["saved"] < self.ttl else None

    def put(self, kind: str, value: str, result: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self._path(kind, value).write_text(json.dumps({"saved": time.time(), "result": result}))


def enrich(indicators, key: str, cache: Cache, per_minute: float,
           fetch: Callable = http_get, sleep: Callable = time.sleep, max_requests: int = 500):
    """Look up each indicator, pacing requests, honouring the cache and 429 back-off."""
    interval = 60.0 / per_minute + 0.5 if per_minute > 0 else 0
    results, used, last = [], 0, None
    for kind, value, where in indicators:
        cached = cache.get(kind, value)
        if cached:
            results.append({**cached, "seen_in": where, "cached": True})
            continue
        if used >= max_requests:
            results.append({"kind": kind, "value": value, "seen_in": where,
                            "status": "skipped", "note": "request budget reached (--max-requests)"})
            continue
        url, gui = endpoint(kind, value)
        for attempt in range(4):
            if last is not None and interval:
                wait = interval - (time.monotonic() - last)
                if wait > 0:
                    sleep(wait)
            last = time.monotonic()
            status, body = fetch(url, key)
            used += 1
            if status == 429:  # quota: VT asks you to wait; back off a full minute
                sleep(60)
                continue
            break
        if status in (401, 403):
            sys.exit(f"VirusTotal refused the API key (HTTP {status}). Check VT_API_KEY.")
        if status not in (200, 404):
            results.append({"kind": kind, "value": value, "seen_in": where, "link": gui,
                            "status": "error", "http_status": status})
            continue
        summary = summarise(kind, value, status, body, gui)
        cache.put(kind, value, summary)
        results.append({**summary, "seen_in": where, "cached": False})
    return results, used


def read_key(key_file: str | None) -> str:
    if key_file:
        return Path(key_file).expanduser().read_text().strip()
    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        sys.exit("Set VT_API_KEY (export VT_API_KEY=...) or pass --key-file. "
                 "Don't put the key on the command line.")
    return key


def summary_table(results: list[dict]) -> str:
    lines = [f"{'kind':6}  {'verdict':13}  {'mal/sus':7}  value  (seen in)"]
    for r in results:
        verdict = r.get("verdict") or r.get("status")
        ms = f"{r.get('malicious', '-')}/{r.get('suspicious', '-')}"
        value = r["value"] if r["kind"] != "file" else r["value"][:16] + "..."
        seen = ", ".join(r.get("seen_in") or [])[:60]
        lines.append(f"{r['kind']:6}  {verdict:13}  {ms:7}  {value}  ({seen})")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--requests", help="requests.jsonl from requests_from_pcap.py")
    ap.add_argument("--files", nargs="*", default=[], help="files or folders to hash and look up")
    ap.add_argument("--binaries-only", action="store_true",
                    help="with --files, only hash files that look compiled (skip source/text)")
    ap.add_argument("--hash", nargs="*", default=[], dest="hashes", help="hashes to look up")
    ap.add_argument("--key-file", help="file holding the API key (instead of VT_API_KEY)")
    ap.add_argument("--per-minute", type=float, default=4, help="request rate (default 4, the Public API limit)")
    ap.add_argument("--max-requests", type=int, default=500, help="stop after this many API calls (default 500)")
    ap.add_argument("--cache-dir", default=".vt-cache", help="cache folder (default .vt-cache)")
    ap.add_argument("--cache-ttl", type=float, default=24, help="cache lifetime in hours; 0 disables (default 24)")
    ap.add_argument("--dry-run", action="store_true", help="list what would be looked up; no network, no key needed")
    ap.add_argument("--summary", action="store_true", help="print a table instead of JSON")
    args = ap.parse_args()

    if not (args.requests or args.files or args.hashes):
        ap.error("give --requests, --files and/or --hash")
    indicators, skipped = collect(args.requests, args.files, args.hashes, args.binaries_only)
    cache = Cache(Path(args.cache_dir), args.cache_ttl)

    if args.dry_run:
        todo = [(k, v, w) for k, v, w in indicators if not cache.get(k, v)]
        minutes = len(todo) / args.per_minute if args.per_minute else 0
        print(json.dumps({
            "would_look_up": [{"kind": k, "value": v, "seen_in": w} for k, v, w in todo],
            "already_cached": len(indicators) - len(todo),
            "requests_needed": len(todo),
            "approx_minutes": round(minutes, 1),
            "not_sent": skipped,
        }, indent=2))
        return

    results, used = enrich(indicators, read_key(args.key_file), cache, args.per_minute,
                           max_requests=args.max_requests)
    if args.summary:
        print(summary_table(results))
        print(f"\n{used} API requests used; {len(skipped)} indicators not sent (reserved/internal)")
    else:
        print(json.dumps({"results": results, "api_requests_used": used, "not_sent": skipped}, indent=2))


if __name__ == "__main__":
    main()
