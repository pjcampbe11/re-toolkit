#!/usr/bin/env python3
"""capa_batch.py - run Mandiant capa over an app's binaries, one JSON result per binary.

Picks ELF and PE files under the given paths (no symlinks, under 100 MB), binaries that
match_source.py tied to a captured request first (--matches), at most --max of them,
and runs `capa -q -j` on each into OUT/<nn>-<name>.json. A binary capa can't analyze
(an architecture or format it doesn't support, a corrupt file) is reported and skipped:
the batch only fails if capa is missing or not one binary could be analyzed.

capa tags each capability with MITRE ATT&CK and MBC IDs; mitre_map.py picks those up.

Usage:
  python3 scripts/capa_batch.py --out trace/capa app/ [more paths] [--max 5] [--matches trace/matches.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

MAX_BYTES = 100 * 1024 * 1024


def is_binary(p: Path) -> bool:
    try:
        with p.open("rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head == b"\x7fELF" or head[:2] == b"MZ"


def candidates(paths: list[str], matches: Path | None):
    """Request-linked binaries first (binary@0x... hits), then everything else."""
    roots = [Path(p) for p in paths]
    if matches and matches.exists():
        try:
            for r in json.loads(matches.read_text()).get("results", []):
                for c in r.get("candidates", []):
                    if "@0x" in ((c.get("best_hit") or {}).get("at") or ""):
                        f = Path(c["file"])
                        for root in roots:
                            p = f if f.is_absolute() else (root / f if root.is_dir() else root.parent / f)
                            if p.is_file():
                                yield p
        except (ValueError, KeyError):
            pass
    for root in roots:
        if root.is_file():
            yield root
        elif root.is_dir():
            yield from sorted(q for q in root.rglob("*") if q.is_file())


def pick(paths: list[str], limit: int, matches: Path | None) -> list[Path]:
    out, seen = [], set()
    for p in candidates(paths, matches):
        if p.is_symlink() or p.resolve() in seen or p.stat().st_size > MAX_BYTES or not is_binary(p):
            continue
        seen.add(p.resolve())
        out.append(p)
        if len(out) >= limit:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="capa over an app's binaries")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--max", type=int, default=5)
    ap.add_argument("--matches", type=Path, help="matches.json: analyze request-linked binaries first")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per binary")
    args = ap.parse_args()
    capa = shutil.which("capa")
    if not capa:
        print("capa is not installed (sudo bash scripts/setup_re.sh --yes --only capa)", file=sys.stderr)
        return 2
    bins = pick(args.paths, args.max, args.matches)
    if not bins:
        print("  no ELF/PE binaries in the inputs")
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    ok = 0
    for i, b in enumerate(bins):
        dest = args.out / f"{i:02d}-{b.name}.json"
        label = str(b) if len(str(b)) <= 60 else "..." + str(b)[-57:]
        try:
            # COLUMNS keeps capa's (rich) log lines unwrapped so the reason reads cleanly.
            proc = subprocess.run([capa, "-q", "-j", str(b)], capture_output=True, text=True,
                                  timeout=args.timeout, env={**os.environ, "COLUMNS": "400"})
        except subprocess.TimeoutExpired:
            print(f"  {label:<60} timed out after {args.timeout}s")
            continue
        try:
            doc = json.loads(proc.stdout) if proc.returncode == 0 else None
        except ValueError:
            doc = None
        if doc is None:
            # capa logs "ERROR capa: <message>   helpers.py:NNN"; keep the messages.
            msgs = []
            for ln in proc.stderr.splitlines():
                if "capa:" in ln and ln.lstrip().startswith(("ERROR", "WARNING")):
                    m = re.sub(r"\s+\S+\.py:\d+\s*$", "", ln.split("capa:", 1)[1]).strip()
                    if m and any(ch.isalpha() for ch in m):
                        msgs.append(m)
            reason = (" ".join(msgs) or "unknown error")[:140]
            print(f"  {label:<60} skipped: {reason}")
            continue
        dest.write_text(proc.stdout)
        rules = doc.get("rules") or {}
        attack = sorted({a["id"] for r in rules.values() for a in r.get("meta", {}).get("attack", []) if a.get("id")})
        print(f"  {label:<60} {len(rules)} capabilities; ATT&CK: {', '.join(attack) or 'none'}")
        ok += 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
