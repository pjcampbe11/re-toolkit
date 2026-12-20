#!/usr/bin/env python3
"""mem_hunt.py - find what the capture showed inside a process memory dump.

Give it a core file (from `memory.sh dump`, i.e. gdb's gcore) or any raw memory dump,
and the requests.jsonl from a trace. It searches the memory for every destination host,
path (query string removed), custom header name and body field name the capture saw, in
ASCII and UTF-16LE, and reports where each one lives:

  - the virtual address (from the core's PT_LOAD segments)
  - the region: the mapped file it belongs to (from the core's NT_FILE note), or
    "anonymous" (heap, thread stacks, mmap'd buffers: where request bodies, decrypted
    responses and keys usually sit)

Why: when the TLS library can't be hooked (static, custom or unusual TLS), the plaintext
still passes through memory. Hosts in a library's read-only data say "this library knows
the endpoint"; the same host in anonymous memory says "a request was built here". With
--preview N you get N bytes either side of each hit (escaped text) to read the buffer
around it: that can include tokens, so it's off by default.

Usage:
  python3 scripts/mem_hunt.py core.4242 --requests trace/requests.jsonl
  python3 scripts/mem_hunt.py core.4242 --requests trace/requests.jsonl --json
  python3 scripts/mem_hunt.py dump.raw --needle api.example.com --needle /v1/collect
  python3 scripts/mem_hunt.py core.4242 --requests trace/requests.jsonl --preview 48
"""
from __future__ import annotations

import argparse
import json
import mmap
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

PT_LOAD, PT_NOTE, NT_FILE = 1, 4, 0x46494C45
MAX_SAMPLES = 5


def needles_from_requests(path: Path) -> dict[str, str]:
    """{needle: kind} from a requests.jsonl. Short or generic strings are skipped:
    they'd match all over memory and mean nothing."""
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("host"):
            out[r["host"].split(":")[0]] = "host"
        p = (r.get("path") or "").split("?", 1)[0]
        if len(p) >= 5 and p != "/":
            out[p] = "path"
        for h in r.get("header_names", []):
            if h.startswith("x-") and len(h) >= 5:
                out[h] = "header"
        for k in r.get("body_keys", []):
            if len(k) >= 4:
                out[f'"{k}"'] = "field"           # as a JSON key, to cut noise
    return out


def core_layout(mm) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int, str]]]:
    """(PT_LOAD list of (file_offset, vaddr, filesz), NT_FILE list of (start, end, file_ofs, path))
    for an ELF64 little-endian core, or ([], []) for anything else (raw dumps)."""
    if mm[:4] != b"\x7fELF" or mm[4] != 2 or mm[5] != 1 or struct.unpack_from("<H", mm, 16)[0] != 4:
        return [], []
    phoff = struct.unpack_from("<Q", mm, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", mm, 0x36)
    loads, files = [], []
    for i in range(phnum):
        p_type, _flags, off, vaddr, _paddr, filesz, _memsz, _align = struct.unpack_from("<IIQQQQQQ", mm, phoff + i * phentsize)
        if p_type == PT_LOAD and filesz:
            loads.append((off, vaddr, filesz))
        elif p_type == PT_NOTE:
            pos, end = off, off + filesz
            while pos + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from("<III", mm, pos)
                name_end = pos + 12 + ((namesz + 3) & ~3)
                desc = mm[name_end:name_end + descsz]
                if ntype == NT_FILE and len(desc) >= 16:
                    count, _page = struct.unpack_from("<QQ", desc, 0)
                    triples = [struct.unpack_from("<QQQ", desc, 16 + 24 * j) for j in range(count)]
                    names = desc[16 + 24 * count:].split(b"\x00")
                    for (start, stop, fofs), name in zip(triples, names):
                        files.append((start, stop, fofs, name.decode("utf-8", "replace")))
                pos = name_end + ((descsz + 3) & ~3)
    return loads, files


def locate(offset: int, loads, files) -> tuple[int | None, str]:
    for off, vaddr, size in loads:
        if off <= offset < off + size:
            va = vaddr + offset - off
            for start, stop, _fo, name in files:
                if start <= va < stop:
                    return va, name
            return va, "anonymous"
    return None, "raw" if not loads else "core metadata"


def main() -> int:
    ap = argparse.ArgumentParser(description="find captured hosts/paths/fields in a memory dump")
    ap.add_argument("dump", type=Path, help="core file (gcore) or raw memory dump")
    ap.add_argument("--requests", type=Path, help="trace/requests.jsonl to take needles from")
    ap.add_argument("--needle", action="append", default=[], help="extra string to look for (repeatable)")
    ap.add_argument("--preview", type=int, default=0, help="bytes of context either side (off: may show tokens)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    needles = needles_from_requests(args.requests) if args.requests else {}
    needles.update({n: "needle" for n in args.needle})
    if not needles:
        print("nothing to look for: give --requests and/or --needle", file=sys.stderr)
        return 2
    # One pass over memory: a single alternation of every needle, ASCII and UTF-16LE.
    variants = {}
    for n in needles:
        variants[n.encode()] = (n, "ascii")
        variants[n.encode("utf-16le")] = (n, "utf16")
    rx = re.compile(b"|".join(re.escape(v) for v in sorted(variants, key=len, reverse=True)))

    with args.dump.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        loads, files = core_layout(mm)
        hits = defaultdict(lambda: {"count": 0, "regions": defaultdict(int), "samples": []})
        for m in rx.finditer(mm):
            needle, enc = variants[m.group(0)]
            va, region = locate(m.start(), loads, files)
            if region == "core metadata":
                continue                         # notes/headers, not process memory
            h = hits[needle]
            h["count"] += 1
            h["regions"][region] += 1
            if len(h["samples"]) < MAX_SAMPLES:
                s = {"vaddr": hex(va) if va is not None else None, "file_offset": hex(m.start()), "region": region, "encoding": enc}
                if args.preview:
                    a, b = max(0, m.start() - args.preview), min(len(mm), m.end() + args.preview)
                    s["context"] = mm[a:b].decode("latin-1").encode("unicode_escape").decode()
                h["samples"].append(s)

    rows = []
    for n, kind in needles.items():
        h = hits.get(n)
        rows.append({"needle": n, "kind": kind, "count": h["count"] if h else 0,
                     "regions": dict(h["regions"]) if h else {}, "samples": h["samples"] if h else []})
    if args.json:
        print(json.dumps({"dump": str(args.dump), "core": bool(loads), "mappings": len(files), "results": rows}, indent=2))
        return 0
    print(f"{args.dump}: {'ELF core, ' + str(len(loads)) + ' segments, ' + str(len(files)) + ' file mappings' if loads else 'raw dump'}")
    for r in sorted(rows, key=lambda r: (-r["count"], r["needle"])):
        if not r["count"]:
            print(f"  {r['kind']:<6} {r['needle']:<40} not found")
            continue
        regions = ", ".join(f"{Path(k).name if k.startswith('/') else k} x{v}" for k, v in sorted(r["regions"].items(), key=lambda kv: -kv[1]))
        print(f"  {r['kind']:<6} {r['needle']:<40} {r['count']:>5} hit(s): {regions}")
        for s in r["samples"][:2]:
            print(f"           at {s['vaddr'] or s['file_offset']} ({s['encoding']})" + (f"  {s['context']}" if "context" in s else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
