#!/usr/bin/env python3
"""
match_source.py - point each captured request at the code that most likely built it.

This is the "exact file:line" half of the workflow, done deterministically. It takes the
requests.jsonl that requests_from_pcap.py wrote and searches the app for the pieces of
each request that a developer had to type somewhere: the host name, the URL path, query
parameter names, JSON/form field names, and custom header names.

What it can search
  Plain files
    Source and text (any language, config, XML, JSON, minified JS): hits as file:line.
    Compiled files (anything with a NUL byte in its first 8 KiB: ELF, PE, Mach-O, DEX,
    .class, .NET assemblies, .so/.dll/.dylib, resources.arsc, Hermes/V8 bytecode...):
    printable ASCII and UTF-16LE strings are pulled out with byte offsets, like
    `strings -t x`, and hits are reported as file@0xOFFSET. Hand that offset to Ghidra,
    IDA or Hopper through REA (rea decompile FILE --file-offset=0x... --provider ghidra)
    to get the function that uses it. See docs/reverse-engineering.md.

  Containers, opened recursively (nested up to 4 deep), reported as
  outer.unpacked/inner paths (the same paths unpack.py writes to disk)
    zip family: .zip .apk .aab .apks .xapk .apkm .jar .aar .war .ear .ipa .whl .egg
      .nupkg .vsix .xpi .crx (Chrome's header is skipped) .appx .msix .appxbundle
      .msixbundle .epub .docx .xlsx .pptx, and any other file that is a zip inside
    tar family: .tar .tar.gz .tgz .tar.bz2 .tbz2 .tar.xz .txz
    ar archives: .deb packages, static libraries (.a)
    single-file compression: .gz .bz2 .xz .lzma
    Electron .asar archives (app.asar holds the whole app's JavaScript)

  Source maps
    .map files and inline base64 source maps in .js/.css files are expanded into the
    ORIGINAL sources they carry (sourcesContent), so a hit in a minified bundle comes
    back as  bundle.js.map.unpacked/webpack:///src/api/telemetry.ts:31  instead of line 1.

  Not opened here: encrypted archives, .7z and .rar (no standard-library reader), .zst,
  rpm, squashfs/AppImage/snap, cpio, and DMG/MSI/CAB/PKG/ISO. They're still searched as
  raw bytes and listed as "not opened". scripts/unpack.py opens most of them (with 7z,
  rpm2cpio, unsquashfs, zstd); trace.sh runs it first and then calls this script with
  --no-expand on the unpacked folder.

Safety limits (zip bombs, huge files)
  64 MiB per file or archive member read into memory, 1 GiB total extracted per run,
  200,000 members, nesting depth 4. Anything over a limit is listed, not silently
  dropped. Nothing is written to disk and nothing is executed.

How the ranking works (and what it doesn't prove)
  Each indicator has a weight: host 3, full path 3, last path segment 2, custom header
  name 2, query/body field name 1. A file's score for a request is the sum of the
  weights of the DISTINCT indicators it contains. Each candidate also gets a best_hit:
  the single line most likely to be the call site (a full-path hit first, then a path
  segment, then a header, a field, and the host last).

  A match means the string is in the file. It doesn't prove that code sent the packet:
  a string can be dead code, a test, or a copy in a bundled SDK. Treat the output as
  candidates to confirm by following references (graphify for source, REA for binaries).

Usage
  python3 scripts/match_source.py requests.jsonl /path/to/app/src
  python3 scripts/match_source.py requests.jsonl ./app.apk ./libs --only-data --format markdown
  python3 scripts/match_source.py requests.jsonl ./app.asar --top 5 > matches.json

Stdlib only. Reads files, never executes them or extracts them to disk.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import io
import json
import lzma
import os
import re
import struct
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

# Folders that are almost never the app's own code and make results noisy and slow.
# Pass --include-vendored to search them anyway (third-party SDKs live there, and
# sometimes the SDK IS what you're after).
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "graphify-out",
             ".gradle", "build", "dist", "target", ".idea", ".vscode"}

# Field and segment names so common they match everywhere and say nothing.
STOPWORDS = {"id", "ts", "v", "q", "t", "type", "name", "data", "value", "key", "api",
             "page", "size", "limit", "offset", "true", "false", "null", "json", "http",
             "https", "www", "com", "app", "en", "us"}

# Headers every client sends. Only custom ones (x-sdk-version, x-device-id...) are
# useful for locating code.
STANDARD_HEADERS = {"accept", "accept-encoding", "accept-language", "authorization",
                    "cache-control", "connection", "content-length", "content-type",
                    "cookie", "host", "origin", "pragma", "referer", "te",
                    "transfer-encoding", "user-agent", "upgrade-insecure-requests"}

WEIGHTS = {"host": 3, "path": 3, "path_tail": 2, "header": 2, "field": 1}
# Which hit to show as "the" call site when a file has several (lower is better).
BEST_HIT_ORDER = {"path": 0, "path_tail": 1, "header": 2, "field": 3, "host": 4}

MAX_FILE_BYTES = 64 * 1024 * 1024     # per file / per archive member
MAX_TOTAL_BYTES = 1024 * 1024 * 1024  # total bytes extracted from archives per run
MAX_MEMBERS = 200_000
MAX_DEPTH = 4
MIN_STRING = 4                        # shortest printable run kept from binaries
# "Inside this archive" marker, the same one unpack.py uses on disk, so a hit at
# app.apk.unpacked/lib/inner.jar.unpacked/X is the file unpack.py writes at that path.
SEP = ".unpacked"

# Extensions that are zip files under another name. Content is sniffed too, so a zip
# with an unusual extension is still opened; this list covers zips with a prefix
# (CRX headers, self-extracting stubs) where the first bytes aren't "PK".
ZIP_EXTS = {".zip", ".apk", ".aab", ".apks", ".xapk", ".apkm", ".jar", ".aar", ".war",
            ".ear", ".ipa", ".whl", ".egg", ".nupkg", ".vsix", ".xpi", ".crx", ".appx",
            ".msix", ".appxbundle", ".msixbundle", ".epub", ".docx", ".xlsx", ".pptx",
            ".jmod", ".sublime-package"}
NOT_OPENED_EXTS = {".7z", ".rar", ".zst", ".dmg", ".msi", ".cab", ".pkg", ".iso"}


# ----------------------------------------------------------------------------------------
# Indicators: what to look for, per request
# ----------------------------------------------------------------------------------------
def indicators_for(req: dict) -> list[tuple[str, str]]:
    """Return (kind, text) pairs worth searching for one request.

    Path handling: '/v1/collect' is searched whole, and its last meaningful segment
    ('collect') separately, because code often builds URLs from parts
    (BASE + '/v1/' + 'collect'). Segments that look generated (numbers, uuids, hex)
    are dropped: they're values, not code.
    """
    found: list[tuple[str, str]] = []
    if req.get("host"):
        found.append(("host", str(req["host"]).split(":")[0].lower()))
    path = req.get("path") or ""
    if path and path != "/":
        found.append(("path", path))
        segments = [s for s in path.split("/") if s]
        meaningful = [s for s in segments if not re.fullmatch(r"[0-9a-fA-F-]{6,}|\d+", s)]
        if meaningful and meaningful[-1].lower() not in STOPWORDS and len(meaningful[-1]) >= 3:
            found.append(("path_tail", meaningful[-1]))
    for name in (req.get("query_params") or []) + (req.get("body_keys") or []):
        if len(name) >= 3 and name.lower() not in STOPWORDS:
            found.append(("field", name))
    for name in req.get("header_names") or []:
        if name not in STANDARD_HEADERS:
            found.append(("header", name))
    seen, unique = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


# Lines that are comments in the common languages. Hits there are skipped: a comment
# that mentions "device_id" says nothing about which code sends it.
COMMENT_LINE = re.compile(r"^\s*(//|#|\*|/\*|<!--|--|;)")


def needle_regex(kind: str, text: str) -> re.Pattern:
    """Compile one indicator into a regex with boundaries suited to its kind.

    - host: not part of a longer name, so cfg.demo.test doesn't match xcfg.demo.test.
    - path: matches inside full URLs ("https://host/v1/collect"), quoted paths and
      concatenations, but not a relative import: '/config' after a lone '.' or '..'
      (require('./config'), from '../config') is skipped.
    - path_tail: whole token, and not right after './' or '../' (imports again).
    - field, header: whole token only, so 'locale' doesn't match 'locales'.
    Matching is case-insensitive throughout.
    """
    esc = re.escape(text)
    if kind == "host":
        pattern = rf"(?<![\w.-]){esc}(?![\w-])"
    elif kind == "path":
        # A '.' right before the path only counts when it's part of a host name
        # (example.com/config): a quote, space, '(' or start of line before it, or a
        # second dot, means a relative import.
        pattern = rf"(?<!['\"`(\s]\.)(?<!^\.)(?<!\.\.){esc}(?![\w-])"
    elif kind == "path_tail":
        pattern = rf"(?<![\w-])(?<!\./)(?<!\.\./){esc}(?![\w-])"
    else:
        pattern = rf"(?<![\w-]){esc}(?![\w-])"
    return re.compile(pattern, re.IGNORECASE)


# ----------------------------------------------------------------------------------------
# Reading targets: plain files and everything inside containers
# ----------------------------------------------------------------------------------------
class Budget:
    """Tracks the zip-bomb limits across one run, and what was skipped and why."""

    def __init__(self):
        self.total = 0
        self.members = 0
        self.containers = 0
        self.skipped: list[dict] = []     # over a size/depth/count limit
        self.not_opened: list[dict] = []  # formats this script can't read

    def take(self, n: int, where: str) -> bool:
        """Account for n extracted bytes; False (and a note) if a limit would be passed."""
        if n > MAX_FILE_BYTES:
            self.skipped.append({"path": where, "reason": f"over {MAX_FILE_BYTES >> 20} MiB"})
            return False
        if self.total + n > MAX_TOTAL_BYTES or self.members >= MAX_MEMBERS:
            self.skipped.append({"path": where, "reason": "run-wide extraction limit reached"})
            return False
        self.total += n
        self.members += 1
        return True


def capped_read(stream, where: str, budget: Budget) -> bytes | None:
    """Read a (decompressing) stream up to the per-file cap, so a bomb can't fill memory."""
    data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        budget.skipped.append({"path": where, "reason": f"decompresses past {MAX_FILE_BYTES >> 20} MiB"})
        return None
    return data if budget.take(len(data), where) else None


def iter_zip(data: bytes, where: str, budget: Budget):
    """Members of a zip-family archive. Python's zipfile copes with prefixed zips (CRX)."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError):
        return
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = f"{where}{SEP}/{info.filename}"
        if info.flag_bits & 0x1:
            budget.not_opened.append({"path": name, "reason": "encrypted zip member"})
            continue
        if info.file_size > MAX_FILE_BYTES:
            budget.skipped.append({"path": name, "reason": f"over {MAX_FILE_BYTES >> 20} MiB"})
            continue
        try:
            with zf.open(info) as fh:
                member = capped_read(fh, name, budget)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error):
            budget.not_opened.append({"path": name, "reason": "unsupported compression or corrupt member"})
            continue
        if member is not None:
            yield name, member


def iter_tar(data: bytes, where: str, budget: Budget):
    """Members of a tar (plain, gz, bz2 or xz compressed: tarfile detects which)."""
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError, zlib.error):
        return
    with tf:
        try:
            members = tf.getmembers()
        except (tarfile.TarError, EOFError, OSError):
            return
        for info in members:
            if not info.isfile():
                continue  # links, devices, dirs: nothing to read
            name = f"{where}{SEP}/{info.name.removeprefix('./')}"
            if info.size > MAX_FILE_BYTES:
                budget.skipped.append({"path": name, "reason": f"over {MAX_FILE_BYTES >> 20} MiB"})
                continue
            fh = tf.extractfile(info)
            if fh is None:
                continue
            member = fh.read()
            if budget.take(len(member), name):
                yield name, member


def iter_ar(data: bytes, where: str, budget: Budget):
    """Unix ar archives: .deb packages (control.tar.*, data.tar.*) and .a static libs."""
    pos = 8  # after the "!<arch>\n" magic
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        raw_name = header[:16].decode("ascii", "replace").strip()
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            return
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)  # members are 2-byte aligned
        if raw_name in ("/", "//", "/SYM64/"):
            continue  # symbol table / long-name table
        name = f"{where}{SEP}/{raw_name.rstrip('/')}"
        if budget.take(len(body), name):
            yield name, body


def iter_asar(data: bytes, where: str, budget: Budget):
    """Electron .asar: a Chromium Pickle header holding JSON, then the files back to back.

    Layout: uint32 4 | uint32 header_pickle_size | uint32 payload_size | uint32 json_len |
    json | padding. File data starts at 8 + header_pickle_size; each file entry has an
    "offset" (a string) and a "size" relative to that. Entries marked "unpacked" live in
    app.asar.unpacked/ next to the archive and get searched there as normal files.
    """
    if len(data) < 16:
        return
    try:
        _, header_size, _, json_len = struct.unpack("<IIII", data[:16])
        header = json.loads(data[16:16 + json_len].decode("utf-8"))
    except (struct.error, ValueError, UnicodeDecodeError):
        return
    base = 8 + header_size

    def walk(node: dict, prefix: str):
        for fname, entry in sorted((node.get("files") or {}).items()):
            path = f"{prefix}/{fname}" if prefix else fname
            if "files" in entry:
                yield from walk(entry, path)
                continue
            if entry.get("unpacked") or "offset" not in entry:
                continue
            start, size = base + int(entry["offset"]), int(entry.get("size", 0))
            name = f"{where}{SEP}/{path}"
            body = data[start:start + size]
            if budget.take(len(body), name):
                yield name, body

    yield from walk(header, "")


def source_map_sources(text: str, where: str):
    """Yield (virtual path, original source bytes) from a source map's sourcesContent."""
    try:
        smap = json.loads(text)
    except ValueError:
        return
    if not isinstance(smap, dict):
        return
    sections = smap.get("sections")  # "index maps" hold several maps
    maps = ([s.get("map") for s in sections if isinstance(s, dict)]
            if isinstance(sections, list) else [smap])
    for m in maps:
        if not isinstance(m, dict):
            continue
        root = m.get("sourceRoot") or ""
        for src, content in zip(m.get("sources") or [], m.get("sourcesContent") or []):
            if isinstance(src, str) and isinstance(content, str) and content:
                yield f"{where}{SEP}/{root}{src}", content.encode("utf-8")


INLINE_MAP = re.compile(rb"sourceMappingURL=data:application/json[^,]*;base64,([A-Za-z0-9+/=]+)")


def container_kind(name: str, data: bytes) -> str | None:
    """Decide what a blob is, from its first bytes first and its name second."""
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if data[:4] == b"PK\x03\x04" or data[:4] == b"Cr24" or ext in ZIP_EXTS:
        return "zip"
    if data[:8] == b"!<arch>\n":
        return "ar"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00" or ext == ".lzma":
        return "xz"
    if ext == ".asar":
        return "asar"
    if ext == ".map" and data.lstrip()[:1] == b"{":
        return "sourcemap"
    return None


def expand(name: str, data: bytes, budget: Budget, depth: int = 0, containers: bool = True):
    """Yield (display path, bytes) for every leaf file inside `data`, recursively.

    A container is replaced by its contents. A source map yields itself AND the original
    sources it carries; a .js/.css file with an inline map yields itself plus those
    sources. Everything else yields itself.
    """
    if depth > MAX_DEPTH:
        budget.skipped.append({"path": name, "reason": f"nested deeper than {MAX_DEPTH}"})
        return
    ext = os.path.splitext(name.lower())[1]
    if not containers:
        # Already unpacked on disk (trace.sh ran unpack.py): don't open archives again,
        # or every hit would appear twice. Source maps aren't archives: still expanded.
        yield name, data
        if ext == ".map" and data.lstrip()[:1] == b"{":
            yield from source_map_sources(data.decode("utf-8", "replace"), name)
        yield from inline_map_sources(name, ext, data)
        return
    if ext in NOT_OPENED_EXTS:
        budget.not_opened.append({"path": name, "reason": f"{ext} needs an external extractor (7z x, or the platform tool)"})
        yield name, data  # still searched as raw bytes: headers and stored strings show
        return

    kind = container_kind(name, data)
    children: list | None = None
    if kind == "zip":
        children = list(iter_zip(data, name, budget))
        if not children and data[:4] != b"PK\x03\x04":
            kind, children = None, None  # name said zip, content disagreed: plain file
    elif kind == "tar":
        children = list(iter_tar(data, name, budget))
    elif kind == "ar":
        children = list(iter_ar(data, name, budget))
    elif kind == "asar":
        children = list(iter_asar(data, name, budget))
        if not children:
            kind, children = None, None
    elif kind in ("gzip", "bzip2", "xz"):
        # gzip.open / bz2.open / lzma.open all accept a file object positionally.
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
        try:
            inner = capped_read(opener(io.BytesIO(data), "rb"), name, budget)
        except (OSError, EOFError, lzma.LZMAError, ValueError, zlib.error):
            inner = None
        if inner is None:
            kind = None
        elif len(inner) > 262 and inner[257:262] == b"ustar":
            # .tar.gz / .tgz / .tar.xz ...: open the tar straight away and keep the
            # outer name, so src.tar.gz and src.tar.xz stay separate in the results.
            children = list(iter_tar(inner, name, budget))
        else:
            # Single compressed file: report it as outer.unpacked/inner, e.g. libnet.so.xz.unpacked/libnet.so
            inner_name = re.sub(r"\.(gz|bz2|xz|lzma)$", "", Path(name).name, flags=re.IGNORECASE)
            if inner_name == Path(name).name:
                inner_name = "(decompressed)"
            children = [(f"{name}{SEP}/{inner_name}", inner)]
    elif kind == "sourcemap":
        yield name, data
        yield from source_map_sources(data.decode("utf-8", "replace"), name)
        return

    if kind is not None and children is not None:
        budget.containers += 1
        for child_name, child_data in children:
            yield from expand(child_name, child_data, budget, depth + 1, containers)
        return

    yield name, data
    yield from inline_map_sources(name, ext, data)


def inline_map_sources(name: str, ext: str, data: bytes):
    """Original sources from a base64 source map embedded at the end of a .js/.css file."""
    if ext in (".js", ".mjs", ".cjs", ".css") and b"sourceMappingURL=data:" in data:
        m = INLINE_MAP.search(data)
        if m:
            try:
                text = base64.b64decode(m.group(1)).decode("utf-8", "replace")
            except ValueError:
                text = ""
            yield from source_map_sources(text, name + f"{SEP}/(inline map)")


def iter_targets(roots: list[str], include_vendored: bool, budget: Budget,
                 containers: bool = True):
    """Yield (display path, bytes) for every searchable file under the roots."""
    for root in roots:
        root_path = Path(root)
        if root_path.is_dir():
            base, files = root_path, []
            for dirpath, dirnames, filenames in os.walk(root_path):
                if not include_vendored:
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                else:
                    dirnames.sort()
                files.extend(Path(dirpath) / f for f in sorted(filenames))
        else:
            base, files = root_path.parent, [root_path]
        for p in files:
            if not p.is_file() or p.is_symlink():
                continue
            rel = str(p.relative_to(base))
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    budget.skipped.append({"path": rel, "reason": f"over {MAX_FILE_BYTES >> 20} MiB"})
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            yield from expand(rel, data, budget, containers=containers)


# ----------------------------------------------------------------------------------------
# Scanning
# ----------------------------------------------------------------------------------------
def is_binary(head: bytes) -> bool:
    """Same heuristic git and grep use: a NUL byte near the start means binary."""
    return b"\x00" in head


def binary_strings(data: bytes):
    """Yield (offset, text) for printable ASCII and UTF-16LE runs, like `strings -t x -e l`.

    UTF-16LE matters: Windows binaries, .NET assemblies and Android resources.arsc store
    many strings as UTF-16, and plain `strings` misses them.
    """
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % MIN_STRING, data):
        yield m.start(), m.group().decode("ascii")
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING, data):
        yield m.start(), m.group().decode("utf-16le")


def scan_bytes(data: bytes, needles: dict[tuple[str, str], re.Pattern]):
    """Find every indicator in one blob. Returns [((kind, text), location, snippet)]."""
    hits = []
    if is_binary(data[:8192]):
        for offset, text in binary_strings(data):
            for key, rx in needles.items():
                if rx.search(text):
                    hits.append((key, f"0x{offset:x}", text[:160]))
    else:
        text = data.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if COMMENT_LINE.match(line):
                continue
            for key, rx in needles.items():
                if rx.search(line):
                    hits.append((key, f"line {lineno}", line.strip()[:160]))
    return hits


def location_sort(location: str) -> int:
    return int(location[5:]) if location.startswith("line ") else int(location, 16)


def format_location(file: str, location: str) -> str:
    """file:LINE for text, file@0xOFFSET for binaries (editors jump to the first form)."""
    if location.startswith("line "):
        return f"{file}:{location[5:]}"
    return f"{file}@{location}"


def pick_best_hit(hits: list[dict]) -> dict:
    """The one line most likely to be the call site: full path, then path segment, then
    a custom header, then a field, the host last (it's usually a config constant)."""
    return min(hits, key=lambda h: (BEST_HIT_ORDER[h["kind"]], location_sort(h["location"])))


# ----------------------------------------------------------------------------------------
# Matching
# ----------------------------------------------------------------------------------------
def request_key(req: dict) -> str:
    return f"frame {req['frame']}"


def match(requests: list[dict], roots: list[str], include_vendored: bool = False,
          top: int = 3, containers: bool = True) -> dict:
    """Search all roots once for all requests' indicators, then rank per request."""
    # (kind, text) -> [request keys], so each file is read once, not once per request.
    wanted: dict[tuple[str, str], list[str]] = {}
    per_request = {}
    for req in requests:
        key = request_key(req)
        inds = indicators_for(req)
        per_request[key] = {"request": req, "indicators": inds, "files": {}}
        for ind in inds:
            wanted.setdefault(ind, []).append(key)
    needles = {ind: needle_regex(*ind) for ind in wanted}

    budget = Budget()
    searched = 0
    for display, data in iter_targets(roots, include_vendored, budget, containers):
        searched += 1
        for (kind, text), location, snippet in scan_bytes(data, needles):
            for key in wanted[(kind, text)]:
                entry = per_request[key]["files"].setdefault(
                    display, {"score": 0, "matched": set(), "hits": []})
                if (kind, text) not in entry["matched"]:
                    entry["matched"].add((kind, text))
                    entry["score"] += WEIGHTS[kind]
                entry["hits"].append({"indicator": text, "kind": kind,
                                      "location": location, "snippet": snippet})

    results = []
    for key, item in per_request.items():
        ranked = sorted(item["files"].items(), key=lambda kv: (-kv[1]["score"], kv[0]))
        found_any = {ind for _, f in ranked for ind in f["matched"]}
        candidates = []
        for f, v in ranked[:top]:
            best = pick_best_hit(v["hits"])
            candidates.append({
                "file": f,
                "score": v["score"],
                "matched": sorted(t for _, t in v["matched"]),
                "best_hit": {**best, "at": format_location(f, best["location"])},
                "hits": sorted(v["hits"], key=lambda h: location_sort(h["location"]))[:20],
            })
        results.append({
            "request": key,
            "summary": f"{item['request'].get('method')} {item['request'].get('host')}"
                       f"{item['request'].get('path')}",
            "indicators": [{"kind": k, "text": t} for k, t in item["indicators"]],
            "not_found": [t for k, t in item["indicators"] if (k, t) not in found_any],
            "candidates": candidates,
        })
    return {"results": results, "files_searched": searched,
            "containers_opened": budget.containers, "bytes_extracted": budget.total,
            "skipped": budget.skipped, "not_opened": budget.not_opened}


def to_markdown(report: dict) -> str:
    """Human-readable report, file:line style so editors and terminals can jump to it."""
    out = ["# Request to code candidates", "",
           f"Searched {report['files_searched']} files "
           f"({report['containers_opened']} archives/containers opened).", ""]
    for r in report["results"]:
        out.append(f"## {r['request']}: `{r['summary']}`")
        out.append("")
        if not r["candidates"]:
            out.append("No candidate files. The strings may be built at runtime, "
                       "obfuscated, packed, or in a file that wasn't searched.")
        for c in r["candidates"]:
            b = c["best_hit"]
            out.append(f"- **`{b['at']}`** (score {c['score']}; matched: {', '.join(c['matched'])})")
            out.append(f"  - best hit, {b['kind']} `{b['indicator']}`: `{b['snippet']}`")
            for h in [h for h in c["hits"] if h["location"] != b["location"]][:5]:
                out.append(f"  - `{format_location(c['file'], h['location'])}` {h['kind']} `{h['indicator']}`")
        if r["not_found"]:
            out.append(f"- Not found anywhere: {', '.join(f'`{n}`' for n in r['not_found'])}")
        out.append("")
    for label, key in (("Skipped (limits)", "skipped"), ("Not opened", "not_opened")):
        if report[key]:
            out.append(f"{label}:")
            out.extend(f"- `{s['path']}`: {s['reason']}" for s in report[key][:50])
            out.append("")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("requests", help="requests.jsonl from requests_from_pcap.py")
    ap.add_argument("roots", nargs="+", help="source folders, app packages, archives or binaries")
    ap.add_argument("--only-data", action="store_true", help="skip requests that carry no data")
    ap.add_argument("--top", type=int, default=3, help="candidate files per request (default 3)")
    ap.add_argument("--include-vendored", action="store_true",
                    help="also search node_modules, build, dist and similar folders")
    ap.add_argument("--no-expand", action="store_true",
                    help="don't open archives (use on a folder unpack.py already extracted)")
    ap.add_argument("--format", choices=["json", "markdown"], default="json")
    args = ap.parse_args()

    for r in args.roots:
        if not Path(r).exists():
            sys.exit(f"not found: {r}")
    requests = [json.loads(line) for line in Path(args.requests).read_text().splitlines() if line.strip()]
    if args.only_data:
        requests = [r for r in requests if r.get("carries_data")]
    if not requests:
        sys.exit("no requests to match")
    report = match(requests, args.roots, args.include_vendored, args.top, not args.no_expand)
    print(to_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
