#!/usr/bin/env python3
"""fetch_pdb.py - get the matching PDB (Windows debug symbols) for PE files.

A Windows binary (EXE, DLL, SYS) built by Microsoft's toolchain records which PDB
matches it: a CodeView "RSDS" record in its debug directory holding the PDB's file name,
a GUID and an age. A symbol server stores each PDB under

    <server>/<pdbname>/<GUID><age>/<pdbname>

so the record alone is enough to download the exact symbols for that build. This is the
same lookup WinDbg and Visual Studio do against Microsoft's public symbol server
(https://msdl.microsoft.com/download/symbols), documented on Microsoft Learn.

What this script does, per PE file (or every PE file found under a folder):
  1. parses the PE headers and debug directory (no third-party libraries)
  2. reads the RSDS record and builds the symbol-store key
  3. looks in the local cache first, then downloads from the server
  4. checks the download really is that PDB: MSF 7.0 magic, the GUID in the PDB's info
     stream, and the age in its DBI stream must equal the PE's. A mismatch is deleted.

The cache uses the standard one-tier symbol-store layout, so Ghidra (Edit > Symbol
Server Config > local symbol storage), WinDbg and other tools can read it directly.

Symbol path syntax is WinDbg's:  srv*<local cache>*<server URL>
taken from --symbol-path, else $_NT_SYMBOL_PATH (setup_re.sh writes one), else
srv*~/.cache/re-toolkit-symbols*https://msdl.microsoft.com/download/symbols

Usage:
  python3 scripts/fetch_pdb.py /mnt/c/Windows/System32/kernel32.dll
  python3 scripts/fetch_pdb.py unpacked/ --json          # every PE under a folder
  python3 scripts/fetch_pdb.py app.exe --dry-run         # print the URLs only
  python3 scripts/fetch_pdb.py app.dll --info            # print the RSDS record only

Only PE files carry these records. ELF binaries get symbols through debuginfod instead
(debuginfod-find debuginfo /usr/bin/curl), which setup_re.sh configures.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

DEFAULT_SERVER = "https://msdl.microsoft.com/download/symbols"
DEFAULT_CACHE = Path.home() / ".cache" / "re-toolkit-symbols"
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
IMAGE_DEBUG_TYPE_CODEVIEW = 2
MAX_PDB_BYTES = 2 * 1024**3       # a sanity cap: the largest public PDBs are a few hundred MB
# A PDB file name as it may appear in a URL and on disk: no separators, no "..".
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,250}$")


class NotPE(Exception):
    """The file isn't a PE image (or is too damaged to read)."""


@dataclass
class CodeView:
    file: str          # the PE file
    pdb_name: str      # file name only, e.g. kernel32.pdb
    pdb_path: str      # the full path the linker recorded (often a build machine path)
    guid: str          # canonical GUID text
    age: int
    key: str           # <GUID without dashes, upper case><age in hex>
    machine: str       # i386 / amd64 / arm64 / other

    def url(self, server: str) -> str:
        return f"{server.rstrip('/')}/{self.pdb_name}/{self.key}/{self.pdb_name}"

    def cache_path(self, cache: Path) -> Path:
        return cache / self.pdb_name / self.key / self.pdb_name


MACHINES = {0x14C: "i386", 0x8664: "amd64", 0xAA64: "arm64", 0x1C4: "arm"}


def read_codeview(path: Path) -> CodeView | None:
    """Return the PE's RSDS record, None if it has none, or raise NotPE."""
    data = path.read_bytes()
    if data[:2] != b"MZ" or len(data) < 0x40:
        raise NotPE(path)
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise NotPE(path)
    coff = e_lfanew + 4
    machine, nsections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    (magic,) = struct.unpack_from("<H", data, opt)
    # The data directories start at a different offset in PE32 (0x10b) and PE32+ (0x20b).
    if magic == 0x10B:
        dd = opt + 96
    elif magic == 0x20B:
        dd = opt + 112
    else:
        raise NotPE(path)
    (ndirs,) = struct.unpack_from("<I", data, dd - 4)
    if ndirs <= 6:
        return None                                  # no debug directory slot
    debug_rva, debug_size = struct.unpack_from("<II", data, dd + 6 * 8)
    if not debug_rva or not debug_size:
        return None
    sections = []
    sec = opt + opt_size
    for i in range(nsections):
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + i * 40 + 8)
        sections.append((va, max(vsize, rawsize), rawptr))

    def rva_to_offset(rva: int) -> int | None:
        for va, size, rawptr in sections:
            if va <= rva < va + size:
                return rva - va + rawptr
        return None

    off = rva_to_offset(debug_rva)
    if off is None:
        return None
    # IMAGE_DEBUG_DIRECTORY entries are 28 bytes; find the CodeView one.
    for i in range(debug_size // 28):
        _c, _t, _maj, _min, dtype, size, _addr, rawptr = struct.unpack_from("<IIHHIIII", data, off + i * 28)
        if dtype != IMAGE_DEBUG_TYPE_CODEVIEW or size < 24:
            continue
        rec = data[rawptr:rawptr + size]
        if rec[:4] != b"RSDS":
            continue                                 # NB10 (VC6-era) records aren't served by msdl
        guid = uuid.UUID(bytes_le=rec[4:20])
        (age,) = struct.unpack_from("<I", rec, 20)
        raw_name = rec[24:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        # The recorded path is often C:\build\...\x.pdb: keep the file name only.
        name = re.split(r"[\\/]", raw_name)[-1]
        if not SAFE_NAME.match(name) or ".." in name:
            raise ValueError(f"{path}: refusing unsafe PDB name {raw_name!r}")
        key = guid.hex.upper() + format(age, "X")
        return CodeView(str(path), name, raw_name, str(guid).upper(), age, key,
                        MACHINES.get(machine, hex(machine)))
    return None


def pdb_identity(path: Path) -> dict | None:
    """Read the identity fields of a PDB by walking its MSF 7.0 container:
    {"guid", "pdb_age"} from the PDB info stream (stream 1) and "dbi_age" from the DBI
    stream header (stream 3), or None if the file isn't an MSF 7.0 PDB.

    Layouts follow LLVM's PDB format documentation (llvm.org/docs/PDB/): MSF superblock,
    stream directory, PDB stream header {Version, Signature, Age, Guid}, DBI stream
    header {VersionSignature, VersionHeader, Age, ...}."""
    with path.open("rb") as f:
        head = f.read(56)
        if not head.startswith(MSF7_MAGIC):
            return None
        block, _fpm, nblocks, dir_bytes, _unk, map_addr = struct.unpack_from("<IIIIII", head, 32)
        if block not in (512, 1024, 2048, 4096, 8192, 16384, 32768) or map_addr >= nblocks:
            return None

        def read_block(i: int) -> bytes:
            f.seek(i * block)
            return f.read(block)

        # The block map lists the blocks that hold the stream directory.
        ndir_blocks = -(-dir_bytes // block)
        f.seek(map_addr * block)
        dir_block_ids = struct.unpack(f"<{ndir_blocks}I", f.read(4 * ndir_blocks))
        directory = b"".join(read_block(i) for i in dir_block_ids)[:dir_bytes]
        (nstreams,) = struct.unpack_from("<I", directory, 0)
        if nstreams < 2:
            return None
        sizes = [0 if s == 0xFFFFFFFF else s for s in struct.unpack_from(f"<{nstreams}I", directory, 4)]
        # Stream block lists follow the sizes, one after another, in stream order.
        first_block, pos = {}, 4 + 4 * nstreams
        for idx, size in enumerate(sizes):
            n = -(-size // block)
            if n:
                first_block[idx] = struct.unpack_from("<I", directory, pos)[0]
            pos += 4 * n
        if sizes[1] < 28 or 1 not in first_block:
            return None
        info = read_block(first_block[1])
        _ver, _sig, pdb_age = struct.unpack_from("<III", info, 0)
        guid = str(uuid.UUID(bytes_le=info[12:28])).upper()
        dbi_age = None
        if nstreams > 3 and sizes[3] >= 12 and 3 in first_block:
            _vsig, _vhdr, dbi_age = struct.unpack_from("<iII", read_block(first_block[3]), 0)
        return {"guid": guid, "pdb_age": pdb_age, "dbi_age": dbi_age}


def matches(ident: dict | None, cv: "CodeView") -> bool:
    """Does this PDB belong to this PE?

    The GUID must be equal. For the age: LLVM's docs describe the PDB stream and DBI
    stream ages as equal and matched against the PE's CodeView age. Microsoft's public
    symbols are stripped copies (pdbcopy), and in them the PDB stream age is often
    higher while the DBI stream age equals the PE's (checked against kernel32, notepad
    and winhttp from Windows 11). So: DBI age equal to the PE's when the DBI stream is
    present, else PDB stream age equal."""
    if not ident or ident["guid"] != cv.guid:
        return False
    if ident["dbi_age"] is not None:
        return ident["dbi_age"] == cv.age
    return ident["pdb_age"] == cv.age


def parse_symbol_path(text: str) -> tuple[Path, str]:
    """srv*CACHE*URL -> (cache, url). Only the first srv* element is used."""
    for part in text.split(";"):
        bits = part.split("*")
        if bits and bits[0].lower() == "srv" and len(bits) >= 3:
            return Path(bits[1]).expanduser(), bits[-1]
        if bits and bits[0].lower() == "srv" and len(bits) == 2:
            return DEFAULT_CACHE, bits[1]
    raise ValueError(f"no srv*CACHE*URL element in symbol path: {text!r}")


def download(url: str, dest: Path, timeout: float) -> int:
    """Download to dest.part, then rename. Returns the HTTP status (200 or the error)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, part.open("wb") as out:
            total = 0
            while chunk := resp.read(1 << 20):
                total += len(chunk)
                if total > MAX_PDB_BYTES:
                    raise ValueError("download larger than the size cap")
                out.write(chunk)
    except urllib.error.HTTPError as exc:
        part.unlink(missing_ok=True)
        return exc.code
    except Exception:
        part.unlink(missing_ok=True)
        raise
    part.replace(dest)
    return 200


def fetch(cv: CodeView, cache: Path, server: str, dry_run: bool, timeout: float) -> dict:
    """Get one PDB. Returns a result row for printing or JSON."""
    row = asdict(cv) | {"url": cv.url(server), "pdb": str(cv.cache_path(cache))}
    dest = cv.cache_path(cache)
    if dest.exists() and matches(pdb_identity(dest), cv):
        return row | {"status": "cached"}
    if dry_run:
        return row | {"status": "dry-run"}
    code = download(cv.url(server), dest, timeout)
    if code != 200:
        return row | {"status": f"not on server (HTTP {code})"}
    ident = pdb_identity(dest)
    if not matches(ident, cv):
        if os.environ.get("FETCH_PDB_KEEP_REJECTED") != "1":
            dest.unlink(missing_ok=True)              # never keep a PDB that doesn't match
        return row | {"status": f"rejected: PDB identity {ident} does not match the PE (age {cv.age})"}
    return row | {"status": "downloaded"}


def iter_files(paths: list[str]):
    for p in map(Path, paths):
        if p.is_dir():
            yield from (q for q in sorted(p.rglob("*")) if q.is_file() and not q.is_symlink())
        else:
            yield p


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="+", help="PE files or folders to search")
    ap.add_argument("--symbol-path", help="srv*CACHE*URL (default: $_NT_SYMBOL_PATH, else ~/.cache/re-toolkit-symbols + msdl)")
    ap.add_argument("--dry-run", action="store_true", help="print what would be fetched")
    ap.add_argument("--info", action="store_true", help="print each file's RSDS record and stop")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--allow-http", action="store_true", help="allow a plain-http symbol server (not recommended)")
    args = ap.parse_args()

    sympath = args.symbol_path or os.environ.get("_NT_SYMBOL_PATH") or f"srv*{DEFAULT_CACHE}*{DEFAULT_SERVER}"
    cache, server = parse_symbol_path(sympath)
    if not server.startswith("https://") and not (args.allow_http and server.startswith("http://")):
        print(f"symbol server must be https:// (got {server}); --allow-http overrides", file=sys.stderr)
        return 2

    rows, problems, seen = [], 0, 0
    explicit = {Path(p) for p in args.paths if not Path(p).is_dir()}
    for path in iter_files(args.paths):
        try:
            cv = read_codeview(path)
        except NotPE:
            if path in explicit:
                print(f"{path}: not a PE file", file=sys.stderr)
                problems += 1
            continue
        except (ValueError, struct.error) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            problems += 1
            continue
        seen += 1
        if cv is None:
            rows.append({"file": str(path), "status": "no RSDS record (built without a PDB, or stripped)"})
            continue
        if args.info:
            rows.append(asdict(cv) | {"url": cv.url(server)})
            continue
        try:
            rows.append(fetch(cv, cache, server, args.dry_run, args.timeout))
        except (OSError, ValueError) as exc:
            rows.append(asdict(cv) | {"status": f"error: {exc}"})
            problems += 1

    for r in rows:
        if args.json:
            print(json.dumps(r))
        elif "key" in r:
            print(f"{r['file']}\n  {r['pdb_name']}  {r['key']}  ({r['machine']})  {r.get('status', '')}")
            print(f"  {r.get('pdb', r['url'])}")
        else:
            print(f"{r['file']}\n  {r['status']}")
    if not args.json:
        print(f"\n{seen} PE file(s), symbol cache {cache}", file=sys.stderr)
    if seen == 0 and not problems:
        print("no PE files found", file=sys.stderr)
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
