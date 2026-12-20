#!/usr/bin/env python3
"""tls_stacks.py - turn a raw TLS-write log into call stacks per TLS write.

Reads the logs of every engine the toolkit has: tls_stacks.sh (gdb, bpftrace) on Linux,
frida/tls_hooks.js on any OS, and the Windows debugger scripts in debuggers/ (WinDbg,
x64dbg, Immunity). They all wrap each hit in the same @@HIT/@@BT/@@END markers.

Writes into --out:
  stacks.jsonl     one row per TLS write: function, length, what the buffer was
                   (HTTP/1 request line without its query string, HTTP/2 frame type,
                   or other), the full stack, and the "caller": the first frame outside
                   the TLS library, which is the code that handed over the plaintext
  stacks.md        the writes grouped by request, each with its caller chain
  diagnostics.log  everything the engine printed that wasn't a hit (errors, warnings)

Buffer bytes are only kept with --preview N (first N bytes, as escaped text).

Windows (and Frida) frames are reported relative to their module. Frida and x64dbg
already add the file offset (off=0x..). For WinDbg frames, or to get function starts,
point --binaries at a folder holding copies of the modules (the .exe/.dll/.so files):
each module+RVA becomes a file offset (PE section table, ELF program headers), and the
start of the enclosing function comes from the unwind tables (PE .pdata on x64, ELF
.eh_frame), so you can open it straight away with `rea decompile --file-offset`.

Usage: python3 scripts/tls_stacks.py RAW_LOG --out DIR [--exe PROGRAM] [--binaries DIR]
                                    [--preview N]
"""
from __future__ import annotations

import argparse
import bisect
import json
import re
import struct
import subprocess
from collections import OrderedDict
from pathlib import Path

HTTP1 = re.compile(rb"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE) (\S+) HTTP/1\.[01]\r?\n")
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_TYPES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS", 5: "PUSH_PROMISE",
            6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}
# Frames inside these are the TLS machinery itself, or the C runtime under it.
TLS_LIB = re.compile(
    r"lib(ssl|crypto|gnutls|nss3|nspr4|ssl3)[^/]*\.so|^crypto/tls\.|^SSL_|^ssl\d*_|^gnutls_|^PR_Write"
    # Windows TLS stacks: SChannel and NSS live in these DLLs / exports.
    r"|(?:^|[\\/])(?i:schannel|sspicli|secur32|ncrypt|bcrypt|nss3|nspr4)(?:\.dll)?$"
    r"|^(?:EncryptMessage|DecryptMessage|SslEncryptPacket|SslDecryptPacket)$")
RUNTIME_LIB = re.compile(
    r"/(libc|libpthread|ld-linux[^/]*)\.so|^__libc|^start_thread|^clone3?$|^_start$"
    # Windows thread/startup runtime.
    r"|(?:^|[\\/])(?i:ntdll|kernel32|kernelbase|ucrtbase|msvcrt)(?:\.dll)?$"
    r"|^(?:RtlUserThreadStart|BaseThreadInitThunk)$")

# gdb:  #3  0x00007f.. in ossl_send (...) at ../lib/vtls/openssl.c:4800
#       #0  SSL_write (...) at ssl/ssl_lib.c:2400
#       #2  0x00007f.. in ?? () from /lib/x86_64-linux-gnu/libcurl.so.4
GDB_FRAME = re.compile(r"^#(\d+)\s+(?:(0x[0-9a-fA-F]+) in )?(.+?) \((?:[^()]|\([^()]*\))*\)"
                       r"(?: at (\S+?):(\d+))?(?: from (\S+))?\s*$")
# bpftrace ustack(perf):  \t7f12a3b4c5d6 SSL_write+0 (/usr/lib/x86_64-linux-gnu/libssl.so.3)
BPF_FRAME = re.compile(r"^\s*([0-9a-fA-F]+)\s+(\S+?)(?:\+\d+)?\s+\((.*)\)\s*$")
# Our own marker format (Frida, x64dbg, Immunity):  #  0x7ff6a1b220f4 module!symbol rva=0x20f4 off=0x14f4
# symbol is "?" when unknown; rva (offset from the module base) and off (offset in the
# file on disk) are optional.
WIN_FRAME = re.compile(r"^#\s+(0x[0-9a-fA-F]+)\s+(?:([\w.\-]+)!)?(\S+?)?((?:\s+(?:rva|off)=0x[0-9a-fA-F]+)*)\s*$")
WIN_TOKEN = re.compile(r"(rva|off)=(0x[0-9a-fA-F]+)")
# WinDbg "k" output: [frame number] Child-SP RetAddr call-site. "kn" prints the frame
# number; plain "k" (what the breakpoint command runs) doesn't. With symbols the call site
# is module!symbol+0x1a; without them it is module+0x14f4 (an RVA from the module's base).
#   0000005c`24b6f480 00007ff6`9b0ade34     curl!schannel_send+0x14e
#   02 00000000`0019f8c0 00007ff6`a1b10000 myapp+0x14f4
WINDBG_K = re.compile(r"^(?:[0-9a-f]{2}\s+)?[0-9a-f`]{8,17}\s+[0-9a-f`\-]{8,17}\s+(?!0x)([\w.\-]+?)"
                      r"(?:!(\S+?))?(?:\+0x([0-9a-f]+))?\s*$", re.I)
# gdb "info proc mappings":  0x7ffff7f20000 0x7ffff7f9a000 0x7a000 0x2a000 r-xp /usr/lib/.../libcurl.so.4
GDB_MAP = re.compile(r"^\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s+(?:[rwxsp-]{4}\s+)?(/\S.*)$")
# /proc/PID/maps:  7ffff7f20000-7ffff7f9a000 r-xp 0002a000 08:01 1234  /usr/lib/.../libcurl.so.4
PROC_MAP = re.compile(r"^([0-9a-f]+)-([0-9a-f]+)\s+\S+\s+([0-9a-f]+)\s+\S+\s+\d+\s+(/\S.*)$")
HEX_LINE = re.compile(r"^0x[0-9a-fA-F]+(?: <[^>]*>)?:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$")


def classify(data: bytes) -> dict:
    """What kind of write this was, without keeping any values."""
    m = HTTP1.match(data)
    if m:
        path = m.group(2).split(b"?", 1)[0].decode("latin-1")
        return {"kind": "http1", "method": m.group(1).decode(), "path": path}
    if data.startswith(H2_PREFACE[: min(len(data), len(H2_PREFACE))]) and len(data) >= 4:
        return {"kind": "http2", "frame": "connection preface"}
    if len(data) >= 9:
        length = int.from_bytes(data[0:3], "big")
        ftype, stream = data[3], int.from_bytes(data[5:9], "big") & 0x7FFFFFFF
        if ftype in H2_TYPES and length < (1 << 24):
            return {"kind": "http2", "frame": H2_TYPES[ftype], "stream": stream}
    return {"kind": "other"}


def unescape_bpf(text: str) -> bytes:
    """bpftrace %r prints bytes with \\xNN escapes for non-printables."""
    out, i = bytearray(), 0
    while i < len(text):
        if text.startswith("\\x", i) and i + 4 <= len(text):
            try:
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
                continue
            except ValueError:
                pass
        out += text[i].encode("latin-1", "replace")
        i += 1
    return bytes(out)


def parse(raw: str) -> tuple[list[dict], list[str], list[tuple[int, int, int, str]]]:
    """Returns (hits, diagnostic lines, memory map as (start, end, file_offset, path))."""
    hits, diag, maps = [], [], []
    cur, in_bt, in_maps = None, False, False
    for line in raw.splitlines():
        if line.startswith("@@MAP "):
            if m := PROC_MAP.match(line[6:]):
                maps.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16), m.group(4).strip()))
            continue
        if line.startswith("@@MAPSEND"):
            in_maps = False
            continue
        if line.startswith("@@MAPS"):
            in_maps = True
            continue
        if in_maps:
            if m := GDB_MAP.match(line):
                maps.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16), m.group(4).strip()))
            continue
        if line.startswith("@@HIT "):
            fields = dict(kv.split("=", 1) for kv in line[6:].split() if "=" in kv)
            try:
                length = int(fields.get("len", "0") or 0)
            except ValueError:
                length = 0           # Windows scripts have no byte count; they send a note instead
            cur = {"fn": fields.get("fn", "?").strip("'"), "len": length,
                   "tid": fields.get("tid"), "note": fields.get("note"),
                   "_bytes": bytearray(), "frames": []}
            in_bt = False
            continue
        if cur is None:
            if line.strip():
                diag.append(line)
            continue
        if line.startswith("@@BUF "):
            cur["_bytes"] += unescape_bpf(line[6:])
        elif line.startswith("@@BT"):
            in_bt = True
        elif line.startswith("@@END"):
            hits.append(cur)
            cur, in_bt = None, False
        elif not in_bt and (m := HEX_LINE.match(line.strip())):
            cur["_bytes"] += bytes(int(b, 16) for b in m.group(1).split())
        elif in_bt and (m := GDB_FRAME.match(line.strip())):
            _n, addr, fn, src, lineno, lib = m.groups()
            cur["frames"].append({"fn": fn, "addr": addr, "file": src, "line": int(lineno) if lineno else None, "lib": lib})
        elif in_bt and (m := BPF_FRAME.match(line)):
            addr, fn, lib = m.groups()
            cur["frames"].append({"fn": None if fn.startswith("0x") else fn, "addr": "0x" + addr,
                                  "file": None, "line": None, "lib": None if lib in ("[unknown]", "") else lib})
        elif in_bt and (m := WINDBG_K.match(line.strip())):
            lib, fn, disp = m.groups()
            # Keep the displacement on named frames: in a module without a PDB, WinDbg names
            # a frame after the nearest export, and "Export+0x2f10" shows that it's far away.
            frame = {"fn": f"{fn}+0x{disp.lower()}" if fn and disp else fn, "addr": None,
                     "file": None, "line": None, "lib": lib}
            if not fn and disp:
                frame["rva"] = "0x" + disp.lower()          # module+0x..: an RVA, no symbol
            cur["frames"].append(frame)
        elif in_bt and (m := WIN_FRAME.match(line.strip())):
            addr, lib, fn, tokens = m.groups()
            frame = {"fn": fn if fn and fn != "?" else None, "addr": addr, "file": None,
                     "line": None, "lib": lib}
            for key, val in WIN_TOKEN.findall(tokens or ""):
                frame[key] = hex(int(val, 16))
            if "off" in frame and lib:
                frame["object"] = lib
                frame["file_offset"] = frame.pop("off")
            cur["frames"].append(frame)
        elif in_bt and line.strip():
            diag.append(line)
    return hits, diag, maps


def add_offsets(frames: list[dict], maps: list[tuple[int, int, int, str]]) -> None:
    """Give each frame the object it's in and its offset in that FILE (not in memory):
    offset = address - mapping start + mapping file offset. That's what Ghidra, REA
    (--file-offset) and match_source.py's binary@0xOFFSET all use."""
    for f in frames:
        try:
            addr = int(f.get("addr") or "", 16)
        except ValueError:
            continue
        for start, end, off, path in maps:
            if start <= addr < end:
                f["object"] = path
                f["file_offset"] = hex(addr - start + off)
                f["lib"] = f.get("lib") or path
                break


_FDE_CACHE: dict[str, tuple[list, list]] = {}


def _object_layout(path: str) -> tuple[list, list]:
    """(PT_LOAD list of (vaddr, file_offset, filesz), sorted FDE ranges (start, end) as
    virtual addresses) for an ELF object, read with binutils' readelf. Cached per file."""
    if path in _FDE_CACHE:
        return _FDE_CACHE[path]
    loads, fdes = [], []
    try:
        ph = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True, timeout=60).stdout
        for m in re.finditer(r"^\s*LOAD\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)", ph, re.M):
            loads.append((int(m.group(2), 16), int(m.group(1), 16), int(m.group(3), 16)))
        fr = subprocess.run(["readelf", "-wf", path], capture_output=True, text=True, timeout=120).stdout
        fdes = sorted((int(a, 16), int(b, 16)) for a, b in re.findall(r"FDE cie=\w+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", fr))
    except (OSError, subprocess.TimeoutExpired):
        pass
    _FDE_CACHE[path] = (loads, fdes)
    return loads, fdes


def function_start(path: str, file_offset: int, is_return_address: bool) -> int | None:
    """File offset of the start of the function containing file_offset, from the
    object's .eh_frame unwind table (present even in stripped binaries: it's what
    debuggers and C++ exceptions unwind with). For a return address the lookup uses
    address - 1, as unwinders do, so a call that ends a function maps to that function."""
    loads, fdes = _object_layout(path)
    va = None
    for vaddr, off, size in loads:
        if off <= file_offset < off + size:
            va = vaddr + (file_offset - off)
            break
    if va is None or not fdes:
        return None
    probe = va - 1 if is_return_address else va
    i = bisect.bisect_right(fdes, (probe, float("inf"))) - 1
    if i < 0 or not (fdes[i][0] <= probe < fdes[i][1]):
        return None
    start = fdes[i][0]
    for vaddr, off, size in loads:
        if vaddr <= start < vaddr + size:
            return off + (start - vaddr)
    return None


def add_function_starts(frames: list[dict]) -> None:
    for i, f in enumerate(frames):
        if f.get("object") and f.get("file_offset") and f["object"].startswith("/"):
            if _is_pe(f["object"]):
                start = pe_function_start(f["object"], int(f["file_offset"], 16), is_return_address=i > 0)
            else:
                start = function_start(f["object"], int(f["file_offset"], 16), is_return_address=i > 0)
            if start is not None:
                f["function_offset"] = hex(start)


# ---- Windows PE: RVA <-> file offset, and function starts from .pdata ---------------------
_PE_CACHE: dict[str, tuple[list, list] | None] = {}


def _is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def pe_layout(path: str) -> tuple[list, list] | None:
    """(sections as (rva, virtual size, raw pointer, raw size), sorted .pdata function ranges
    as (begin rva, end rva)) for a PE file, or None if it isn't one. .pdata is the x64
    exception directory: one RUNTIME_FUNCTION per function, the Windows counterpart of ELF's
    .eh_frame, and present in stripped release builds. 32-bit PEs have no .pdata."""
    if path in _PE_CACHE:
        return _PE_CACHE[path]
    result = None
    try:
        data = Path(path).read_bytes()
        if data[:2] == b"MZ" and len(data) >= 0x40:
            (lfanew,) = struct.unpack_from("<I", data, 0x3C)
            if data[lfanew:lfanew + 4] == b"PE\x00\x00":
                coff = lfanew + 4
                machine, nsec, _t, _s, _n, opt_size, _c = struct.unpack_from("<HHIIIHH", data, coff)
                opt = coff + 20
                (magic,) = struct.unpack_from("<H", data, opt)
                dd = opt + (112 if magic == 0x20B else 96)
                sections = []
                for i in range(nsec):
                    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, opt + opt_size + i * 40 + 8)
                    sections.append((va, vsize, rawptr, rawsize))
                pdata = []
                (ndirs,) = struct.unpack_from("<I", data, dd - 4)
                if machine == 0x8664 and ndirs > 3:                 # AMD64: 12-byte RUNTIME_FUNCTION
                    exc_rva, exc_size = struct.unpack_from("<II", data, dd + 3 * 8)
                    off = _pe_rva_to_off(sections, exc_rva) if exc_rva else None
                    if off is not None:
                        for j in range(exc_size // 12):
                            begin, end, _unwind = struct.unpack_from("<III", data, off + j * 12)
                            if begin < end:
                                pdata.append((begin, end))
                result = (sections, sorted(pdata))
    except (OSError, struct.error):
        result = None
    _PE_CACHE[path] = result
    return result


def _pe_rva_to_off(sections: list, rva: int) -> int | None:
    for va, vsize, rawptr, rawsize in sections:
        if va <= rva < va + max(vsize, rawsize) and rva - va < rawsize:
            return rva - va + rawptr
    return None


def _pe_off_to_rva(sections: list, off: int) -> int | None:
    for va, _vsize, rawptr, rawsize in sections:
        if rawptr <= off < rawptr + rawsize:
            return off - rawptr + va
    return None


def pe_function_start(path: str, file_offset: int, is_return_address: bool) -> int | None:
    """File offset of the start of the function containing file_offset, from .pdata.
    For a return address the lookup uses address - 1, as unwinders do."""
    layout = pe_layout(path)
    if not layout or not layout[1]:
        return None
    sections, pdata = layout
    rva = _pe_off_to_rva(sections, file_offset)
    if rva is None:
        return None
    probe = rva - 1 if is_return_address else rva
    i = bisect.bisect_right(pdata, (probe, float("inf"))) - 1
    if i < 0 or not (pdata[i][0] <= probe < pdata[i][1]):
        return None
    return _pe_rva_to_off(sections, pdata[i][0])


def index_binaries(folder: Path) -> dict[str, str]:
    """Map lower-cased module file names AND names without extension to absolute paths, so
    WinDbg's "myapp" and Frida's "myapp.exe" both find myapp.exe."""
    index: dict[str, str] = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            real = path.resolve()
            full = str(real)
            # Both the name it was found under and the real file name behind a symlink:
            # Linux sonames (libcurl.so.4 -> libcurl.so.4.8.0) differ from the loaded name.
            for name in (path.name, real.name):
                index.setdefault(name.lower(), full)
                index.setdefault(name.rsplit(".", 1)[0].lower(), full)
    return index


def elf_rva_to_off(path: str, rva: int) -> int | None:
    """An ELF module-relative offset (address - module base, as Frida reports it) to a file
    offset: the module base is the first PT_LOAD's page-aligned vaddr."""
    loads, _fdes = _object_layout(path)
    if not loads:
        return None
    vaddr = rva + (min(v for v, _o, _s in loads) & ~0xFFF)
    for v, off, size in loads:
        if v <= vaddr < v + size:
            return off + (vaddr - v)
    return None


def resolve_with_binaries(frames: list[dict], index: dict[str, str]) -> None:
    """Fill object + file_offset for frames that only have module + rva, and point frames
    that already have a file offset at the local copy so function starts can be found."""
    for f in frames:
        lib = (f.get("lib") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        path = index.get(lib) or index.get(lib.rsplit(".", 1)[0])
        if not path:
            continue
        if f.get("file_offset"):
            f["object"] = path
            continue
        if not f.get("rva"):
            continue
        rva = int(f["rva"], 16)
        if _is_pe(path):
            layout = pe_layout(path)
            off = _pe_rva_to_off(layout[0], rva) if layout else None
        else:
            off = elf_rva_to_off(path, rva)
        if off is not None:
            f["object"] = path
            f["file_offset"] = hex(off)


def frame_label(f: dict) -> str:
    """function (file:line), function (library), or library@0xFILEOFFSET when unnamed."""
    named = f.get("fn") and f["fn"] != "??"
    if not named and not f.get("file_offset") and f.get("rva") and f.get("lib"):
        return f"{Path(f['lib']).name}+{f['rva']}"      # WinDbg-style module+RVA, no local copy
    if not named and f.get("file_offset"):
        fn = f" (function at {f['function_offset']})" if f.get("function_offset") else ""
        return f"{Path(f['object']).name}@{f['file_offset']}{fn}"
    where = f"{f['file']}:{f['line']}" if f.get("file") else (Path(f["lib"]).name if f.get("lib") else "")
    name = f["fn"] if named else (f.get("addr") or "?")
    return f"{name} ({where})" if where else name


def caller_of(frames: list[dict], exe: str | None) -> tuple[dict | None, dict | None]:
    """(first frame outside the TLS library and C runtime, first frame in the program)."""
    caller = program = None
    for f in frames:
        lib, fn = f.get("lib") or "", f.get("fn") or ""
        if TLS_LIB.search(lib) or TLS_LIB.search(fn):
            continue
        if RUNTIME_LIB.search(lib) or RUNTIME_LIB.search(fn):
            continue
        if caller is None:
            caller = f
        obj = f.get("object") or lib
        # Same file, or (Windows logs carry module names, not paths) the same module name.
        in_program = bool(exe and obj and (
            Path(obj).resolve() == Path(exe).resolve()
            or Path(obj.replace("\\", "/")).name.lower() in (Path(exe).name.lower(), Path(exe).stem.lower())))
        if program is None and in_program:
            program = f
    return caller, program


def main() -> int:
    ap = argparse.ArgumentParser(description="call stacks per TLS write, from tls_stacks.sh's log")
    ap.add_argument("raw", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--exe", help="the program's path, to point out frames in it")
    ap.add_argument("--binaries", type=Path,
                    help="folder with copies of the modules (.exe/.dll/.so): module offsets become "
                         "file offsets and function starts (needed for WinDbg frames)")
    ap.add_argument("--preview", type=int, default=0, help="keep the first N bytes of each buffer")
    args = ap.parse_args()

    hits, diag, maps = parse(args.raw.read_text(errors="replace"))
    index = index_binaries(args.binaries) if args.binaries else {}
    for h in hits:
        add_offsets(h["frames"], maps)
        if index:
            resolve_with_binaries(h["frames"], index)
        add_function_starts(h["frames"])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "diagnostics.log").write_text("\n".join(diag) + ("\n" if diag else ""))
    groups: OrderedDict[str, list[dict]] = OrderedDict()
    with (args.out / "stacks.jsonl").open("w") as out:
        for i, h in enumerate(hits, 1):
            data = bytes(h.pop("_bytes"))
            note = h.pop("note", None)
            if note:
                # Frida and the Windows debugger scripts classify in the process from the
                # first 64 bytes and send note=kind:method:path. Prefer it: a --preview
                # buffer may be cut shorter than the request line.
                parts = note.split(":")
                row = {"n": i, **h, "kind": parts[0],
                       **({"method": parts[1], "path": ":".join(parts[2:])} if parts[0] == "http1" and len(parts) >= 3 else {}),
                       **({"frame": ":".join(parts[1:])} if parts[0] == "http2" else {})}
            elif data:
                row = {"n": i, **h, **classify(data)}
            else:
                row = {"n": i, **h, "kind": "unknown"}
            caller, program = caller_of(h["frames"], args.exe)
            row["caller"] = frame_label(caller) if caller else None
            row["caller_object"] = caller.get("object") if caller else None
            row["caller_function_offset"] = caller.get("function_offset") if caller else None
            row["program_frame"] = frame_label(program) if program else None
            if args.preview:
                row["preview"] = data[: args.preview].decode("latin-1").encode("unicode_escape").decode()
            out.write(json.dumps(row) + "\n")
            key = (f"{row.get('method','?')} {row.get('path','?')}" if row["kind"] == "http1"
                   else f"HTTP/2 {row.get('frame','?')}" if row["kind"] == "http2"
                   else row["kind"] if row["kind"] != "other" else "other data")
            groups.setdefault(key, []).append(row)

    md = [f"# TLS writes and who made them\n", f"{len(hits)} write(s). Caller = first frame outside the TLS library.\n"]
    for key, rows in groups.items():
        md.append(f"## {key}  ({len(rows)} write(s), via {rows[0]['fn']})\n")
        chains = OrderedDict()
        for r in rows:
            chain = tuple(frame_label(f) for f in r["frames"][:12])
            chains.setdefault(chain, 0)
            chains[chain] += 1
        for chain, n in list(chains.items())[:3]:
            md.append(f"{n} write(s) with this stack:\n\n```text")
            md += [f"  {j:>2}  {c}" for j, c in enumerate(chain)]
            md.append("```\n")
    (args.out / "stacks.md").write_text("\n".join(md) + "\n")
    print(f"  {len(hits)} TLS write(s) -> {args.out / 'stacks.jsonl'}, {args.out / 'stacks.md'}")
    for key, rows in groups.items():
        print(f"  {key:<40} x{len(rows):<3} caller: {rows[0]['caller'] or '?'}")
    if not hits:
        print("  no TLS writes caught: wrong engine/library (see diagnostics.log), or the program sent nothing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
