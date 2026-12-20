"""tls_stacks: call stacks per TLS write (gdb and bpftrace engines).

Parser tests use logs in each engine's real output format. The live test runs the gdb
engine against curl talking to a local `openssl s_server`, and checks that the caller
offset lands right after a call to SSL_write in libcurl.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import tls_stacks  # noqa: E402

GDB_LOG = """\
Breakpoint 1 (SSL_write) pending.
@@HIT fn=SSL_write len=79 tid=1
@@MAPS
          Start Addr           End Addr       Size     Offset  Perms  objfile
      0x7ffff7f20000     0x7ffff7f9a000    0x7a000    0x11000  r-xp   /usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0
      0x555555554000     0x555555570000    0x1c000        0x0  r-xp   /usr/bin/curl
@@MAPSEND
0x5555555a1000:\t0x50\t0x4f\t0x53\t0x54\t0x20\t0x2f\t0x76\t0x31
0x5555555a1008:\t0x2f\t0x63\t0x3f\t0x74\t0x3d\t0x53\t0x20\t0x48
0x5555555a1010:\t0x54\t0x54\t0x50\t0x2f\t0x31\t0x2e\t0x31\t0x0d
0x5555555a1018:\t0x0a\t0x48\t0x6f\t0x73\t0x74
@@BT
#0  0x00007ffff7b1ab48 in SSL_write () from /lib/x86_64-linux-gnu/libssl.so.3
#1  0x00007ffff7f30d89 in ?? () from /usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0
#2  0x00007ffff7f6fcfe in ossl_send (cf=..., data=...) at ../../lib/vtls/openssl.c:4800
#3  0x00005555555620ed in ?? ()
#4  0x00007ffff7829d90 in __libc_start_call_main (...) at ../sysdeps/nptl/libc_start_call_main.h:58
@@END
"""

BPF_LOG = """\
@@MAP 7ffff7f20000-7ffff7f9a000 r-xp 00011000 08:01 1234  /usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0
Attaching 2 probes...
@@HIT fn=SSL_write len=33 tid=99
@@BUF \\x00\\x00\\x18\\x01\\x05\\x00\\x00\\x00\\x01\\x82\\x84
@@BT

        7ffff7b1ab48 SSL_write+0 (/usr/lib/x86_64-linux-gnu/libssl.so.3)
        7ffff7f30d89 0x7ffff7f30d89 ([unknown])
        5555555620ed main+61 (/usr/bin/app)
@@END
"""


def test_classify():
    assert tls_stacks.classify(b"GET /a/b?token=x HTTP/1.1\r\nHost: h\r\n") == {"kind": "http1", "method": "GET", "path": "/a/b"}
    assert tls_stacks.classify(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")["frame"] == "connection preface"
    assert tls_stacks.classify(b"\x00\x00\x18\x01\x05\x00\x00\x00\x03" + b"\x82" * 24) == {"kind": "http2", "frame": "HEADERS", "stream": 3}
    assert tls_stacks.classify(b"hello")["kind"] == "other"


def test_gdb_log(tmp_path):
    raw = tmp_path / "raw.log"
    raw.write_text(GDB_LOG)
    hits, diag, maps = tls_stacks.parse(GDB_LOG)
    assert len(hits) == 1 and diag == ["Breakpoint 1 (SSL_write) pending."] and len(maps) == 2
    tls_stacks.add_offsets(hits[0]["frames"], maps)
    f1 = hits[0]["frames"][1]
    assert f1["file_offset"] == hex(0x7ffff7f30d89 - 0x7ffff7f20000 + 0x11000)
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(tmp_path / "o"),
                        "--exe", "/usr/bin/curl"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = json.loads((tmp_path / "o" / "stacks.jsonl").read_text())
    assert row["kind"] == "http1" and row["method"] == "POST" and row["path"] == "/v1/c"   # query dropped
    # "(function at ...)" is appended when the real library on this machine has an
    # unwind entry covering that offset.
    assert row["caller"].startswith("libcurl.so.4.8.0@0x21d89")
    assert "token" not in json.dumps(row) and "preview" not in row
    assert row["program_frame"].startswith("curl@0xe0ed")


def test_bpftrace_log(tmp_path):
    hits, _diag, maps = tls_stacks.parse(BPF_LOG)
    tls_stacks.add_offsets(hits[0]["frames"], maps)
    assert tls_stacks.classify(bytes(hits[0]["_bytes"]))["frame"] == "HEADERS"
    caller, program = tls_stacks.caller_of(hits[0]["frames"], "/usr/bin/app")
    assert tls_stacks.frame_label(caller).startswith("libcurl.so.4.8.0@0x21d89")
    assert program["fn"] == "main"


def test_preview_is_opt_in(tmp_path):
    raw = tmp_path / "raw.log"
    raw.write_text(GDB_LOG)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(tmp_path),
                    "--preview", "12"], check=True, capture_output=True)
    row = json.loads((tmp_path / "stacks.jsonl").read_text())
    assert row["preview"] == "POST /v1/c?t"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(not all(shutil.which(x) for x in ("gdb", "curl", "openssl")), reason="needs gdb, curl, openssl")
def test_live_gdb_against_curl(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                    "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "c.pem")], check=True, capture_output=True)
    port = _free_port()
    srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-key", str(tmp_path / "k.pem"),
                            "-cert", str(tmp_path / "c.pem"), "-quiet", "-www"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        out = tmp_path / "stacks"
        r = subprocess.run(["bash", str(ROOT / "scripts" / "tls_stacks.sh"), "--count", "3", "--duration", "90",
                            "--out", str(out), "--", "curl", "-sk", "--http1.1", "-o", "/dev/null",
                            f"https://127.0.0.1:{port}/v1/collect?token=SECRET"],
                           capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
        rows = [json.loads(x) for x in (out / "stacks.jsonl").read_text().splitlines()]
        get = [x for x in rows if x.get("path") == "/v1/collect"]
        assert get, rows
        assert "SECRET" not in (out / "stacks.jsonl").read_text()
        assert not (out / "raw.log").exists()                       # buffer bytes not kept
        assert oct((out).stat().st_mode & 0o777) == "0o700"
        # The caller is in libcurl, and its offset is a return address: the 5 bytes before
        # it are a direct call (e8 rel32) whose target is SSL_write's PLT entry.
        lib = get[0]["caller_object"]
        frame = next(f for f in get[0]["frames"] if f.get("object") == lib)
        off = int(frame["file_offset"], 16)
        dis = subprocess.run(["objdump", "-d", f"--start-address={off - 5}", f"--stop-address={off}", lib],
                             capture_output=True, text=True).stdout
        assert "call" in dis.strip().splitlines()[-1] and "SSL_write" in dis.strip().splitlines()[-1]
        # The function start comes from .eh_frame: it's before the call, and Ubuntu's
        # CET-enabled builds open every function with endbr64.
        start = int(get[0]["caller_function_offset"], 16)
        assert start < off - 5
        first = subprocess.run(["objdump", "-d", f"--start-address={start}", f"--stop-address={start + 4}", lib],
                               capture_output=True, text=True).stdout.strip().splitlines()[-1]
        assert "endbr64" in first, first
    finally:
        srv.terminate()
        srv.wait(timeout=10)


# ---- Windows debugger output (x64dbg / Immunity marker format, and WinDbg "k") --------
X64DBG_LOG = """\
@@HIT fn=SSL_write note=http1:POST:/v1/collect tid=5
@@BT
#  0x7ffc00001000 schannel!EncryptMessage
#  0x140001000 app!send_beacon
#  0x140002000 app!main
#  0x7ffd00002000 ntdll!RtlUserThreadStart
@@END
"""

WINDBG_K_LOG = """\
@@HIT fn=EncryptMessage tid=a
@@BT
00 00000000`0019f8a4 00007ff8`12345678 schannel!EncryptMessage+0x1a
01 00000000`0019f8b0 00007ff8`87654321 winhttp!SecureSend+0x44
02 00000000`0019f8c0 00007ff8`00000000 myapp!DoRequest+0x12
@@END
"""


def test_windows_x64dbg_marker_format(tmp_path):
    raw = tmp_path / "raw.log"
    raw.write_text(X64DBG_LOG)
    hits, _diag, _maps = tls_stacks.parse(X64DBG_LOG)
    assert hits[0]["note"] == "http1:POST:/v1/collect"
    caller, _ = tls_stacks.caller_of(hits[0]["frames"], None)
    # schannel (TLS) and ntdll (runtime) are skipped; the app frame is the caller.
    assert tls_stacks.frame_label(caller) == "send_beacon (app)"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(tmp_path / "o")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = json.loads((tmp_path / "o" / "stacks.jsonl").read_text())
    assert row["kind"] == "http1" and row["method"] == "POST" and row["path"] == "/v1/collect"
    assert row["caller"] == "send_beacon (app)"


def test_windbg_k_format(tmp_path):
    hits, _diag, _maps = tls_stacks.parse(WINDBG_K_LOG)
    assert len(hits[0]["frames"]) == 3
    caller, _ = tls_stacks.caller_of(hits[0]["frames"], None)
    assert tls_stacks.frame_label(caller) == "SecureSend+0x44 (winhttp)"   # WinDbg names, displacement kept


def test_debugger_scripts_parse():
    import ast
    for name in ("immunity_tls_stacks.py", "x64dbg_tls_stacks.py"):
        ast.parse((ROOT / "debuggers" / name).read_text())   # valid Python


# ---- Windows frames: module offsets, file offsets, function starts ----------------------
from pe_builder import build_pe_with_pdata  # noqa: E402

WINDBG_NOSYM_LOG = """\
@@HIT fn=sspicli!EncryptMessage tid=1a2c
@@BT
 # Child-SP          RetAddr               Call Site
00 000000c4`5d4ff6e8 00007ff8`2a1b3c45     SSPICLI!EncryptMessage
01 000000c4`5d4ff6f0 00007ff6`a1b11050     myapp+0x1050
02 000000c4`5d4ff760 00007ff8`2c8d7374     myapp+0x1020
03 000000c4`5d4ff790 00007ff8`2e83cc91     KERNEL32!BaseThreadInitThunk+0x14
@@END
"""

FRIDA_LOG = """\
@@HIT fn=EncryptMessage note=http1:POST:/v1/collect tid=4412
@@BT
#  0x7ff82a1b3c30 SSPICLI.DLL!EncryptMessage rva=0x3c30 off=0x3030
#  0x7ff6a1b11050 myapp.exe!? rva=0x1050 off=0x450
#  0x7ff6a1b11020 myapp.exe!operator= rva=0x1020 off=0x420
#  0x7ff82c8d7374 KERNEL32.DLL!BaseThreadInitThunk rva=0x17374 off=0x16774
@@END
"""


def test_windbg_frames_without_symbols_keep_their_rva():
    hits, _diag, _maps = tls_stacks.parse(WINDBG_NOSYM_LOG)
    frames = hits[0]["frames"]
    assert [f.get("rva") for f in frames] == [None, "0x1050", "0x1020", None]
    caller, _ = tls_stacks.caller_of(frames, None)          # SSPICLI is TLS, so skipped
    assert tls_stacks.frame_label(caller) == "myapp+0x1050"


def test_marker_frames_carry_rva_and_file_offset():
    hits, _diag, _maps = tls_stacks.parse(FRIDA_LOG)
    frames = hits[0]["frames"]
    assert frames[1]["file_offset"] == "0x450" and frames[1]["rva"] == "0x1050"
    assert frames[2]["fn"] == "operator="                    # symbols may contain '='
    caller, program = tls_stacks.caller_of(frames, "C:/build/myapp.exe")
    assert tls_stacks.frame_label(caller) == "myapp.exe@0x450"
    assert program is caller                                 # --exe matched by module name


def test_windows_tls_and_runtime_names_without_extension():
    assert tls_stacks.TLS_LIB.search("SSPICLI") and tls_stacks.TLS_LIB.search("schannel.dll")
    assert tls_stacks.TLS_LIB.search(r"C:\Windows\System32\secur32.dll")
    assert not tls_stacks.TLS_LIB.search("myschannelapp")
    assert tls_stacks.RUNTIME_LIB.search("KERNEL32") and not tls_stacks.RUNTIME_LIB.search("mykernel32x")


def test_binaries_turn_windbg_rva_into_offset_and_function_start(tmp_path):
    bins = tmp_path / "bins"
    bins.mkdir()
    (bins / "myapp.exe").write_bytes(build_pe_with_pdata())
    raw = tmp_path / "windbg.txt"
    raw.write_text(WINDBG_NOSYM_LOG)
    out = tmp_path / "o"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(out),
                        "--binaries", str(bins)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = json.loads((out / "stacks.jsonl").read_text())
    app = row["frames"][1]
    # .text: RVA 0x1000 -> file offset 0x400, so 0x1050 -> 0x450 ...
    assert app["file_offset"] == "0x450" and app["object"].endswith("myapp.exe")
    # ... and .pdata says 0x104f (return address - 1) is in the function at RVA 0x1040.
    assert app["function_offset"] == "0x440"
    assert row["caller"] == "myapp.exe@0x450 (function at 0x440)"
    assert row["caller_function_offset"] == "0x440"


def test_pe_function_start_edges(tmp_path):
    pe = tmp_path / "a.dll"
    pe.write_bytes(build_pe_with_pdata())
    # A return address exactly at a function's start belongs to the previous function.
    assert tls_stacks.pe_function_start(str(pe), 0x440, is_return_address=True) == 0x400
    assert tls_stacks.pe_function_start(str(pe), 0x440, is_return_address=False) == 0x440
    assert tls_stacks.pe_function_start(str(pe), 0x500, is_return_address=False) is None   # past .pdata ranges


@pytest.mark.skipif(not shutil.which("gcc") or not shutil.which("readelf"), reason="needs gcc and readelf")
def test_binaries_map_elf_module_offsets(tmp_path):
    src = tmp_path / "libdemo.c"
    src.write_text("int pad[4096] = {1};\nint send_it(int x) { return x * 3 + pad[x & 7]; }\n")
    so = tmp_path / "bins" / "libdemo.so"
    so.parent.mkdir()
    subprocess.run(["gcc", "-O1", "-shared", "-fPIC", "-o", str(so), str(src)], check=True)
    sym = subprocess.run(["readelf", "-sW", str(so)], capture_output=True, text=True).stdout
    vaddr = next(int(line.split()[1], 16) for line in sym.splitlines() if line.endswith(" send_it"))
    # Frida reports address - module base; for this PIE .so the base is vaddr 0.
    index = tls_stacks.index_binaries(so.parent)
    frames = [{"fn": None, "lib": "libdemo.so", "rva": hex(vaddr + 4)}]
    tls_stacks.resolve_with_binaries(frames, index)
    loads, _ = tls_stacks._object_layout(str(so))
    expect = next(off + (vaddr + 4 - v) for v, off, size in loads if v <= vaddr + 4 < v + size)
    assert int(frames[0]["file_offset"], 16) == expect
    tls_stacks.add_function_starts(frames)
    assert int(frames[0]["function_offset"], 16) == expect - 4    # .eh_frame: start of send_it


@pytest.mark.skipif(not all(shutil.which(t) for t in ("frida", "curl", "openssl", "objdump", "ldd")),
                    reason="needs frida (setup_re.sh --only frida), curl, openssl, objdump")
def test_live_frida_against_curl(tmp_path):
    """frida/tls_hooks.js in a real process: it must catch curl's SSL_write, keep the query
    string out of the log, and give file offsets that land right after the call."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                    "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "c.pem")], check=True, capture_output=True)
    port = _free_port()
    srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-key", str(tmp_path / "k.pem"),
                            "-cert", str(tmp_path / "c.pem"), "-quiet", "-www"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        log = tmp_path / "tls_stacks.txt"
        curl = shutil.which("curl")
        # -q -t N: no REPL, stay attached N seconds (without -t, -q detaches right away).
        subprocess.run(["frida", "-q", "-t", "8", "-l", str(ROOT / "frida" / "tls_hooks.js"), "-o", str(log),
                        "-f", curl, "--", "-sk", "--http1.1", "-o", "/dev/null",
                        f"https://127.0.0.1:{port}/v1/collect?token=SECRET"],
                       capture_output=True, text=True, timeout=90)
        raw = log.read_text()
        assert "@@HIT fn=SSL_write" in raw, raw
        assert "SECRET" not in raw
        # Local copies of the modules, for function starts (same as --binaries on Windows).
        bins = tmp_path / "bins"
        bins.mkdir()
        libs = [ln.split("=>")[1].split()[0] for ln in subprocess.run(["ldd", curl], capture_output=True,
                text=True).stdout.splitlines() if "=>" in ln and "/" in ln]
        for path in libs + [curl]:
            (bins / Path(path).name).symlink_to(path)
        out = tmp_path / "stacks"
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(log), "--out", str(out),
                            "--binaries", str(bins)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        rows = [json.loads(x) for x in (out / "stacks.jsonl").read_text().splitlines()]
        get = [x for x in rows if x.get("path") == "/v1/collect"]
        assert get, rows
        frame = next(f for f in get[0]["frames"][1:] if f.get("file_offset"))   # first frame after SSL_write
        lib, off = frame["object"], int(frame["file_offset"], 16)
        last = subprocess.run(["objdump", "-d", f"--start-address={off - 5}", f"--stop-address={off}", lib],
                              capture_output=True, text=True).stdout.strip().splitlines()[-1]
        assert "call" in last and "SSL_write" in last, last
        start = int(frame["function_offset"], 16)
        first = subprocess.run(["objdump", "-d", f"--start-address={start}", f"--stop-address={start + 4}", lib],
                               capture_output=True, text=True).stdout.strip().splitlines()[-1]
        assert start < off - 5 and "endbr64" in first, first
    finally:
        srv.terminate()
        srv.wait(timeout=10)


def test_real_windbg_log_from_windows_curl():
    """Recorded on Windows 11 with cdb (WinDbg 1.2612) and debuggers/windbg_tls_stacks.js,
    hooking Windows' own curl.exe (SChannel) sending GET /v1/collect?token=... to a local
    server. Plain "k" (no frame numbers) with Microsoft's public symbols for curl.exe."""
    raw = (ROOT / "tests" / "fixtures" / "windows" / "windbg_curl_schannel.txt").read_text()
    assert "SECRET" not in raw
    hits, _diag, _maps = tls_stacks.parse(raw)
    assert len(hits) == 1 and hits[0]["fn"] == "sspicli!EncryptMessage"
    frames = hits[0]["frames"]
    assert frames[0]["fn"] == "EncryptMessage" and frames[0]["lib"] == "SspiCli"
    assert frames[1]["fn"] == "schannel_send+0x14e" and frames[1]["lib"] == "curl"
    assert len(frames) == 21                                       # header line skipped
    caller, program = tls_stacks.caller_of(frames, "curl.exe")
    assert tls_stacks.frame_label(caller) == "schannel_send+0x14e (curl)"
    assert program is caller


def test_three_windows_tools_agree_on_the_sender():
    """The same curl.exe send, caught by Frida, x64dbg and WinDbg on Windows 11. Frida and
    x64dbg give the module offset of the caller's return address; WinDbg, with Microsoft's
    public symbols, names it. All three must point at the same instruction."""
    fx = ROOT / "tests" / "fixtures" / "windows"
    caller_rva = {}
    for name in ("frida", "x64dbg"):
        hits, _d, _m = tls_stacks.parse((fx / f"{name}_curl_schannel.txt").read_text())
        assert hits[0]["note"] == "http1:GET:/v1/collect"
        caller, _ = tls_stacks.caller_of(hits[0]["frames"], "curl.exe")
        caller_rva[name] = caller["rva"]
        assert caller["file_offset"] == "0x84d5e"                 # .text: RVA - 0xc00
    assert caller_rva == {"frida": "0x8595e", "x64dbg": "0x8595e"}
    # WinDbg: schannel_send+0x14e, so schannel_send starts at 0x8595e - 0x14e = 0x85810,
    # the same start tls_stacks.py reads from curl.exe's .pdata for file offset 0x84c10.
    hits, _d, _m = tls_stacks.parse((fx / "windbg_curl_schannel.txt").read_text())
    caller, _ = tls_stacks.caller_of(hits[0]["frames"], "curl.exe")
    assert caller["fn"] == "schannel_send+0x14e"
    assert 0x8595E - 0x14E == 0x85810 == 0x84C10 + 0xC00
