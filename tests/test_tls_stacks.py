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
    assert tls_stacks.frame_label(caller) == "send_beacon (app.dll)"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(tmp_path / "o")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = json.loads((tmp_path / "o" / "stacks.jsonl").read_text())
    assert row["kind"] == "http1" and row["method"] == "POST" and row["path"] == "/v1/collect"
    assert row["caller"] == "send_beacon (app.dll)"


def test_windbg_k_format(tmp_path):
    hits, _diag, _maps = tls_stacks.parse(WINDBG_K_LOG)
    assert len(hits[0]["frames"]) == 3
    caller, _ = tls_stacks.caller_of(hits[0]["frames"], None)
    assert tls_stacks.frame_label(caller) == "SecureSend (winhttp.dll)"


def test_debugger_scripts_parse():
    import ast
    for name in ("immunity_tls_stacks.py", "x64dbg_tls_stacks.py"):
        ast.parse((ROOT / "debuggers" / name).read_text())   # valid Python
