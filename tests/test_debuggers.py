"""The Windows debugger scripts, driven without Windows.

x64dbg_tls_stacks.py talks to x64dbg through the x64dbg Automate client. FakeClient below
implements only the documented client calls the script uses (eval_sync, get_reg,
read_memory, get_symbol_at, memmap, set_breakpoint, go, pause, is_running, is_debugging,
wait_for_debug_event, clear_debug_events, wait_cmd_ready) over a simulated x64 process that
sends one HTTP request through SChannel's EncryptMessage. The log it writes then goes
through tls_stacks.py --binaries, like a real Windows log would.
"""
from __future__ import annotations

import enum
import importlib.util
import io
import json
import re
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from pe_builder import build_pe_with_pdata  # noqa: E402

spec = importlib.util.spec_from_file_location("x64dbg_tls_stacks", ROOT / "debuggers" / "x64dbg_tls_stacks.py")
x64 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(x64)


class EventType(enum.Enum):          # the two members the script uses, as in x64dbg_automate.events
    EVENT_BREAKPOINT = 0
    EVENT_EXCEPTION = 7


SSPI_BASE, APP_BASE = 0x7FF820000000, 0x7FF6A1B00000
ENCRYPT = SSPI_BASE + 0x3C30
RSP = 0x000000C45D4FF6E8
STACK_TOP = 0x000000C45D500000         # end of the stack's memory: 0x918 bytes above RSP
DESC, BUFS, DATA = 0x20000000, 0x20000100, 0x20000200
REQUEST = b"POST /v1/collect?token=SECRET HTTP/1.1\r\nHost: telemetry.example\r\n\r\n{}"
RET_EXACT = APP_BASE + 0x1050          # right after a call: in function 0x1040..0x10a0
RET_DEEPER = APP_BASE + 0x1020         # an outer caller: in function 0x1000..0x1040
STALE_CODE = APP_BASE + 0x1100         # points into code but not after a call: must be dropped


class FakeClient:
    def __init__(self):
        self.mem: dict[int, int] = {}
        self.breakpoints, self.resumes, self.events = [], 0, [SimpleNamespace(event_data=SimpleNamespace(addr=ENCRYPT))]
        self.iscall_queries = 0
        self.running, self.debugging = False, True
        self.regs = {"rip": ENCRYPT, "rsp": RSP, "rcx": 0x1111, "rdx": 0, "r8": DESC, "r9": 7}
        # SecBufferDesc {ver, count=2, pBuffers}; SecBuffer[0] = header (type 7), [1] = DATA
        self.write(DESC, struct.pack("<IIQ", 0, 2, BUFS))
        self.write(BUFS, struct.pack("<IIQ", 5, 7, 0x20000400))
        self.write(BUFS + 16, struct.pack("<IIQ", len(REQUEST), 1, DATA))
        self.write(DATA, REQUEST)
        # stack: exact return address, then noise, an outer return address, stale code
        stack = [RET_EXACT, 0xDEAD, 0x20000000, STALE_CODE, RET_DEEPER] + [0] * 200
        self.write(RSP, b"".join(struct.pack("<Q", v) for v in stack))

    def write(self, addr, data):
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    # ---- the client API the script uses -------------------------------------------------
    def read_memory(self, addr, size):
        # Like a real thread stack, the stack's memory ends a little above RSP; a read that
        # runs past it fails as a whole, as x64dbg's does (XERROR_READ_FAILED).
        if addr <= STACK_TOP < addr + size:
            raise RuntimeError(("XERROR_READ_FAILED", "Memory read failed"))
        return bytes(self.mem.get(addr + i, 0) for i in range(size))

    def get_reg(self, reg):
        if reg not in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "r8", "r9",
                       "eax", "ecx", "edx", "esp", "ebp", "eip"):
            # The real client rejects expression aliases such as csp/cip here.
            raise ValueError("%r is not a valid MutableRegister" % reg)
        return self.regs[reg]

    def eval_sync(self, expr):
        def module(a):
            for base, size in ((SSPI_BASE, 0x40000), (APP_BASE, 0x3000)):
                if base <= a < base + size:
                    return base
            return 0
        if expr in ("sspicli:EncryptMessage", "secur32:EncryptMessage"):
            return ENCRYPT, True                     # secur32's export forwards to sspicli's
        if expr == "tid()":
            return 0x1A2C, True
        m = re.fullmatch(r"(mod\.base|mod\.rva|mod\.offset|mem\.iscode)\((0x[0-9a-f]+)\)", expr)
        if m:
            a = int(m.group(2), 16)
            base = module(a)
            if m.group(1) == "mod.base":
                return base, True
            if m.group(1) == "mod.rva":
                return (a - base if base else 0), True
            if m.group(1) == "mem.iscode":
                return int(base != 0), True
            if base == APP_BASE:                     # .text: RVA 0x1000 -> file offset 0x400
                return a - base - 0x1000 + 0x400, True
            return (a - base - 0xC00 if base else 0), True
        m = re.fullmatch(r"dis\.iscall\(dis\.prev\((0x[0-9a-f]+)\)\)", expr)
        if m:
            self.iscall_queries += 1
            return int(int(m.group(1), 16) in (RET_EXACT, RET_DEEPER)), True
        return 0, False                              # unknown symbol: not loaded

    def get_symbol_at(self, addr):
        return SimpleNamespace(undecoratedSymbol="EncryptMessage", decoratedSymbol="") if addr == ENCRYPT else None

    def memmap(self):
        page = lambda base, alloc, size, info: SimpleNamespace(   # noqa: E731
            base_address=base, allocation_base=alloc, region_size=size, info=info)
        return [page(SSPI_BASE, SSPI_BASE, 0x1000, r"C:\Windows\System32\SSPICLI.DLL"),
                page(SSPI_BASE + 0x1000, SSPI_BASE, 0x3F000, ""),          # .text etc.: no info
                page(APP_BASE, APP_BASE, 0x1000, r"C:\build\myapp.exe"),
                page(APP_BASE + 0x1000, APP_BASE, 0x2000, ""),
                page(0x20000000, 0x20000000, 0x10000, "")]                # heap: not a module

    def set_breakpoint(self, addr):
        self.breakpoints.append(addr)
        return True

    def go(self, pass_exceptions=False):
        self.resumes += 1
        self.running = True
        return True

    def pause(self):
        self.running = False
        return True

    def is_running(self):
        return self.running

    def is_debugging(self):
        return self.debugging

    def wait_for_debug_event(self, event_type, timeout=5):
        if self.events:
            self.running = False                     # a breakpoint stops the program
            return self.events.pop(0)
        self.debugging = False                       # the program sent once and exited
        return None

    def clear_debug_events(self, event_type=None):
        pass

    def wait_cmd_ready(self, timeout=10):
        return True


def test_x64dbg_script_logs_schannel_send_with_offsets(tmp_path):
    client, out = FakeClient(), io.StringIO()
    hits = x64.run(client, EventType, out, psize=8, count=10, idle_timeout=30)
    assert hits == 1
    assert client.breakpoints == [ENCRYPT]          # hooked once, though two modules export it
    log = out.getvalue()
    assert "SECRET" not in log and "telemetry.example" not in log      # nothing from the buffer
    lines = log.splitlines()
    assert lines[0] == "@@HIT fn=EncryptMessage note=http1:POST:/v1/collect tid=6700"
    assert lines[2] == "#  0x%x SSPICLI.DLL!EncryptMessage rva=0x3c30 off=0x3030" % ENCRYPT
    assert lines[3] == "#  0x%x myapp.exe!? rva=0x1050 off=0x450" % RET_EXACT
    assert lines[4] == "#  0x%x myapp.exe!? rva=0x1020 off=0x420" % RET_DEEPER
    assert len(lines) == 6 and lines[5] == "@@END"   # stale code pointer and data dropped
    # Only in-module stack values were sent to the debugger as dis.iscall queries.
    assert client.iscall_queries == 2

    # The same log through the Linux-side parser, with a local copy of myapp.exe.
    raw = tmp_path / "tls_stacks.txt"
    raw.write_text(log)
    bins = tmp_path / "bins"
    bins.mkdir()
    (bins / "myapp.exe").write_bytes(build_pe_with_pdata())
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tls_stacks.py"), str(raw), "--out", str(tmp_path / "o"),
                        "--binaries", str(bins), "--exe", "myapp.exe"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = json.loads((tmp_path / "o" / "stacks.jsonl").read_text())
    assert row["kind"] == "http1" and row["method"] == "POST" and row["path"] == "/v1/collect"
    assert row["caller"] == "myapp.exe@0x450 (function at 0x440)"      # .pdata: function 0x1040
    assert row["program_frame"] == row["caller"]
    assert row["frames"][2]["function_offset"] == "0x400"              # outer caller: function 0x1000


def test_x64dbg_buffer_note_32bit_flat_buffer():
    """On x86 the arguments are on the stack: SSL_write(ssl, buf, num) -> [esp+8], [esp+12]."""
    c = FakeClient()
    esp = 0x0019F8A0
    c.regs = {"esp": esp}
    c.write(esp, struct.pack("<IIII", 0x401000, 0x1234, 0x0019FA00, 40))
    c.write(0x0019FA00, b"GET /api/ping?x=1 HTTP/1.1\r\nHost: a\r\n\r\n")
    assert x64.buffer_note(c, "SSL_write", psize=4) == "http1:GET:/api/ping"


def test_x64dbg_script_needs_the_client(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "debuggers" / "x64dbg_tls_stacks.py"), "--pid", "1"],
                       capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 2 and "pip install x64dbg_automate" in r.stderr


def test_x64dbg_a_failed_stack_walk_still_closes_the_block():
    """If the walk fails at a hit, the block is closed and the program is resumed."""
    client, out = FakeClient(), io.StringIO()
    client.memmap = lambda: (_ for _ in ()).throw(RuntimeError("memmap failed"))
    assert x64.run(client, EventType, out, psize=8, count=10, idle_timeout=30) == 1
    log = out.getvalue()
    assert "stack walk failed" in log and log.rstrip().endswith("@@END")
    assert client.resumes >= 2                       # past the initial break, and after the hit
