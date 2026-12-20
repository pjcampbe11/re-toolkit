#!/usr/bin/env python3
"""debuggers/x64dbg_tls_stacks.py - log who calls the TLS send functions in a Windows
program, using x64dbg and its Python automation client, x64dbg Automate.

Runs ON WINDOWS, next to x64dbg. It writes the same @@HIT/@@BT/@@END log as the Linux tools,
so you copy the log to your Linux box and run:
    python3 scripts/tls_stacks.py tls_stacks.txt --out stacks [--binaries DIR]

What it hooks (whichever the program has loaded; it keeps checking as DLLs load):
    EncryptMessage   SChannel, Windows' own TLS (sspicli/secur32). Most native programs:
                     Windows' curl.exe, WinHTTP, WinINet, .NET's SslStream.
    SSL_write(_ex)   OpenSSL / BoringSSL bundled with the program
    PR_Write         NSS (Firefox family)
At each hit it records:
    - a note on what was sent: the HTTP/1 request line WITHOUT its query string, or the
      HTTP/2 frame type. Buffer contents are never written to the log.
    - the stack, one frame per line:  #  0xADDRESS module!symbol rva=0x.. off=0x..
      off is the FILE offset x64dbg computes (mod.offset), the number Ghidra, IDA and
      `rea decompile --file-offset` take. The first frame after the hooked function is
      the exact return address (read from the stack pointer at entry). Frames after that
      come from a stack scan that keeps only values preceded by a call instruction; they
      are reliable for typical code but can include a stale return address.

Setup (once, on Windows):
    1. x64dbg:            https://x64dbg.com  (snapshot zip; x64\\x64dbg.exe, x32\\x32dbg.exe)
    2. Automate plugin:   https://github.com/dariushoule/x64dbg-automate/releases
                          copy the plugin files into x64dbg's x64\\plugins (and x32\\plugins)
    3. Python client:     pip install x64dbg_automate

Use:
    python x64dbg_tls_stacks.py --x64dbg C:\\x64dbg\\release\\x64\\x64dbg.exe --pid 4242
    python x64dbg_tls_stacks.py --x64dbg ...\\x64dbg.exe --exe C:\\Windows\\System32\\curl.exe \\
                                --args "-s https://example.com" --out tls_stacks.txt
    python x64dbg_tls_stacks.py --session 9876     (an x64dbg already running with Automate)
For a 32-bit program use x32dbg.exe (the script reads arguments the 32-bit way).

It only sets breakpoints and reads registers/memory; it never changes the program or its
traffic. Use it only on software you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import re
import sys
import time

# name -> (buffer argument, length argument), 1-based; EncryptMessage's data is inside the
# SecBufferDesc passed as its 3rd argument.
FLAT = {"SSL_write": (2, 3), "SSL_write_ex": (2, 3), "PR_Write": (2, 3)}
SECBUFFER = {"EncryptMessage": 3}
HOOKS = [  # (export, modules to try in order); "" = any module (x64dbg searches them all)
    ("EncryptMessage", ("sspicli", "secur32")),
    ("SSL_write", ("libssl-3-x64", "libssl-3", "libssl-1_1-x64", "libssl-1_1", "libssl", "")),
    ("SSL_write_ex", ("libssl-3-x64", "libssl-3", "libssl", "")),
    ("PR_Write", ("nss3", "nspr4", "")),
]
H2 = {0: "DATA", 1: "HEADERS", 4: "SETTINGS", 8: "WINDOW_UPDATE"}
SECBUFFER_DATA = 1
X64_ARGS = ["rcx", "rdx", "r8", "r9"]
# get_reg() takes real register names only; csp/cip work in expressions, not there.
SP = {8: "rsp", 4: "esp"}
SCAN_SLOTS = 512           # stack slots examined for further return addresses
MAX_FRAMES = 40


def ev(client, expr: str) -> int | None:
    """Evaluate an x64dbg expression; None when it fails."""
    value, ok = client.eval_sync(expr)
    return value if ok else None


def read_ptr(client, addr: int, psize: int) -> int:
    return int.from_bytes(client.read_memory(addr, psize), "little")


def arg(client, n: int, psize: int) -> int:
    """The n-th (1-based) argument at function entry: rcx/rdx/r8/r9 on x64; on x86 the
    stack, above the return address ([esp+4] is the first)."""
    if psize == 8:
        return client.get_reg(X64_ARGS[n - 1])
    return read_ptr(client, client.get_reg(SP[4]) + 4 * n, 4)


def classify(data: bytes, length: int) -> str:
    m = re.match(rb"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]", data)
    if m:
        path = m.group(2).split(b"?", 1)[0].decode("latin-1", "replace")
        return "http1:%s:%s" % (m.group(1).decode(), path)
    if data[:3] == b"PRI":
        return "http2:preface"
    if len(data) >= 9 and data[3] in H2:
        return "http2:%s" % H2[data[3]]
    return "other:%d_bytes" % length


def buffer_note(client, fn: str, psize: int) -> str:
    """What was sent, as a note; reads at most 64 bytes and never logs them."""
    try:
        if fn in FLAT:
            bi, li = FLAT[fn]
            buf, length = arg(client, bi, psize), arg(client, li, psize) & 0xFFFFFFFF
        elif fn in SECBUFFER:
            # SecBufferDesc {ULONG ulVersion; ULONG cBuffers; SecBuffer *pBuffers;}
            # SecBuffer     {ULONG cbBuffer;  ULONG BufferType; void *pvBuffer;}
            desc = arg(client, SECBUFFER[fn], psize)
            count = int.from_bytes(client.read_memory(desc + 4, 4), "little")
            arr = read_ptr(client, desc + 8, psize)
            buf = length = 0
            for i in range(min(count, 8)):
                b = arr + i * (8 + psize)
                head = client.read_memory(b, 8)
                if int.from_bytes(head[4:8], "little") & 0x0FFFFFFF == SECBUFFER_DATA:
                    length = int.from_bytes(head[0:4], "little")
                    buf = read_ptr(client, b + 8, psize)
                    break
        else:
            return ""
        if not buf or length <= 0:
            return "empty"
        return classify(client.read_memory(buf, min(length, 64)), length)
    except Exception:
        return "unreadable"


def module_map(client) -> tuple[dict[int, str], list[tuple[int, int]]]:
    """(module base -> file name, module address ranges), from one memory-map read. Image
    pages carry the module path in their info; a module spans all pages sharing its
    allocation base."""
    names: dict[int, str] = {}
    ranges: dict[int, list[int]] = {}
    pages = client.memmap()
    for page in pages:
        info = (page.info or "").strip()
        if info and ("\\" in info or "/" in info or info.lower().endswith((".dll", ".exe"))):
            names.setdefault(page.allocation_base, re.split(r"[\\/]", info)[-1])
    for page in pages:
        if page.allocation_base in names:
            lo, hi = page.base_address, page.base_address + page.region_size
            r = ranges.setdefault(page.allocation_base, [lo, hi])
            r[0], r[1] = min(r[0], lo), max(r[1], hi)
    return names, sorted((lo, hi) for lo, hi in ranges.values())


def in_module(ranges: list[tuple[int, int]], value: int) -> bool:
    for lo, hi in ranges:
        if lo <= value < hi:
            return True
    return False


def frame_line(client, addr: int, names: dict[int, str]) -> str:
    base = ev(client, "mod.base(%#x)" % addr)
    if not base:
        return "#  %#x ?!?" % addr
    mod = names.get(base) or ("module_%x" % base)
    sym = client.get_symbol_at(addr)
    name = (sym.undecoratedSymbol or sym.decoratedSymbol) if sym else None
    line = "#  %#x %s!%s rva=%#x" % (addr, mod, (name or "?").replace(" ", "_"), ev(client, "mod.rva(%#x)" % addr) or 0)
    off = ev(client, "mod.offset(%#x)" % addr)
    return line + (" off=%#x" % off if off else "")


def is_return_address(client, value: int) -> bool:
    """A stack value is a return address if it points into code right after a call."""
    return bool(ev(client, "mem.iscode(%#x)" % value)) and bool(ev(client, "dis.iscall(dis.prev(%#x))" % value))


def read_until_unmapped(client, start: int, size: int) -> bytes:
    """Read up to size bytes, page by page, stopping at the first page that can't be read:
    near the top of a thread's stack the next page simply doesn't exist, and x64dbg fails
    a read that runs into it as a whole."""
    out, addr, end = bytearray(), start, start + size
    while addr < end:
        chunk = min(end, (addr & ~0xFFF) + 0x1000) - addr
        try:
            out += client.read_memory(addr, chunk)
        except Exception:
            break
        addr += chunk
    return bytes(out)


def stack_frames(client, psize: int, ranges: list[tuple[int, int]]) -> list[int]:
    """Return addresses, innermost first: the exact one at [csp], then a stack scan. Each
    debugger query is a round trip, so only values inside a loaded module are checked."""
    sp = client.get_reg(SP[psize])
    frames = [read_ptr(client, sp, psize)]
    raw = read_until_unmapped(client, sp + psize, SCAN_SLOTS * psize)
    for i in range(0, len(raw) - psize + 1, psize):
        value = int.from_bytes(raw[i:i + psize], "little")
        if not value or value in frames or not in_module(ranges, value):
            continue
        if is_return_address(client, value):
            frames.append(value)
            if len(frames) >= MAX_FRAMES - 1:
                break
    return frames


def resolve_hooks(client, wanted: dict[str, int | None]) -> list[tuple[str, int]]:
    """Find not-yet-resolved hooks among the loaded modules. Returns the new ones."""
    new = []
    for fn, mods in HOOKS:
        if wanted.get(fn):
            continue
        for mod in mods:
            addr = ev(client, "%s:%s" % (mod, fn) if mod else fn)
            if addr and addr not in wanted.values():     # forwarded exports share an address
                wanted[fn] = addr
                new.append((fn, addr))
                break
    return new


def record_hit(client, fn: str, fn_addr: int, psize: int, out) -> None:
    """Write one @@HIT block. Any error is noted in the log (tls_stacks.py files it under
    diagnostics.log) and the block is still closed, so the loop resumes the program."""
    tid = ev(client, "tid()")
    out.write("@@HIT fn=%s note=%s tid=%s\n@@BT\n" % (fn, buffer_note(client, fn, psize),
                                                    tid if tid is not None else "?"))
    try:
        names, ranges = module_map(client)
        out.write(frame_line(client, fn_addr, names) + "\n")
        for ret in stack_frames(client, psize, ranges):
            out.write(frame_line(client, ret, names) + "\n")
    except Exception as exc:                          # keep going: one bad hit isn't fatal
        out.write("RE Toolkit: stack walk failed at this hit: %r\n" % exc)
        print("RE Toolkit: stack walk failed at a hit: %r" % exc, file=sys.stderr)
    out.write("@@END\n")
    out.flush()


def run(client, EventType, out, psize: int, count: int, idle_timeout: float) -> int:
    """The hook loop. Returns the number of hits logged."""
    wanted: dict[str, int | None] = {fn: None for fn, _ in HOOKS}
    for fn, addr in resolve_hooks(client, wanted):
        client.set_breakpoint(addr)
        print("RE Toolkit: hooked %s at %#x" % (fn, addr))
    if not any(wanted.values()):
        print("RE Toolkit: no TLS send function loaded yet; will hook them as DLLs load.")
    by_addr = lambda: {a: f for f, a in wanted.items() if a}   # noqa: E731
    hits, idle_since = 0, time.monotonic()
    client.clear_debug_events()
    client.go()                                       # past the initial/attach break
    while hits < count and client.is_debugging():
        event = client.wait_for_debug_event(EventType.EVENT_BREAKPOINT, timeout=1)
        if event is not None and event.event_data.addr in by_addr():
            client.wait_cmd_ready()
            fn_addr = event.event_data.addr
            record_hit(client, by_addr()[fn_addr], fn_addr, psize, out)
            hits += 1
            idle_since = time.monotonic()
            client.go()                               # our own breakpoint: just resume
            continue
        if not all(wanted.values()):                  # late-loaded TLS DLLs
            new = resolve_hooks(client, wanted)
            if new:
                running = client.is_running()
                if running:
                    client.pause()
                for fn, addr in new:
                    client.set_breakpoint(addr)
                    print("RE Toolkit: hooked %s at %#x (loaded late)" % (fn, addr))
                if running:
                    client.go()
        if client.is_debugging() and not client.is_running():
            # Stopped for something that isn't ours, e.g. a first-chance exception the
            # program handles itself: hand it back to the program and carry on.
            client.go(pass_exceptions=True)
        if time.monotonic() - idle_since > idle_timeout:
            print("RE Toolkit: no TLS send for %ds; stopping." % idle_timeout)
            break
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description="x64dbg TLS send call-stack logger (runs on Windows)")
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--pid", type=int, help="attach a new x64dbg to this running process")
    target.add_argument("--exe", help="start this program under a new x64dbg")
    target.add_argument("--session", type=int, help="connect to an x64dbg already running with Automate (its pid)")
    ap.add_argument("--args", default="", help="command line for --exe")
    ap.add_argument("--x64dbg", default="x64dbg", help="path to x64dbg.exe, or x32dbg.exe for 32-bit programs")
    ap.add_argument("--out", default="tls_stacks.txt")
    ap.add_argument("--count", type=int, default=50, help="stop after this many TLS sends")
    ap.add_argument("--timeout", type=float, default=120, help="stop after this many seconds without a send")
    args = ap.parse_args()
    try:
        from x64dbg_automate import X64DbgClient          # type: ignore
        from x64dbg_automate.events import EventType       # type: ignore
    except ImportError:
        print("x64dbg Automate client not found: pip install x64dbg_automate\n"
              "and copy the Automate plugin into x64dbg's plugins folder.", file=sys.stderr)
        return 2
    psize = 4 if "x32dbg" in args.x64dbg.lower() else 8
    client = X64DbgClient(x64dbg_path=args.x64dbg)
    if args.session:
        client.attach_session(args.session)
    else:
        try:
            if args.pid:
                client.start_session_attach(args.pid)
            else:
                client.start_session(args.exe, cmdline=args.args)
        except TimeoutError:
            # The client waits 10 s for the new x64dbg's Automate session; a cold first
            # start (Defender scanning a fresh download) can take longer. Wait for that same
            # x64dbg, connect, and do the attach/load the client didn't get to.
            print("RE Toolkit: x64dbg is slow to start; waiting for it...")
            X64DbgClient.wait_for_session(client.session_pid, timeout=90)
            client.attach_session(client.session_pid)
            ok = client.attach(args.pid) if args.pid else client.load_executable(args.exe, cmdline=args.args)
            if not ok:
                print("RE Toolkit: x64dbg could not %s" % ("attach" if args.pid else "start the program"), file=sys.stderr)
                return 1
    client.wait_cmd_ready()
    try:
        with open(args.out, "a", encoding="utf-8") as out:
            hits = run(client, EventType, out, psize, args.count, args.timeout)
    finally:
        # Disconnect (x64dbg stays open on the program for a closer look). Without this the
        # client's background connection keeps Python running after an error.
        try:
            client.detach_session()
        except Exception:
            pass
    print("RE Toolkit: %d TLS send(s) logged to %s" % (hits, args.out))
    print("Next, on Linux: python3 scripts/tls_stacks.py %s --out stacks --binaries <folder with the .exe/.dll>" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
