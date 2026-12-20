#!/usr/bin/env python3
# debuggers/x64dbg_tls_stacks.py - x64dbg breakpoints on the Windows TLS send path, via
# x64dbg Automate (the Python API on top of x64dbg). The modern, 64-bit-capable successor
# to the Immunity PyCommand, same output format.
#
# x64dbg is the actively maintained open-source Windows debugger. "x64dbg Automate" exposes
# a Python client that drives it over a local bridge; install it in x64dbg's plugin manager
# (or pip install x64dbg-automate-pyclient) and start x64dbg with the target loaded.
#
# Functions hooked (whichever the target imports):
#   EncryptMessage (sspicli/secur32)   SChannel: native Windows TLS, most .exe apps
#   SSL_write / SSL_write_ex (libssl)  bundled OpenSSL/BoringSSL
#   PR_Write (nss3)                    NSS / Firefox family
# At each hit it records the return-address chain (who sent the request) and a sanitized
# note on the buffer (HTTP request line without its query, or HTTP/2 frame type). Buffer
# contents are never logged. Symbols come from x64dbg (point it at your PDB cache, e.g.
# the one fetch_pdb.py fills, or Microsoft's server).
#
# Run (x64dbg open, target at the entry point):
#   - load x64dbg Automate in x64dbg
#   - from a Python 3 shell with the client installed:
#       python3 debuggers/x64dbg_tls_stacks.py --out tls_stacks.txt
#   - resume the target in x64dbg; each send appends a block to the log
# Post-process like the Linux captures:
#   python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
#
# Only sets breakpoints and reads memory/registers; never modifies the target. Authorised
# targets only.
from __future__ import annotations

import argparse
import re
import sys

HOOKS = ["EncryptMessage", "SSL_write", "SSL_write_ex", "PR_Write"]
# For the flat-buffer functions, which argument is the buffer and which the length.
# x64: args in RCX,RDX,R8,R9. SSL_write(ssl, buf, num) -> buf=RDX(arg2), num=R8(arg3).
FLAT = {"SSL_write": (2, 3), "SSL_write_ex": (2, 3), "PR_Write": (2, 3)}
H2 = {0: "DATA", 1: "HEADERS", 4: "SETTINGS", 8: "WINDOW_UPDATE"}


def classify(client, buf, length):
    try:
        n = min(int(length), 64)
        if n <= 0:
            return "empty"
        data = bytes(client.read_memory(buf, n))
    except Exception:
        return "unreadable"
    m = re.match(rb"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]", data)
    if m:
        return "http1:%s:%s" % (m.group(1).decode(), m.group(2).split(b"?", 1)[0].decode("latin-1", "replace"))
    if data[:3] == b"PRI":
        return "http2:preface"
    if n >= 9 and data[3] in H2:
        return "http2:%s" % H2[data[3]]
    return "other:%d_bytes" % length


def main() -> int:
    ap = argparse.ArgumentParser(description="x64dbg TLS send call-stack logger")
    ap.add_argument("--out", default="tls_stacks.txt")
    ap.add_argument("--count", type=int, default=50, help="stop after this many hits")
    args = ap.parse_args()
    try:
        from x64dbg_automate import X64DbgClient          # type: ignore
    except ImportError:
        print("x64dbg Automate client not found. Install it (pip install x64dbg-automate-pyclient)\n"
              "and load the x64dbg Automate plugin in x64dbg, with the target open.", file=sys.stderr)
        return 2
    client = X64DbgClient()
    client.connect()
    is64 = client.get_bitness() == 64 if hasattr(client, "get_bitness") else True
    argregs = ["rcx", "rdx", "r8", "r9"] if is64 else None

    installed = []
    for name in HOOKS:
        addr = client.eval_sync(name) if hasattr(client, "eval_sync") else client.eval(name)
        if not addr:
            for mod in ("sspicli", "secur32", "libssl", "libssl-3", "nss3"):
                addr = client.eval("%s:%s" % (mod, name)) or 0
                if addr:
                    break
        if addr:
            client.set_breakpoint(addr)
            installed.append(name)
    if not installed:
        print("none of the TLS send functions are loaded yet; run the target, then re-run", file=sys.stderr)
        return 1

    out = open(args.out, "a")
    print("RE Toolkit: hooked %s; logging to %s. Resume the target in x64dbg." % (", ".join(installed), args.out))
    hits = 0
    while hits < args.count:
        reason = client.wait_until_paused()             # blocks until a breakpoint fires
        if reason is None:
            break
        fn = client.get_symbol_at(client.get_reg("cip")) or "?"
        fn = fn.split("!")[-1]
        note = ""
        if fn in FLAT and argregs:
            bi, li = FLAT[fn]
            buf = client.get_reg(argregs[bi - 1])
            ln = client.get_reg(argregs[li - 1])
            note = classify(client, buf, ln)
        out.write("@@HIT fn=%s note=%s tid=%s\n@@BT\n" % (fn, note, client.get_thread_id()))
        for frame in (client.get_call_stack() or [])[:40]:
            out.write("#  0x%x %s\n" % (frame.get("addr", 0), frame.get("symbol", "?")))
        out.write("@@END\n")
        out.flush()
        hits += 1
        client.go()
    print("RE Toolkit: %d hit(s) logged to %s" % (hits, args.out))
    print("Next: python3 scripts/tls_stacks.py %s --out stacks" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
