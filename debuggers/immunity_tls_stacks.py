#!/usr/bin/env python
# -*- coding: utf-8 -*-
# debuggers/immunity_tls_stacks.py - Immunity Debugger PyCommand: log the call stack at
# every TLS send, the Windows counterpart of scripts/tls_stacks.sh.
#
# Immunity Debugger is 32-bit Windows and Python 2 only, and its maker stopped developing
# it when x64dbg appeared. It still ships here because people ask for it and it's quick on
# a 32-bit target; for 64-bit or current work use debuggers/x64dbg_tls_stacks.py or
# debuggers/windbg_tls_stacks.js instead (same output format).
#
# It sets breakpoints on the functions that hand plaintext to a TLS stack:
#   SSL_write, SSL_write_ex        (OpenSSL / BoringSSL, if the app bundles it)
#   EncryptMessage                 (SChannel: Windows' own TLS - most native apps)
#   PR_Write                       (NSS: Firefox-family)
# At each hit it records the caller chain (so you see WHICH code sent the request) and a
# short, sanitized note on what the buffer was (an HTTP request line with the query
# string removed, or an HTTP/2 frame type). Buffer CONTENTS are not logged.
#
# Install: copy this file into Immunity's PyCommands\ folder.
# Run:     start/attach the target, then in the command bar:  !immunity_tls_stacks
#          optional:  !immunity_tls_stacks C:\path\to\tls_stacks.txt
# Stop:    detach or close; the log is flushed at each hit.
#
# The log lines use the same @@HIT/@@BT/@@END markers scripts/tls_stacks.py parses, so
# you can post-process a Windows capture with the same tool:
#   python3 scripts/tls_stacks.py tls_stacks.txt --out stacks

import immlib
import re

# SChannel's EncryptMessage takes (PCtxtHandle, fQOP, PSecBufferDesc, MessageSeqNo); the
# plaintext is inside the SecBufferDesc, not a flat pointer, so for SChannel we log the
# stack only (who called it), which is the part that matters for attribution. For the
# flat-buffer functions we also classify the buffer.
HOOKS = ["SSL_write", "SSL_write_ex", "PR_Write", "EncryptMessage"]
FLAT_BUFFER = {"SSL_write": (1, 2), "SSL_write_ex": (1, 2), "PR_Write": (1, 2)}  # (buf_argidx, len_argidx), stdcall-ish

H2_TYPES = {0: "DATA", 1: "HEADERS", 4: "SETTINGS", 8: "WINDOW_UPDATE"}


def classify(imm, buf_ptr, length):
    try:
        n = min(int(length), 64)
        if n <= 0:
            return "empty"
        data = imm.readMemory(buf_ptr, n)
    except Exception:
        return "unreadable"
    m = re.match(rb"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]", data)
    if m:
        path = m.group(2).split(b"?", 1)[0].decode("latin-1", "replace")
        return "http1 %s %s" % (m.group(1).decode(), path)
    if data[:3] == b"PRI":
        return "http2:preface"
    if n >= 9:
        ftype = ord(data[3:4])
        if ftype in H2_TYPES:
            return "http2:%s" % H2_TYPES[ftype]
    return "other:%d_bytes" % length


def main(args):
    imm = immlib.Debugger()
    out_path = args[0] if args else "tls_stacks.txt"
    log = open(out_path, "a")

    def on_break():
        pass

    installed = []
    for name in HOOKS:
        addr = imm.getAddress(name)          # resolves across loaded modules
        if addr <= 0:
            # Try module!name for the common DLLs.
            for mod in ("libssl", "libssl-3", "nss3", "sspicli", "secur32"):
                addr = imm.getAddress("%s.%s" % (mod, name))
                if addr > 0:
                    break
        if addr > 0:
            imm.setBreakpoint(addr)
            installed.append((name, addr))
    if not installed:
        imm.log("RE Toolkit: none of %s are loaded yet; run the target, then re-run" % ", ".join(HOOKS))
        return "no TLS send functions found (yet)"

    imm.log("RE Toolkit: hooking %s; logging to %s" % (", ".join(n for n, _ in installed), out_path))

    # Immunity drives the loop; we register a hook object that fires on each breakpoint.
    class SendHook(immlib.BpHook):
        def __init__(self, fname):
            immlib.BpHook.__init__(self)
            self.fname = fname

        def run(self, regs):
            imm2 = immlib.Debugger()
            # Arguments are on the stack above the return address (cdecl/stdcall, x86).
            esp = regs["ESP"]
            ret = imm2.readLong(esp)
            note = ""
            if self.fname in FLAT_BUFFER:
                bi, li = FLAT_BUFFER[self.fname]
                buf = imm2.readLong(esp + 4 * bi)
                ln = imm2.readLong(esp + 4 * li)
                note = classify(imm2, buf, ln)
            log.write("@@HIT fn=%s note=%s tid=%s\n" % (self.fname, note, regs.get("ThreadId", "?")))
            log.write("@@BT\n")
            # Walk the stack frames via Immunity's stack walker.
            try:
                stack = imm2.callStack()
                for frame in stack[:40]:
                    log.write("#  0x%08x %s\n" % (frame.address, frame.procedure or "?"))
            except Exception:
                log.write("#  0x%08x (return address)\n" % ret)
            log.write("@@END\n")
            log.flush()
            imm2.run()                       # continue

    for name, addr in installed:
        imm.setBreakpoint(addr)
        hook = SendHook(name)
        hook.add("retoolkit_%s" % name, addr)

    return "RE Toolkit: hooked %d function(s); stacks -> %s" % (len(installed), out_path)
