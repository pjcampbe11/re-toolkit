#!/usr/bin/env python3
"""vol_net.py - summarize Volatility 3 output from memory.sh vol, and line it up with a capture.

Reads the JSON files memory.sh vol wrote (vol -r json) for:
  Windows:  windows.pslist, windows.cmdline, windows.netscan
  Linux:    linux.pslist, linux.psaux, linux.sockstat
and writes DIR/connections.json + DIR/connections.md: every remote connection with the
owning process (PID, name, command line). With --requests, connections whose remote IP
is a destination IP in the capture are flagged, which ties "this process" to "this
captured request" when the capture and the memory image come from the same machine.

Volatility's column names are matched case-insensitively and by a few known spellings,
because they differ between the Windows and Linux plugins.

Usage: python3 scripts/vol_net.py VOLDIR [--requests trace/requests.jsonl]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path


def rows(path: Path) -> list[dict]:
    """Flatten Volatility's JSON renderer output (rows with __children) to a list."""
    if not path.exists() or not path.stat().st_size:
        return []
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return []
    out, stack = [], list(data if isinstance(data, list) else [])
    while stack:
        r = stack.pop(0)
        kids = r.pop("__children", []) if isinstance(r, dict) else []
        if isinstance(r, dict):
            out.append(r)
        stack[0:0] = kids
    return out


def col(row: dict, *names):
    low = {k.lower().replace(" ", "").replace("_", ""): v for k, v in row.items()}
    for n in names:
        v = low.get(n.lower().replace(" ", "").replace("_", ""))
        if v not in (None, "", "N/A", "-"):
            return v
    return None


def is_remote(ip) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_loopback)


def main() -> int:
    ap = argparse.ArgumentParser(description="connections + owning processes from Volatility 3 output")
    ap.add_argument("voldir", type=Path)
    ap.add_argument("--requests", type=Path)
    args = ap.parse_args()
    d = args.voldir

    names, cmdlines = {}, {}
    for r in rows(d / "windows.pslist.json") + rows(d / "linux.pslist.json"):
        pid = col(r, "PID")
        if pid is not None:
            names[int(pid)] = col(r, "ImageFileName", "COMM", "Name") or "?"
    for r in rows(d / "windows.cmdline.json"):
        if col(r, "PID") is not None:
            cmdlines[int(col(r, "PID"))] = col(r, "Args") or ""
    for r in rows(d / "linux.psaux.json"):
        if col(r, "PID") is not None:
            cmdlines[int(col(r, "PID"))] = col(r, "ARGS", "Args") or ""

    wanted = set()
    if args.requests and args.requests.exists():
        for line in args.requests.read_text().splitlines():
            if line.strip() and (ip := json.loads(line).get("dst")):
                wanted.add(str(ip))

    conns = []
    for r in rows(d / "windows.netscan.json"):
        conns.append({"pid": col(r, "PID"), "proto": col(r, "Proto"), "local": f"{col(r, 'LocalAddr')}:{col(r, 'LocalPort')}",
                      "remote_ip": col(r, "ForeignAddr"), "remote_port": col(r, "ForeignPort"), "state": col(r, "State"),
                      "owner": col(r, "Owner")})
    for r in rows(d / "linux.sockstat.json"):
        fam = str(col(r, "Family") or "")
        if fam and "INET" not in fam.upper():
            continue                                   # unix sockets, netlink, etc.
        conns.append({"pid": col(r, "PID"), "proto": col(r, "Proto", "Type"), "local": f"{col(r, 'Source Addr')}:{col(r, 'Source Port')}",
                      "remote_ip": col(r, "Destination Addr"), "remote_port": col(r, "Destination Port"), "state": col(r, "State"),
                      "owner": col(r, "Process Name")})
    out = []
    for c in conns:
        if not is_remote(c["remote_ip"]):
            continue
        pid = int(c["pid"]) if c["pid"] is not None else None
        c["process"] = c.pop("owner") or names.get(pid, "?")
        c["cmdline"] = cmdlines.get(pid, "")
        c["in_capture"] = str(c["remote_ip"]) in wanted
        out.append(c)
    out.sort(key=lambda c: (not c["in_capture"], str(c["process"]), str(c["remote_ip"])))
    (d / "connections.json").write_text(json.dumps(out, indent=2) + "\n")
    md = ["| PID | Process | Remote | State | In capture | Command line |", "| --- | --- | --- | --- | --- | --- |"]
    for c in out:
        cmd = str(c["cmdline"])[:80].replace("|", "\\|")
        md.append(f"| {c['pid']} | {c['process']} | {c['remote_ip']}:{c['remote_port']} | {c['state'] or ''} | {'yes' if c['in_capture'] else ''} | {cmd} |")
    (d / "connections.md").write_text("\n".join(md) + "\n")
    hit = sum(c["in_capture"] for c in out)
    print(f"  {len(names)} process(es), {len(out)} remote connection(s)" + (f", {hit} to a captured destination" if wanted else ""))
    for c in out[:15]:
        flag = "  <- in capture" if c["in_capture"] else ""
        print(f"  pid {c['pid']:<7} {str(c['process'])[:20]:<20} -> {c['remote_ip']}:{c['remote_port']} {c['state'] or ''}{flag}")
    print(f"  {d / 'connections.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
