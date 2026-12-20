#!/usr/bin/env python3
"""sysmon_events.py - which process connected where, from Sysinternals Sysmon logs.

ecapture shows what a TLS library sent. Sysmon shows which PROCESS opened which network
connection, whatever TLS stack it used (or none). Together they close two gaps:
  - programs ecapture can't hook (static or custom TLS, Rust, Java, .NET): Sysmon still
    logs the connection and the process behind it
  - Windows programs when you work in WSL2: WSL's eBPF sees only Linux processes, but
    Sysmon for Windows logs every Windows process's connections and DNS queries

Sources (same event schema, both from Microsoft Sysinternals):
  Sysmon for Linux   events are written to syslog / the journal, one XML event per line:
                     sudo journalctl -t sysmon -o cat --since "10 min ago" > sysmon.xml
                     (or: sudo grep -h '<Event>' /var/log/syslog > sysmon.xml)
  Sysmon for Windows export the Operational log as XML, in an elevated prompt:
                     wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:Events > sysmon.xml

Events used:
  1   process create      image, command line, parent (to show what launched it)
  3   network connection  image, pid, user, protocol, destination IP/port/hostname
  22  DNS query (Windows) image, query name, results (gives names for the IPs in 3)

With --requests trace/requests.jsonl, connections to a captured destination (by IP, or
by hostname through the DNS events) are flagged, tying a process to a captured request.

Usage:
  python3 scripts/sysmon_events.py sysmon.xml
  python3 scripts/sysmon_events.py sysmon.xml --requests trace/requests.jsonl --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

EVENT = re.compile(r"<Event[\s>].*?</Event>", re.S)


def events(text: str):
    """Yield (event_id, {Data Name: value}) for every Sysmon event in the text."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise SystemExit("refusing input with a DTD or entity declarations (not a Sysmon export)")
    for m in EVENT.finditer(text):
        raw = re.sub(r"\sxmlns(:\w+)?=(['\"]).*?\2", "", m.group(0), count=4)   # drop namespaces
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            continue
        provider = root.find("./System/Provider")
        name = (provider.get("Name") if provider is not None else "") or ""
        if "Sysmon" not in name:
            continue
        try:
            eid = int((root.findtext("./System/EventID") or "0").strip())
        except ValueError:
            continue
        data = {d.get("Name"): (d.text or "") for d in root.findall("./EventData/Data")}
        yield eid, data


def main() -> int:
    ap = argparse.ArgumentParser(description="process -> destination map from Sysmon logs")
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--requests", type=Path, help="trace/requests.jsonl, to flag captured destinations")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    procs: dict[str, dict] = {}                       # ProcessGuid or pid -> info
    conns, dns_names = [], defaultdict(set)           # ip -> names
    dns_by_image = defaultdict(set)
    counts = defaultdict(int)
    for path in args.logs:
        for eid, d in events(path.read_text(errors="replace")):
            counts[eid] += 1
            key = d.get("ProcessGuid") or d.get("ProcessId", "")
            if eid == 1:
                procs[key] = {"image": d.get("Image", ""), "cmdline": d.get("CommandLine", ""),
                              "parent": d.get("ParentImage", ""), "user": d.get("User", "")}
            elif eid == 3:
                conns.append({"time": d.get("UtcTime"), "image": d.get("Image", ""), "pid": d.get("ProcessId"),
                              "guid": key, "user": d.get("User", ""), "proto": d.get("Protocol", ""),
                              "initiated": d.get("Initiated", "").lower() == "true",
                              "dst_ip": d.get("DestinationIp", ""), "dst_port": d.get("DestinationPort", ""),
                              "dst_host": d.get("DestinationHostname", "") if d.get("DestinationHostname") not in ("-", None) else ""})
            elif eid == 22:
                name = d.get("QueryName", "")
                dns_by_image[d.get("Image", "")].add(name)
                # QueryResults: "type:  5 cname;::ffff:93.184.215.14;" -> keep the IPs
                for ip in re.findall(r"(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,}:[0-9a-fA-F]+)", d.get("QueryResults", "")):
                    dns_names[ip.replace("::ffff:", "")].add(name)

    want_ip, want_host = set(), set()
    if args.requests and args.requests.exists():
        for line in args.requests.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                if r.get("dst"):
                    want_ip.add(str(r["dst"]))
                if r.get("host"):
                    want_host.add(r["host"].split(":")[0].lower())

    by_proc = defaultdict(lambda: {"connections": defaultdict(int), "flagged": set()})
    for c in conns:
        if not c["initiated"]:
            continue                                   # inbound: not what the app sent
        names = sorted(dns_names.get(c["dst_ip"], set()) | ({c["dst_host"]} if c["dst_host"] else set()))
        label = f"{c['dst_ip']}:{c['dst_port']}" + (f" ({', '.join(names)})" if names else "")
        info = procs.get(c["guid"], {})
        p = by_proc[(c["image"], c["pid"], info.get("cmdline", ""))]
        p["connections"][label] += 1
        if c["dst_ip"] in want_ip or any(n.lower() in want_host for n in names):
            p["flagged"].add(label)

    result = []
    for (image, pid, cmd), p in sorted(by_proc.items(), key=lambda kv: (-len(kv[1]["flagged"]), kv[0][0])):
        result.append({"image": image, "pid": pid, "cmdline": cmd,
                       "connections": dict(sorted(p["connections"].items(), key=lambda kv: -kv[1])),
                       "in_capture": sorted(p["flagged"]),
                       "dns_queries": sorted(dns_by_image.get(image, set()))})
    if args.json:
        print(json.dumps({"events": dict(counts), "processes": result}, indent=2))
        return 0
    print(f"Sysmon events: {dict(sorted(counts.items()))}  (1=process, 3=network, 22=DNS)")
    if not counts.get(3):
        print("  no network connection events (3): check the Sysmon config logs NetworkConnect")
    for r in result:
        print(f"\n{r['image']}  pid {r['pid']}" + (f"\n  {r['cmdline'][:120]}" if r["cmdline"] else ""))
        for label, n in list(r["connections"].items())[:12]:
            flag = "   <- in capture" if label in r["in_capture"] else ""
            print(f"  -> {label}  x{n}{flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
