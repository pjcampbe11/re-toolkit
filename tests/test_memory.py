"""memory.sh / mem_hunt.py / vol_net.py.

The live tests start a real process holding a request in memory, then scan it with
YARA, dump it with gcore and find the captured strings in the core by address and
region. They need ptrace rights over a sibling process: root, or kernel.yama.ptrace_scope=0.
vol_net.py is tested on Volatility 3 JSON in the renderer's real shape (rows with
__children); the real-image run is in docs/memory.md's "What was tested".
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def can_ptrace_siblings() -> bool:
    if os.geteuid() == 0:
        return True
    try:
        return Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip() == "0"
    except OSError:
        return True


needs_ptrace = pytest.mark.skipif(not (can_ptrace_siblings() and shutil.which("gdb")),
                                  reason="needs gdb and ptrace rights over another process (root)")

HOLDER = r"""
import time
req = bytearray(b'POST /v1/collect HTTP/1.1\r\nHost: telemetry.demo.test\r\nx-sdk-version: 4\r\n\r\n{"device_id":"d1","install_id":"i1"}')
wide = 'telemetry.demo.test'.encode('utf-16le') * 2
print('ready', flush=True)
time.sleep(120)
"""


@pytest.fixture()
def holder():
    p = subprocess.Popen([sys.executable, "-c", HOLDER], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    yield p
    p.kill()
    p.wait()


@pytest.fixture()
def trace(tmp_path, pcap_requests):
    d = tmp_path / "trace"
    d.mkdir()
    shutil.copy(pcap_requests, d / "requests.jsonl")
    subprocess.run([sys.executable, str(SCRIPTS / "yara_from_requests.py"), str(d / "requests.jsonl")],
                   stdout=(d / "hunt.yar").open("w"), check=True)
    return d


@needs_ptrace
def test_scan_dump_hunt(tmp_path, holder, trace):
    if shutil.which("yara") or shutil.which("yr"):
        r = subprocess.run(["bash", str(SCRIPTS / "memory.sh"), "scan", "--pid", str(holder.pid), "--trace", str(trace)],
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stderr
        assert "REToolkit_telemetry_demo_test" in r.stdout
        assert "device_id" not in r.stdout and "d1" not in r.stdout      # no matched values printed
    out = tmp_path / "mem"
    r = subprocess.run(["bash", str(SCRIPTS / "memory.sh"), "dump", "--pid", str(holder.pid), "--out", str(out)],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    core = out / f"core.{holder.pid}"
    assert core.exists() and oct(core.stat().st_mode & 0o777) == "0o600"
    assert holder.poll() is None                     # still running after the dump
    r = subprocess.run([sys.executable, str(SCRIPTS / "mem_hunt.py"), str(core), "--requests", str(trace / "requests.jsonl"), "--json"],
                       capture_output=True, text=True, timeout=300)
    doc = json.loads(r.stdout)
    assert doc["core"] and doc["mappings"] > 5
    by = {x["needle"]: x for x in doc["results"]}
    host = by["telemetry.demo.test"]
    assert host["count"] >= 2 and "anonymous" in host["regions"]
    assert {s["encoding"] for s in host["samples"]} >= {"ascii"}
    assert any(s["encoding"] == "utf16" for x in doc["results"] for s in x["samples"])
    assert by['"device_id"']["count"] >= 1 and by["x-sdk-version"]["count"] >= 1
    sample = host["samples"][0]
    assert sample["vaddr"].startswith("0x") and "context" not in sample   # no context without --preview


def test_mem_hunt_raw_dump_and_preview(tmp_path):
    raw = tmp_path / "dump.raw"
    raw.write_bytes(b"\x00" * 100 + b"GET /v1/collect?k=v HTTP/1.1\r\nHost: api.example.test" + b"\x00" * 100)
    r = subprocess.run([sys.executable, str(SCRIPTS / "mem_hunt.py"), str(raw), "--needle", "api.example.test",
                        "--needle", "/v1/collect", "--preview", "8", "--json"], capture_output=True, text=True)
    doc = json.loads(r.stdout)
    assert not doc["core"]
    by = {x["needle"]: x for x in doc["results"]}
    assert by["api.example.test"]["count"] == 1 and by["api.example.test"]["samples"][0]["region"] == "raw"
    assert "context" in by["/v1/collect"]["samples"][0]
    r = subprocess.run([sys.executable, str(SCRIPTS / "mem_hunt.py"), str(raw)], capture_output=True, text=True)
    assert r.returncode == 2


def test_vol_net_flattens_and_flags(tmp_path):
    vol = tmp_path / "vol"
    vol.mkdir()
    (vol / "linux.pslist.json").write_text(json.dumps([
        {"PID": 1, "COMM": "systemd", "__children": [{"PID": 900, "COMM": "openssl", "__children": []}]}]))
    (vol / "linux.psaux.json").write_text(json.dumps([{"PID": 900, "ARGS": "openssl s_client -connect example.com:443", "__children": []}]))
    (vol / "linux.sockstat.json").write_text(json.dumps([
        {"NetNS": 1, "Process Name": "openssl", "PID": 900, "TID": 900, "FD": 3, "Family": "AF_INET", "Type": "STREAM",
         "Proto": "TCP", "Source Addr": "10.0.2.15", "Source Port": 40000, "Destination Addr": "93.184.215.14",
         "Destination Port": 443, "State": "ESTABLISHED", "__children": []},
        {"Process Name": "systemd", "PID": 1, "Family": "AF_UNIX", "Destination Addr": "/run/x", "__children": []},
        {"Process Name": "sshd", "PID": 2, "Family": "AF_INET", "Source Addr": "0.0.0.0", "Source Port": 22,
         "Destination Addr": "0.0.0.0", "Destination Port": 0, "State": "LISTEN", "__children": []}]))
    req = tmp_path / "requests.jsonl"
    req.write_text(json.dumps({"dst": "93.184.215.14", "host": "example.com"}) + "\n")
    r = subprocess.run([sys.executable, str(SCRIPTS / "vol_net.py"), str(vol), "--requests", str(req)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    conns = json.loads((vol / "connections.json").read_text())
    assert len(conns) == 1
    c = conns[0]
    assert c["process"] == "openssl" and c["in_capture"] and "s_client" in c["cmdline"] and c["remote_port"] == 443
