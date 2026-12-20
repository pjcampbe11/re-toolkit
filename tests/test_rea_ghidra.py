"""REA's Ghidra provider on a real compiled binary, plus tls_stacks' .eh_frame function lookup.

Skipped unless `rea doctor --provider ghidra` says Ghidra is ready (setup_re.sh installs
Ghidra 12.2 + OpenJDK 25; CI's bootstrap job runs this). The target is the C fixture
compiled at test time, so the expected answer is known exactly: the call to SSL_write
sits in send_beacon().
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import tls_stacks  # noqa: E402


def ghidra_ready() -> bool:
    if not shutil.which("rea"):
        return False
    r = subprocess.run(["rea", "doctor", "--provider", "ghidra", "--json"], capture_output=True, text=True, timeout=120)
    try:
        return bool(json.loads(r.stdout).get("healthy"))
    except ValueError:
        return False


def symbol_file_offset(binary: Path, name: str) -> int:
    """File offset of a symbol, from nm's address and readelf's PT_LOAD mapping."""
    nm = subprocess.run(["nm", "--defined-only", str(binary)], capture_output=True, text=True).stdout
    addr = int(next(l.split()[0] for l in nm.splitlines() if l.split()[-1] == name), 16)
    loads, _ = tls_stacks._object_layout(str(binary))
    for vaddr, off, size in loads:
        if vaddr <= addr < vaddr + size:
            return off + addr - vaddr
    raise AssertionError("symbol not in a PT_LOAD segment")


def call_return_offset(binary: Path, start: int) -> int:
    """File offset just after `call SSL_write@plt` inside the function at `start`."""
    dis = subprocess.run(["objdump", "-d", f"--start-address={start}", f"--stop-address={start + 400}", str(binary)],
                         capture_output=True, text=True).stdout
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*call\s+\S+ <SSL_write@plt>", line)
        if m:
            return int(m.group(1), 16) + len(m.group(2).split())
    raise AssertionError("no call to SSL_write found")


def test_eh_frame_function_start(native_bins):
    binary = native_bins["c"]
    start = symbol_file_offset(binary, "send_beacon")
    ret = call_return_offset(binary, start)
    # From a return address deep inside the function, .eh_frame gives back its start.
    assert tls_stacks.function_start(str(binary), ret, is_return_address=True) == start


@pytest.mark.skipif(not ghidra_ready(), reason="REA's Ghidra provider is not ready (scripts/setup_re.sh)")
def test_rea_ghidra_decompiles_the_function_from_its_start(native_bins, tmp_path):
    binary = tmp_path / "beacon"
    shutil.copy(native_bins["c"], binary)
    start = symbol_file_offset(binary, "send_beacon")
    r = subprocess.run(["rea", "decompile", str(binary), f"--file-offset={hex(start)}", "--provider", "ghidra", "--json"],
                       capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-2000:]
    raw = json.loads(r.stdout)["raw_result"]
    code = raw["value"]
    # The decompile succeeded and recovered the real function and the TLS call.
    assert "send_beacon" in code and "SSL_write" in code, code[:2000]
    # Ghidra may attach benign analysis notes (e.g. a terminal call to __stack_chk_fail,
    # the stack-canary check). Those are annotations, not a failure to decompile; only a
    # note that the address could not be decompiled would matter.
    for note in raw.get("limitations", []):
        assert "could not" not in note.lower() and "no ghidra function" not in note.lower(), note
