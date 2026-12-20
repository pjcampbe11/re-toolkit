"""Shared paths and helpers for the RE Toolkit tests.

The suite runs the real scripts as subprocesses (the same way a user does) against the
committed fixtures:

  fixtures/demo_tls_dsb.pcapng  TLS capture with embedded keys, ecapture's pcapng shape
                                (rebuild: bash tests/fixtures/make_fixture.sh)
  fixtures/demo.har             the same traffic, exported by mitmproxy as HAR
  fixtures/demo_session.har     a hand-written HAR 1.2 file (HTTP/2 + cookie cases)
  fixtures/demo-app/            the source code that made that traffic
  fixtures/archives/            one sample per container format + hostile samples
                                (rebuild: bash tests/fixtures/make_archives.sh)
  fixtures/formats/             asar and source maps made by the real tools
  fixtures/native/              C and Go sources compiled during the tests

Tools the suite needs are the ones the toolkit needs: tshark, yara, 7z, unsquashfs,
rpm2cpio, zstd, gcc (and go for one test). CI installs all of them; a missing tool fails
its test rather than being silently skipped, so a green run means everything ran.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
FIX = REPO / "tests" / "fixtures"
PY = sys.executable


def run(argv, check=True, **kw) -> subprocess.CompletedProcess:
    """Run a command, capture text output, and show it all if it fails."""
    proc = subprocess.run([str(a) for a in argv], capture_output=True, text=True, **kw)
    if check and proc.returncode != 0:
        raise AssertionError(f"{argv} exited {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def script(name: str, *args, check=True, **kw) -> subprocess.CompletedProcess:
    path = SCRIPTS / name
    cmd = ["bash", path] if name.endswith(".sh") else [PY, path]
    return run([*cmd, *args], check=check, **kw)


def jsonl(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def require(*tools: str) -> None:
    """Fail (not skip) when a required tool is missing: a pass must mean it ran."""
    missing = [t for t in tools if not shutil.which(t)]
    if missing:
        pytest.fail(f"required tool(s) not installed: {', '.join(missing)}")


@pytest.fixture(scope="session")
def native_bins(tmp_path_factory) -> dict[str, Path]:
    """Compile the native fixtures once per session: a C client linked against OpenSSL
    and a static Go client. Both carry the demo telemetry endpoint as strings."""
    require("cc", "go")
    out = tmp_path_factory.mktemp("native")
    run(["cc", "-O2", "-o", out / "beacon", FIX / "native" / "beacon.c", "-lssl", "-lcrypto"])
    shutil.copy(FIX / "native" / "beacon.go", out / "beacon.go")
    (out / "go.mod").write_text("module beacon\n\ngo 1.21\n")
    env = {**__import__("os").environ, "CGO_ENABLED": "0", "GOFLAGS": "-mod=mod"}
    run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", out / "beacon-go", "beacon.go"], cwd=out, env=env)
    (out / "beacon.go").unlink()
    (out / "go.mod").unlink()
    return {"c": out / "beacon", "go": out / "beacon-go"}


@pytest.fixture(scope="session")
def pcap_requests(tmp_path_factory) -> Path:
    """requests.jsonl for the committed TLS capture."""
    out = tmp_path_factory.mktemp("req") / "requests.jsonl"
    out.write_text(script("requests_from_pcap.py", FIX / "demo_tls_dsb.pcapng").stdout)
    return out
