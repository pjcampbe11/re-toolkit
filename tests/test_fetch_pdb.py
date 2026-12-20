"""fetch_pdb.py: PE CodeView parsing, symbol-store keys, PDB identity checks, downloads.

The PE and PDB files here are built byte by byte to the published layouts (PE/COFF
debug directory + RSDS record; MSF 7.0 container + PDB info stream), so every field the
script reads is under the test's control. A fake symbol server stands in for msdl.
"""
from __future__ import annotations

import http.server
import json
import struct
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fetch_pdb.py"
sys.path.insert(0, str(ROOT / "scripts"))
import fetch_pdb  # noqa: E402

from pe_builder import GUID, build_pdb, build_pe  # noqa: E402


KEY = GUID.hex.upper() + "1"


def test_codeview_pe32plus(tmp_path):
    pe = tmp_path / "app.dll"
    pe.write_bytes(build_pe(r"C:\build\out\app.pdb"))
    cv = fetch_pdb.read_codeview(pe)
    assert cv.pdb_name == "app.pdb" and cv.pdb_path == r"C:\build\out\app.pdb"
    assert cv.key == KEY and cv.age == 1 and cv.machine == "amd64"
    assert cv.url("https://s/x/") == f"https://s/x/app.pdb/{KEY}/app.pdb"


def test_codeview_pe32_and_hex_age(tmp_path):
    pe = tmp_path / "old.exe"
    pe.write_bytes(build_pe("old.pdb", age=0x1A, pe32plus=False))
    cv = fetch_pdb.read_codeview(pe)
    assert cv.machine == "i386" and cv.key == GUID.hex.upper() + "1A"


def test_unsafe_pdb_name_refused(tmp_path):
    pe = tmp_path / "evil.dll"
    pe.write_bytes(build_pe("..\x01weird"))
    with pytest.raises(ValueError):
        fetch_pdb.read_codeview(pe)


def test_not_pe(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"\x7fELF" + b"\0" * 100)
    with pytest.raises(fetch_pdb.NotPE):
        fetch_pdb.read_codeview(f)


def test_pdb_identity(tmp_path):
    p = tmp_path / "a.pdb"
    p.write_bytes(build_pdb(age=7))
    assert fetch_pdb.pdb_identity(p) == {"guid": str(GUID).upper(), "pdb_age": 7, "dbi_age": None}
    p.write_bytes(build_pdb(age=3, dbi_age=1))
    assert fetch_pdb.pdb_identity(p) == {"guid": str(GUID).upper(), "pdb_age": 3, "dbi_age": 1}
    p.write_bytes(b"not a pdb" * 100)
    assert fetch_pdb.pdb_identity(p) is None


def test_age_rule_follows_the_dbi_stream(tmp_path):
    """Public Microsoft PDBs: PDB-stream age bumped by pdbcopy, DBI age = the PE's."""
    pe = tmp_path / "k.dll"
    pe.write_bytes(build_pe("k.pdb", age=1))
    cv = fetch_pdb.read_codeview(pe)
    p = tmp_path / "k.pdb"
    p.write_bytes(build_pdb(age=2, dbi_age=1))
    assert fetch_pdb.matches(fetch_pdb.pdb_identity(p), cv)
    p.write_bytes(build_pdb(age=1, dbi_age=2))
    assert not fetch_pdb.matches(fetch_pdb.pdb_identity(p), cv)
    p.write_bytes(build_pdb(guid=uuid.uuid4(), age=1, dbi_age=1))
    assert not fetch_pdb.matches(fetch_pdb.pdb_identity(p), cv)


def test_symbol_path_parsing():
    assert fetch_pdb.parse_symbol_path(r"srv*/tmp/c*https://msdl.microsoft.com/download/symbols") == (
        Path("/tmp/c"), "https://msdl.microsoft.com/download/symbols")
    with pytest.raises(ValueError):
        fetch_pdb.parse_symbol_path("/just/a/folder")


class _Server(http.server.BaseHTTPRequestHandler):
    files: dict[str, bytes] = {}
    hits: list[str] = []

    def do_GET(self):  # noqa: N802 (http.server API)
        type(self).hits.append(self.path)
        body = self.files.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    _Server.files, _Server.hits = {}, []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def run(*args, env_path=None):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, timeout=60)


def test_download_verify_then_cache(tmp_path, server):
    pe = tmp_path / "app.dll"
    pe.write_bytes(build_pe("app.pdb"))
    _Server.files[f"/sym/app.pdb/{KEY}/app.pdb"] = build_pdb(age=2, dbi_age=1)
    sp = f"srv*{tmp_path / 'cache'}*http://127.0.0.1:{server.server_port}/sym"
    r = run(pe, "--symbol-path", sp, "--allow-http", "--json")
    assert r.returncode == 0, r.stderr
    row = json.loads(r.stdout)
    assert row["status"] == "downloaded"
    assert Path(row["pdb"]) == tmp_path / "cache" / "app.pdb" / KEY / "app.pdb"
    # Second run: served from the cache, no request made.
    _Server.hits.clear()
    r = run(pe, "--symbol-path", sp, "--allow-http", "--json")
    assert json.loads(r.stdout)["status"] == "cached" and not _Server.hits


def test_mismatched_pdb_is_rejected_and_deleted(tmp_path, server):
    pe = tmp_path / "app.dll"
    pe.write_bytes(build_pe("app.pdb"))
    _Server.files[f"/sym/app.pdb/{KEY}/app.pdb"] = build_pdb(age=2, dbi_age=2)     # wrong DBI age
    sp = f"srv*{tmp_path / 'cache'}*http://127.0.0.1:{server.server_port}/sym"
    row = json.loads(run(pe, "--symbol-path", sp, "--allow-http", "--json").stdout)
    assert row["status"].startswith("rejected")
    assert not (tmp_path / "cache" / "app.pdb" / KEY / "app.pdb").exists()


def test_not_on_server_and_folder_walk(tmp_path, server):
    d = tmp_path / "unpacked"
    d.mkdir()
    (d / "a.dll").write_bytes(build_pe("a.pdb"))
    (d / "notes.txt").write_text("not a PE")
    sp = f"srv*{tmp_path / 'cache'}*http://127.0.0.1:{server.server_port}/sym"
    r = run(d, "--symbol-path", sp, "--allow-http", "--json")
    rows = [json.loads(x) for x in r.stdout.splitlines()]
    assert len(rows) == 1 and rows[0]["status"] == "not on server (HTTP 404)"


def test_https_required_and_dry_run(tmp_path):
    pe = tmp_path / "app.dll"
    pe.write_bytes(build_pe("app.pdb"))
    r = run(pe, "--symbol-path", "srv*/tmp/x*http://example.invalid/sym")
    assert r.returncode == 2 and "https" in r.stderr
    r = run(pe, "--symbol-path", f"srv*{tmp_path}*https://msdl.microsoft.com/download/symbols", "--dry-run")
    assert r.returncode == 0 and f"app.pdb/{KEY}/app.pdb" in r.stdout and "dry-run" in r.stdout


def test_info_on_pe_without_record(tmp_path):
    pe = tmp_path / "plain.exe"
    data = bytearray(build_pe("x.pdb"))
    struct.pack_into("<II", data, 0x58 + 112 + 6 * 8, 0, 0)               # drop the debug dir
    pe.write_bytes(bytes(data))
    r = run(pe, "--info")
    assert r.returncode == 0 and "no RSDS record" in r.stdout
