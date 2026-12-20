"""Shell scripts: capture.sh (with a stub ecapture), doctor.sh, setup.sh, shellcheck."""
import json
import os
import subprocess
from pathlib import Path

from conftest import REPO, require, run, script


def test_shellcheck_clean():
    require("shellcheck")
    files = sorted(map(str, (REPO / "scripts").glob("*.sh"))) + sorted(map(str, (REPO / "tests" / "fixtures").glob("*.sh")))
    files += sorted(map(str, (REPO / "demos").glob("*.sh")))
    run(["shellcheck", *files])


def test_capture_dry_run_builds_the_right_command():
    out = script("capture.sh", "--dry-run", "--pid", "42", "-i", "eth0", "--libssl", "/opt/app/libssl.so.3",
                 "--filter", "tcp port 443").stdout
    assert "ecapture tls -m pcapng -w captures/" in out
    assert "--libssl /opt/app/libssl.so.3 -i eth0 --pid 42 tcp\\ port\\ 443" in out
    go = script("capture.sh", "--dry-run", "--gotls", "/usr/local/bin/app").stdout
    assert "ecapture gotls --elfpath /usr/local/bin/app -m pcapng -w" in go


def test_capture_rejects_injection_and_conflicts():
    for args, msg in ((["--pid", "1;id"], "must be numbers"), (["--duration", "$(id)"], "must be numbers"),
                      (["--libssl", "/a", "--gotls", "/b"], "only one of"), (["--nope"], "unknown option")):
        proc = script("capture.sh", "--dry-run", *args, check=False)
        assert proc.returncode != 0 and msg in proc.stderr, args


def test_capture_end_to_end_with_a_stub_ecapture(tmp_path):
    """The real capture needs root + eBPF (CI's capture job does that). Here a stub stands
    in for ecapture: it writes the pcapng it's told to, so the wrapper's folder handling,
    permissions and manifest are tested anywhere."""
    if os.geteuid() != 0:
        import pytest
        pytest.skip("wrapper requires root; covered by the CI capture job")
    stub = tmp_path / "ecapture"
    stub.write_text("#!/bin/bash\n"
                    "if [[ $1 == --version ]]; then echo 'eCapture version: stub'; exit 0; fi\n"
                    "while [[ $# -gt 0 ]]; do if [[ $1 == -w ]]; then cp \"$FIXTURE\" \"$2\"; fi; shift; done\n")
    stub.chmod(0o755)
    env = {**os.environ, "ECAPTURE": str(stub), "FIXTURE": str(REPO / "tests/fixtures/demo_tls_dsb.pcapng")}
    proc = script("capture.sh", "--out", tmp_path / "caps", "--pid", "7", env=env)
    folder = next((tmp_path / "caps").iterdir())
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["pcapng_bytes"] == (REPO / "tests/fixtures/demo_tls_dsb.pcapng").stat().st_size
    assert len(manifest["pcapng_sha256"]) == 64 and "--pid" in manifest["command"]
    assert (folder.stat().st_mode & 0o077) == 0
    assert "trace.sh --pcap" in proc.stdout


def test_doctor_runs_and_reports():
    proc = script("doctor.sh", check=False)
    assert proc.returncode in (0, 1)
    for section in ("Host", "Decode and parse", "Agent tooling", "Reverse engineering and intel"):
        assert section in proc.stdout
    assert "PASS  tshark" in proc.stdout
    analysis = script("doctor.sh", "--analysis", check=False).stdout
    assert "Capture (ecapture, eBPF)" not in analysis


def test_doctor_version_compare():
    body = (REPO / "scripts" / "doctor.sh").read_text()
    fn = body[body.index("version_ge() {"):body.index("\n}\n", body.index("version_ge() {")) + 3]
    cases = [("4.2.2", "4.0.0", 0), ("3.9.0", "4.0.0", 1), ("22.23.5", "22.19.0", 0), ("22.9.0", "22.19.0", 1),
             ("7.1.0", "7.0.0", 0), ("6.3.0", "7.0.0", 1), ("0.179.0", "0.177.1", 0), ("5.5", "5.11", 1),
             ("3.11.5", "3.11.5", 0), ("10", "9.9.9", 0)]
    for a, b, want in cases:
        got = subprocess.run(["bash", "-c", f"{fn}\nversion_ge {a} {b}"]).returncode
        assert got == want, (a, b)


def test_setup_dry_run_changes_nothing(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path)}
    proc = script("setup.sh", env=env)
    assert "Dry run" in proc.stdout and "npm install --global rea-agents@7.1.0" in proc.stdout
    # graphify is handled whether or not uv is installed (uv path vs the pipx fallback);
    # both mention the graphifyy package, and the Codex skill note always prints.
    assert "graphifyy" in proc.stdout and "$graphify" in proc.stdout
    assert list(Path(tmp_path).iterdir()) == []


def test_every_script_has_help_or_usage():
    for name in ("requests_from_pcap.py", "match_source.py", "yara_from_requests.py", "vt_enrich.py", "unpack.py"):
        assert script(name, "--help").stdout.startswith("usage:")
    assert "Usage" in script("trace.sh", "--help").stdout
    assert "Usage" in script("capture.sh", "--help").stdout


def test_capture_interface_and_module_checks():
    # -i any is a usage error (ecapture can't attach to "any"), fatal even in a dry run.
    proc = script("capture.sh", "--dry-run", "-i", "any", check=False)
    assert proc.returncode == 1 and "-i any captures nothing" in proc.stderr
    # A missing interface is an environment condition: a dry run warns but still prints
    # the command (you may be generating it to run on another host); a real run rejects it.
    proc = script("capture.sh", "--dry-run", "-i", "nosuchif0", check=False)
    assert proc.returncode == 0 and "no such interface" in proc.stderr and "would run" in proc.stdout
    out = script("capture.sh", "--dry-run", "--gnutls").stdout
    assert "ecapture gnutls -m pcapng -w" in out
    lib = REPO / "README.md"       # any existing file stands in for a bundled libgnutls
    out = script("capture.sh", "--dry-run", "--gnutls", lib, "--pid", "9").stdout
    assert f"--gnutls {lib}" in out and "--pid 9" in out
    proc = script("capture.sh", "--dry-run", "--gnutls", "--gotls", "/b", check=False)
    assert proc.returncode == 1 and "only one of" in proc.stderr


def test_capture_empty_is_an_error(tmp_path):
    if os.geteuid() != 0:
        import pytest
        pytest.skip("wrapper requires root")
    stub = tmp_path / "ecapture"
    stub.write_text("#!/bin/bash\n[[ $1 == --version ]] && { echo stub; exit 0; }\n"
                    "while [[ $# -gt 0 ]]; do [[ $1 == -w ]] && : > \"$2\"; shift; done\n")
    stub.chmod(0o755)
    proc = script("capture.sh", "--out", tmp_path / "caps", env={**os.environ, "ECAPTURE": str(stub)}, check=False)
    assert proc.returncode == 3 and "nothing was captured" in proc.stderr
    folder = next((tmp_path / "caps").iterdir())
    assert json.loads((folder / "manifest.json").read_text())["pcapng_bytes"] == 0


def test_setup_re_and_bootstrap_dry_runs(tmp_path):
    # A throwaway prefix so an existing install doesn't turn steps into "already in".
    env = {**os.environ, "RE_PREFIX": str(tmp_path / "re"), "RE_BIN": str(tmp_path / "bin"),
           "RE_PROFILE": str(tmp_path / "profile.sh"), "RE_PIPX_HOME": str(tmp_path / "pipx")}
    out = script("setup_re.sh", env=env).stdout
    assert "Dry run" in out and "openjdk-25-jdk-headless" in out
    for sha in ("2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67",   # Ghidra 12.2
                "96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca"):  # capa 10.0.0
        assert sha in out
    assert "volatility3==2.28.2" in out and "dwarf2json@v0.9.0" in out
    assert not (tmp_path / "re").exists() and not (tmp_path / "profile.sh").exists()   # dry run wrote nothing
    # --yes refuses without root. Never run --yes here: it would really install.
    if os.geteuid() == 0:
        proc = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "bash",
                               str(REPO / "scripts" / "setup_re.sh"), "--yes"], capture_output=True, text=True)
    else:
        proc = script("setup_re.sh", "--yes", check=False)
    assert proc.returncode == 1 and "needs root" in proc.stderr
    out = script("bootstrap.sh").stdout
    assert "Dry run" in out and "== 1. system packages" in out and "== 2. Node.js 24" in out
    assert "environment:" in out and "profile:" in out


def test_tls_stacks_argument_checks(tmp_path):
    for args, msg in (([], "--out DIR is required"), (["--out", str(tmp_path)], "give --pid"),
                      (["--out", str(tmp_path), "--pid", "999999999"], "no such process"),
                      (["--out", str(tmp_path), "--pid", "1", "--count", "x"], "take numbers")):
        proc = script("tls_stacks.sh", *args, check=False)
        assert proc.returncode == 2 and msg in proc.stderr, (args, proc.stderr)


def test_doctor_re_section():
    out = script("doctor.sh", "--analysis", "--re", check=False).stdout
    assert "RE workbench" in out and "gdb" in out and "volatility3" in out
    proc = script("doctor.sh", "--bogus", check=False)
    assert proc.returncode == 2
