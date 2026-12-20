"""trace.sh end to end, and build_report.py."""
import json
import shutil
import tarfile

from conftest import FIX, require, script


def test_trace_pcapng_on_source(tmp_path):
    require("tshark", "yara")
    out = tmp_path / "t"
    proc = script("trace.sh", "--pcap", FIX / "demo_tls_dsb.pcapng", "--app", FIX / "demo-app", "--out", out)
    for name in ("requests.jsonl", "requests.txt", "matches.json", "matches.md", "hunt.yar", "yara.txt",
                 "vt_plan.json", "report.md"):
        assert (out / name).is_file(), name
    assert "src/telemetry.js:31" in proc.stdout
    report = (out / "report.md").read_text()
    assert "**3 carry data**" in report
    assert "**`src/remote_config.js:19`**" in report
    assert "dev-0000-demo" not in report            # values never in the report
    assert not (out / "unpacked").exists()          # nothing to unpack in a plain source tree
    if shutil.which("rea"):
        assert "REA: 4 request URIs, 3 TLS server names, coverage complete" in proc.stdout
        assert "(match)" in report


def test_trace_har_on_packaged_app_and_native_binary(tmp_path, native_bins):
    """The app arrives as a tarball plus a compiled binary: trace.sh unpacks it, matches
    inside the package, and reports a byte offset for the binary."""
    require("tshark", "yara")
    app = tmp_path / "app"
    app.mkdir()
    with tarfile.open(app / "demo-app.tar.gz", "w:gz") as tf:
        tf.add(FIX / "demo-app", arcname="demo-app")
    shutil.copy(native_bins["c"], app / "beacon")
    out = tmp_path / "t"
    proc = script("trace.sh", "--pcap", FIX / "demo.har", "--app", app, "--out", out)
    assert "1 container(s) opened" in proc.stdout
    matches = json.loads((out / "matches.json").read_text())
    tops = {r["request"]: r["candidates"][0]["best_hit"]["at"] for r in matches["results"]}
    assert tops["frame 1"] == "demo-app.tar.gz.unpacked/demo-app/src/remote_config.js:19"
    assert tops["frame 2"].startswith("beacon@0x")
    assert tops["frame 3"] == "demo-app.tar.gz.unpacked/demo-app/src/crash.js:19"
    yara = (out / "yara.txt").read_text()
    assert "TLS_Lib_OpenSSL" in yara and "REToolkit_telemetry_demo_test" in yara
    plan = json.loads((out / "vt_plan.json").read_text())
    kinds = sorted(i["kind"] for i in plan["would_look_up"])
    assert kinds == ["file", "file"]   # the tarball and the binary; no source files, no .test hosts
    if shutil.which("rea"):
        assert "REA: 4 HAR records" in proc.stdout


def test_trace_with_keylog(tmp_path):
    require("tshark", "editcap")
    import subprocess
    keys, bare = tmp_path / "keys.log", tmp_path / "bare.pcapng"
    subprocess.run(["tshark", "-r", FIX / "demo_tls_dsb.pcapng", "--export-tls-session-keys", keys],
                   capture_output=True, check=True)
    subprocess.run(["editcap", "--discard-all-secrets", FIX / "demo_tls_dsb.pcapng", bare],
                   capture_output=True, check=True)
    out = tmp_path / "t"
    proc = script("trace.sh", "--pcap", bare, "--keylog", keys, "--app", FIX / "demo-app", "--out", out)
    assert "3 carry data" in proc.stdout
    assert "REA's capture summary reads embedded keys only" in proc.stdout or "skipped" in proc.stdout


def test_trace_with_relative_paths(tmp_path):
    """Relative --pcap/--app/--out, run from another folder: how the README tells people to run it."""
    import subprocess
    cases = tmp_path / "cases"
    shutil.copytree(FIX / "demo-app", cases / "demo-app")
    shutil.copy(FIX / "demo_tls_dsb.pcapng", cases / "capture.pcapng")
    proc = subprocess.run(["bash", str(FIX.parent.parent / "scripts" / "trace.sh"), "--pcap", "cases/capture.pcapng",
                           "--app", "cases/demo-app", "--out", "trace", "--no-rea"],
                          cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert (tmp_path / "trace" / "report.md").is_file()


def test_trace_rejects_bad_arguments(tmp_path):
    for args, msg in (([], "--pcap FILE is required"),
                      (["--pcap", FIX / "demo.har"], "--app DIR is required"),
                      (["--pcap", FIX / "demo.har", "--app", "/nonexistent"], "does not exist"),
                      (["--bogus"], "unknown option")):
        proc = script("trace.sh", *args, "--out", tmp_path / "x", check=False)
        assert proc.returncode != 0 and msg in proc.stderr, (args, proc.stderr)


def test_trace_outputs_are_private(tmp_path):
    out = tmp_path / "t"
    script("trace.sh", "--pcap", FIX / "demo.har", "--app", FIX / "demo-app", "--out", out, "--no-rea")
    assert (out.stat().st_mode & 0o077) == 0
    assert ((out / "requests.jsonl").stat().st_mode & 0o077) == 0


def test_build_report_without_optional_inputs(tmp_path):
    (tmp_path / "requests.jsonl").write_text(
        script("requests_from_pcap.py", FIX / "demo.har").stdout)
    md = script("build_report.py", tmp_path).stdout
    assert "# RE Toolkit trace report" in md and "REA cross-check not run" in md
    assert "No YARA hits, or YARA wasn't run." in md
