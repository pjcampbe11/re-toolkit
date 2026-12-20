"""unpack.py: every supported container opens, nested ones recurse, hostile ones don't
escape, and nothing is executed."""
import json
import os
from pathlib import Path

import pytest

from conftest import FIX, require, script

ARCH = FIX / "archives"
MARKER = b"beacon.archive.test"

# sample -> where the marker file ends up (relative to the output folder)
EXPECTED = {
    "plain.zip": "plain.zip.unpacked/app/lib/payload.js",
    "renamed.bin": "renamed.bin.unpacked/app/lib/payload.js",          # zip, detected by magic
    "sample.apk": "sample.apk.unpacked/lib/inner.jar.unpacked/com/example/payload.js",
    "sample.crx": "sample.crx.unpacked/app/lib/payload.js",
    "sample.tar": "sample.tar.unpacked/app/lib/payload.js",
    "sample.tar.gz": "sample.tar.gz.unpacked/app/lib/payload.js",
    "sample.tar.bz2": "sample.tar.bz2.unpacked/app/lib/payload.js",
    "sample.tar.xz": "sample.tar.xz.unpacked/app/lib/payload.js",
    "sample.tar.zst": "sample.tar.zst.unpacked/app/lib/payload.js",
    "payload.js.gz": "payload.js.gz.unpacked/payload.js",
    "payload.js.bz2": "payload.js.bz2.unpacked/payload.js",
    "payload.js.xz": "payload.js.xz.unpacked/payload.js",
    "sample.deb": "sample.deb.unpacked/data.tar.xz.unpacked/opt/sample/payload.js",
    "sample.cpio": "sample.cpio.unpacked/app/lib/payload.js",
    "sample.rpm": "sample.rpm.unpacked/opt/sample/payload.js",
    "sample.asar": "sample.asar.unpacked/lib/payload.js",
    "sample.squashfs": "sample.squashfs.unpacked/lib/payload.js",
    "sample.AppImage": "sample.AppImage.unpacked/lib/payload.js",
    "sample.7z": "sample.7z.unpacked/app/lib/payload.js",
    "sample.fat": "sample.fat.unpacked/sample.fat.arm64",
}


@pytest.fixture(scope="module")
def unpacked(tmp_path_factory):
    require("7z", "unsquashfs", "rpm2cpio", "zstd")
    out = tmp_path_factory.mktemp("unpack") / "out"
    proc = script("unpack.py", ARCH, "--out", out)
    return out, proc.stdout


@pytest.mark.parametrize("sample", sorted(EXPECTED))
def test_format_opens_and_marker_comes_out(unpacked, sample):
    out, _ = unpacked
    target = out / EXPECTED[sample]
    assert target.is_file(), f"{sample}: {target} missing"
    assert MARKER in target.read_bytes()


def test_fat_binary_split_into_both_architectures(unpacked):
    out, _ = unpacked
    for arch in ("arm64", "x86_64"):
        data = (out / f"sample.fat.unpacked/sample.fat.{arch}").read_bytes()
        assert data.startswith(b"\xcf\xfa\xed\xfe") and MARKER in data


def test_hostile_archives_are_refused(unpacked):
    out, _ = unpacked
    manifest = json.loads((out / "unpack-manifest.json").read_text())
    reasons = {s["entry"]: s["reason"] for s in manifest["skipped"]}
    assert reasons["hostile/traversal.zip.unpacked/../../escaped.txt"] == "path traversal refused"
    assert reasons["hostile/traversal.zip.unpacked//abs/escaped.txt"] == "path traversal refused"
    assert reasons["hostile/symlink.tar.unpacked/evil-link"] == "link not recreated"
    assert "possible bomb" in reasons["hostile/bomb.zip.unpacked/zeros.bin"]
    # Nothing outside the output folder, and the safe sibling entries still came out.
    assert not (out.parent / "escaped.txt").exists()
    assert not Path("/abs/escaped.txt").exists()
    assert (out / "hostile/traversal.zip.unpacked/ok/inside.txt").read_text() == "fine"
    assert not any(p.is_symlink() for p in out.rglob("*"))
    assert not (out / "hostile/bomb.zip.unpacked/zeros.bin").exists()


def test_manifest_lists_every_container(unpacked):
    out, _ = unpacked
    manifest = json.loads((out / "unpack-manifest.json").read_text())
    opened = {o["container"] for o in manifest["opened"]}
    for sample in EXPECTED:
        assert sample in opened, sample
    assert all(len(o["sha256"]) == 64 for o in manifest["opened"])


def test_extracted_files_are_never_executable(unpacked):
    """unpack.py writes plain data files: no execute bit, even for ELF/AppImage/scripts
    that had one inside the archive. The AppImage's runtime is never run either: its
    squashfs is read at an offset."""
    out, _ = unpacked
    for p in out.rglob("*"):
        if p.is_file():
            assert not (p.stat().st_mode & 0o111), f"{p} is executable"


def test_relative_output_folder(tmp_path):
    """--out given as a relative path (how people type it, and how trace.sh passes it)."""
    import subprocess, sys  # noqa: E401
    proc = subprocess.run([sys.executable, str(Path(__file__).parent.parent / "scripts" / "unpack.py"),
                           str(ARCH / "sample.apk"), "--out", "rel-out"], cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "rel-out/sample.apk.unpacked/lib/inner.jar.unpacked/com/example/payload.js").is_file()


def test_refuses_non_empty_output(tmp_path):
    (tmp_path / "x").write_text("old")
    proc = script("unpack.py", ARCH / "plain.zip", "--out", tmp_path, check=False)
    assert proc.returncode != 0 and "not empty" in proc.stderr


def test_depth_limit(tmp_path):
    proc = script("unpack.py", ARCH / "sample.apk", "--out", tmp_path / "o", "--max-depth", "1")
    assert "nesting deeper than 1" in proc.stdout


def test_missing_external_tool_is_reported_not_fatal(tmp_path):
    """With PATH stripped of 7z, the .7z sample is skipped with a reason; the rest works."""
    env = {**os.environ, "PATH": "/usr/bin/nonexistent"}
    import subprocess, sys  # noqa: E401
    proc = subprocess.run([sys.executable, str(Path(__file__).parent.parent / "scripts" / "unpack.py"),
                           str(ARCH / "sample.7z"), str(ARCH / "plain.zip"), "--out", str(tmp_path / "o")],
                          capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    assert "needs 7-Zip" in proc.stdout
    assert (tmp_path / "o/plain.zip.unpacked/app/lib/payload.js").is_file()
