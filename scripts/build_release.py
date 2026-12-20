#!/usr/bin/env python3
"""
build_release.py - build the release zip and its checksum file.

  dist/RE Toolkit-<version>.zip    the repo at HEAD (git archive: tracked files only,
                                       so captures, runs and caches can never slip in)
  dist/SHA256SUMS                      sha256sum -c format

Usage:  python3 scripts/build_release.py v0.1.0
The release workflow (.github/workflows/release.yml) runs this on every v* tag.
Verify a download with:  sha256sum -c SHA256SUMS
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch(r"v\d+\.\d+\.\d+([-.][0-9A-Za-z.]+)?", sys.argv[1]):
        sys.exit("usage: build_release.py vMAJOR.MINOR.PATCH")
    version = sys.argv[1]
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    name = f"RE Toolkit-{version}"
    out = dist / f"{name}.zip"
    subprocess.run(["git", "-C", str(ROOT), "archive", "--format=zip", f"--prefix={name}/",
                    "-o", str(out), "HEAD"], check=True)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (dist / "SHA256SUMS").write_text(f"{digest}  {out.name}\n")
    print(f"{out} ({out.stat().st_size // 1024} KiB)\n{digest}  {out.name}")


if __name__ == "__main__":
    main()
