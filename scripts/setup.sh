#!/usr/bin/env bash
# scripts/setup.sh - install the user-space pieces and wire REA + graphify into Codex.
#
# Default is a dry run: it prints every command it would run and changes nothing.
# Re-run with --yes to do it. REA's own setup then shows its plan and asks for your
# approval before it writes Codex config; this script doesn't skip that.
#
# What it installs (user space, no sudo):
#   - rea-agents@$REA_VERSION from npm (default 7.1.0, the first line with pcap tools)
#   - graphifyy from PyPI with uv (the package name has two y's; `graphify` on PyPI
#     is not this project)
#   - REA's and graphify's Codex registrations
#
# What it does NOT install (needs root or a choice you should make):
#   - ecapture: download a release and verify it, or build it from source with
#     scripts/build_ecapture.sh. See docs/setup.md.
#   - tshark, yara, a JDK: the apt line is printed for you to run.
#   - Ghidra / IDA / Hopper: see docs/reverse-engineering.md.
#   - Codex itself: npm i -g @openai/codex, then sign in.
#
# Usage:  bash scripts/setup.sh          # dry run
#         bash scripts/setup.sh --yes    # do it
#         REA_VERSION=7.1.0 bash scripts/setup.sh --yes

set -euo pipefail

REA_VERSION="${REA_VERSION:-7.1.0}"
APPLY=0
[[ "${1:-}" == "--yes" ]] && APPLY=1

run() {
  # Print the command; run it only with --yes.
  printf '  $ %s\n' "$*"
  if [[ $APPLY -eq 1 ]]; then "$@"; fi
}

have() { command -v "$1" >/dev/null 2>&1; }

[[ "$(uname -s)" == "Linux" ]] || { echo "Linux only." >&2; exit 1; }
[[ $APPLY -eq 1 ]] && echo "Applying." || echo "Dry run. Nothing will change. Re-run with --yes to apply."

echo; echo "1. System packages (run these yourself; they need sudo)"
# Package names are the same on Ubuntu 24.04 and 26.04. "7zip" provides the 7z
# command on both (p7zip-full is gone or transitional on 26.04).
missing=()
have tshark || missing+=(tshark)
have yara || have yr || missing+=(yara)
have prlimit || missing+=(util-linux)
have 7z || missing+=(7zip)
have unsquashfs || missing+=(squashfs-tools)
have rpm2cpio || missing+=(rpm2cpio)
have zstd || missing+=(zstd)
if [[ ${#missing[@]} -gt 0 ]]; then
  # The debconf line answers tshark's "allow non-root capture?" prompt with No, so
  # apt doesn't stop to ask. Analysis only reads files; it never needs to capture.
  echo "  echo 'wireshark-common wireshark-common/install-setuid boolean false' | sudo debconf-set-selections"
  echo "  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ${missing[*]}"
else
  echo "  tshark, yara, prlimit and the archive extractors are already present."
fi

echo; echo "2. REA $REA_VERSION (reverse engineering + pcap + YARA tools for the agent)"
have npm || { echo "  npm missing: install Node.js 22.19+, 24.11+ or 26+ first" >&2; exit 1; }
run npm install --global "rea-agents@$REA_VERSION"
echo "  Preview what REA will change in Codex's config, then apply it (REA asks first):"
run rea setup --client codex --dry-run
run rea setup --client codex

echo; echo "3. graphify (source code -> knowledge graph the agent can query)"
if ! have uv; then
  echo "  uv missing. Install it from https://docs.astral.sh/uv/ or use: pipx install graphifyy"
else
  run uv tool install graphifyy
fi
run graphify install --platform codex
echo "  In Codex, graphify runs as \$graphify (Codex uses \$ for skills, not /)."

echo; echo "4. Check"
run bash "$(dirname "$0")/doctor.sh"

echo
[[ $APPLY -eq 1 ]] || echo "Dry run finished. Re-run with --yes to apply."
