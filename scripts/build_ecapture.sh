#!/usr/bin/env bash
# scripts/build_ecapture.sh - build ecapture from source (CO-RE build) on Ubuntu/Debian.
#
# Use this when you'd rather not run a downloaded binary as root, or when the release
# doesn't match your system. It's the exact sequence this repo was tested with:
# ecapture v2.12.2 on Ubuntu 24.04, clang 18, Go 1.26 (fetched automatically through
# GOTOOLCHAIN if your Go is older).
#
# The CO-RE build ("make core") needs a kernel with BTF (/sys/kernel/btf/vmlinux),
# which every mainstream distro kernel since about 2021 has. It doesn't need kernel
# headers. The result is a single static binary at ./ecapture-src/bin/ecapture.
#
# Usage:  bash scripts/build_ecapture.sh            # builds v2.12.2
#         ECAPTURE_REF=v2.12.2 bash scripts/build_ecapture.sh
#         sudo install -m 0755 ecapture-src/bin/ecapture /usr/local/bin/ecapture

set -euo pipefail

REF="${ECAPTURE_REF:-v2.12.2}"
DIR="${ECAPTURE_DIR:-ecapture-src}"

echo "Build dependencies (installs with sudo):"
echo "  sudo apt-get install -y git make clang llvm libelf-dev libpcap-dev flex bison golang-go"
echo "  sudo apt-get install -y bpftool || sudo apt-get install -y linux-tools-common linux-tools-generic"
echo "  (bpftool is its own package on Ubuntu 26.04; on 24.04 it comes with linux-tools-common)"
# On Ubuntu 24.04 /usr/sbin/bpftool is a wrapper that wants linux-tools for the RUNNING
# kernel, which doesn't exist for WSL2's or many cloud kernels. The real binary from
# linux-tools-generic works for building (it only generates headers from BTF), so use it.
if ! bpftool version >/dev/null 2>&1; then
  real="$(find /usr/lib -maxdepth 3 -path '*linux-tools*/bpftool' 2>/dev/null | sort -V | tail -1 || true)"
  if [[ -n "$real" ]] && "$real" version >/dev/null 2>&1; then
    BPFDIR="$(mktemp -d)"; ln -s "$real" "$BPFDIR/bpftool"; export PATH="$BPFDIR:$PATH"
    echo "using $real (the bpftool wrapper doesn't match this kernel)"
  fi
fi
for tool in git make clang llc flex bison go bpftool; do
  command -v "$tool" >/dev/null || { echo "missing: $tool (see the apt line above)" >&2; exit 1; }
done
bpftool version >/dev/null 2>&1 || { echo "bpftool doesn't run: on 24.04 install linux-tools-generic" >&2; exit 1; }

if [[ ! -d "$DIR/.git" ]]; then
  # Shallow clone of one tag, with its submodules (libbpf, libpcap and friends).
  git clone --depth 1 --branch "$REF" --recurse-submodules --shallow-submodules \
    https://github.com/gojue/ecapture.git "$DIR"
fi

cd "$DIR"
# ecapture's go.mod asks for a newer Go than most distros ship; GOTOOLCHAIN lets the
# local go download exactly that version from the Go module proxy.
GOVER="$(awk '/^go /{print $2}' go.mod)"
export GOTOOLCHAIN="go${GOVER}"
make -j"$(nproc)" core

./bin/ecapture --version
echo "Built $(pwd)/bin/ecapture"
