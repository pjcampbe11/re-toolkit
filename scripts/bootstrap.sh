#!/usr/bin/env bash
# scripts/bootstrap.sh - build the whole kit on a fresh Ubuntu machine in one command.
#
# Works the same on a laptop or server, in WSL2, on a cloud VM (EC2, GCP, Azure, or
# anything running an official Ubuntu cloud image; deploy/cloud-init.yaml calls this
# for you) and in a container (analysis profile only: no kernel access for capture).
#
# Supported: Ubuntu 26.04 LTS and 24.04 LTS, x86_64 (arm64: everything but the pinned
# capa/FLOSS/Ghidra-native builds). Anything else stops with a message rather than
# half-installing.
#
# Profiles:
#   full      (default) capture + trace pipeline + reverse-engineering workbench + memory
#   capture   capture + trace pipeline only (ecapture, tshark, REA, graphify, YARA)
#   analysis  everything that works on files, no capture (containers, offline review boxes)
#
# What it does, in order (each step skips itself if already done):
#   1. apt packages for the pipeline (and ecapture's build tools unless analysis)
#   2. Node.js 24 LTS from nodejs.org, checksum verified (REA needs >= 24.22.1)
#   3. REA (npm rea-agents, pinned) and graphify (PyPI graphifyy) system-wide
#   4. ecapture, built from source at a pinned tag (scripts/build_ecapture.sh)
#   5. the RE workbench + Volatility 3 (scripts/setup_re.sh), unless capture profile
#   6. scripts/doctor.sh to show what's ready
# Codex wiring (rea setup / graphify install) is per user: it's printed at the end for
# you to run as yourself, not as root.
#
# Usage:
#   sudo bash scripts/bootstrap.sh                     # dry run: shows the plan
#   sudo bash scripts/bootstrap.sh --yes               # full profile
#   sudo bash scripts/bootstrap.sh --yes --profile analysis
# Log: /var/log/re-toolkit-bootstrap.log

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
PROFILE=full APPLY=0
NODE_MAJOR=24
REA_VERSION="${REA_VERSION:-7.1.0}"
GRAPHIFY_VERSION="${GRAPHIFY_VERSION:-0.9.131}"
ECAPTURE_REF="${ECAPTURE_REF:-v2.12.2}"
LOG=/var/log/re-toolkit-bootstrap.log

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes) APPLY=1 ;;
    --profile) PROFILE="${2:?full, capture or analysis}"; shift ;;
    -h|--help) sed -n '2,33p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
[[ "$PROFILE" =~ ^(full|capture|analysis)$ ]] || { echo "--profile is full, capture or analysis" >&2; exit 2; }

# ---- where are we? ---------------------------------------------------------------------
# shellcheck source=/dev/null
. /etc/os-release
ARCH="$(uname -m)"
ENV=local
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then ENV=wsl2
elif [[ -f /.dockerenv || -f /run/.containerenv ]] || { command -v systemd-detect-virt >/dev/null && systemd-detect-virt -cq; }; then ENV=container
elif [[ -d /var/lib/cloud/instance ]] || grep -qiE 'amazon|google|microsoft corporation|digitalocean|hetzner|oracle|linode|vultr|openstack' /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; then ENV=cloud
fi
echo "RE Toolkit bootstrap: ${PRETTY_NAME:-unknown} on $ARCH, environment: $ENV, profile: $PROFILE"
if [[ "${ID:-}" != ubuntu || ! "${VERSION_ID:-}" =~ ^(24\.04|26\.04)$ ]]; then
  echo "Supported: Ubuntu 24.04 or 26.04. This is ${PRETTY_NAME:-unknown}: stopping before changing anything." >&2
  exit 1
fi
[[ "$ARCH" == x86_64 || "$ARCH" == aarch64 ]] || { echo "x86_64 or aarch64 only" >&2; exit 1; }
if [[ "$ENV" == container && "$PROFILE" != analysis ]]; then
  echo "In a container there is no kernel access for eBPF capture: using --profile analysis." >&2
  PROFILE=analysis
fi
if [[ $APPLY -eq 1 ]]; then
  [[ $EUID -eq 0 ]] || { echo "--yes needs root: sudo bash $0 --yes" >&2; exit 1; }
  exec > >(tee -a "$LOG") 2>&1
  echo "=== $(date -u +%FT%TZ) bootstrap --profile $PROFILE ($ENV)"
else
  echo "Dry run: nothing will change. Re-run with --yes to apply."
fi

step() { echo; echo "== $*"; }
run() { printf '  $ %s\n' "$*"; if [[ $APPLY -eq 1 ]]; then "$@"; fi; }
version_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }

# ---- 1. apt ----------------------------------------------------------------------------
step "1. system packages"
PKGS=(ca-certificates curl git python3 python3-yaml pipx tshark tcpdump yara util-linux 7zip
      squashfs-tools rpm2cpio zstd xz-utils unzip file jq gcc gdb)
if [[ "$PROFILE" != analysis ]]; then
  # ecapture's CO-RE build. bpftool is its own package on 26.04; see step 4 for 24.04.
  PKGS+=(make clang llvm libelf-dev libpcap-dev flex bison golang-go)
  [[ "$VERSION_ID" == 26.04 ]] && PKGS+=(bpftool) || PKGS+=(linux-tools-common linux-tools-generic)
fi
# Answer tshark's "allow non-root capture?" question with No; analysis never needs it.
run bash -c "echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections"
run apt-get update -qq
run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"

# ---- 2. Node.js ------------------------------------------------------------------------
step "2. Node.js $NODE_MAJOR LTS (nodejs.org, SHA-256 checked)"
NODE_OK=0
if command -v node >/dev/null; then
  v="$(node --version | tr -d v)"
  if version_ge "$v" 24.22.1 && [[ "${v%%.*}" == 24 ]] || version_ge "$v" 26.12.1; then NODE_OK=1; fi
fi
if [[ $NODE_OK -eq 1 ]]; then echo "  node $(node --version) is new enough for REA"; else
  case "$ARCH" in x86_64) NA=x64 ;; aarch64) NA=arm64 ;; esac
  BASE="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
  if [[ $APPLY -eq 1 ]]; then
    TMP="$(mktemp -d)"
    curl -fsSL -o "$TMP/SHASUMS256.txt" "$BASE/SHASUMS256.txt"
    T="$(grep -oE "node-v${NODE_MAJOR}\.[0-9]+\.[0-9]+-linux-${NA}\.tar\.xz" "$TMP/SHASUMS256.txt" | head -1)"
    curl -fsSL -o "$TMP/$T" "$BASE/$T"
    (cd "$TMP" && grep " $T\$" SHASUMS256.txt | sha256sum -c -)
    tar -xJf "$TMP/$T" -C /usr/local --strip-components=1 --no-same-owner
    rm -rf "$TMP"; hash -r
    echo "  installed $(node --version) to /usr/local"
  else
    echo "  $ download $BASE/node-v${NODE_MAJOR}.x-linux-${NA}.tar.xz, check SHASUMS256.txt, unpack to /usr/local"
  fi
fi

# ---- 3. REA + graphify -----------------------------------------------------------------
step "3. REA $REA_VERSION and graphify $GRAPHIFY_VERSION (system-wide)"
if command -v rea >/dev/null && [[ "$(rea --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)" == "$REA_VERSION" ]]; then
  echo "  rea $REA_VERSION already installed"
else
  run npm install --global --no-fund --no-audit "rea-agents@$REA_VERSION"
fi
# pipx with a global home so every user gets the same graphify/vol on PATH.
export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin
if command -v graphify >/dev/null; then echo "  graphify already installed"; else
  run pipx install "graphifyy==$GRAPHIFY_VERSION"
fi

# ---- 4. ecapture -----------------------------------------------------------------------
if [[ "$PROFILE" != analysis ]]; then
  step "4. ecapture $ECAPTURE_REF (built from source)"
  if command -v ecapture >/dev/null && ecapture --version 2>&1 | grep -q "${ECAPTURE_REF#v}"; then
    echo "  ecapture ${ECAPTURE_REF} already installed"
  else
    run env ECAPTURE_REF="$ECAPTURE_REF" ECAPTURE_DIR=/opt/ecapture-src bash "$HERE/build_ecapture.sh"
    run install -m 0755 /opt/ecapture-src/bin/ecapture /usr/local/bin/ecapture
  fi
fi

# ---- 5. RE workbench -------------------------------------------------------------------
if [[ "$PROFILE" != capture ]]; then
  step "5. reverse-engineering workbench + memory tools"
  if [[ $APPLY -eq 1 ]]; then bash "$HERE/setup_re.sh" --yes; else bash "$HERE/setup_re.sh" | sed 's/^/  /'; fi
fi

# ---- 6. check --------------------------------------------------------------------------
step "6. check"
if [[ $APPLY -eq 1 ]]; then
  # A login shell picks up /etc/profile.d/re-toolkit.sh (GHIDRA_INSTALL_DIR, symbols).
  bash -lc "cd '$REPO' && bash scripts/doctor.sh $([[ $PROFILE == analysis ]] && echo --analysis) $([[ $PROFILE != capture ]] && echo --re)" || true
fi
cat <<EOF

Done. As your own user (not root), wire the agent tools into Codex if you use it:
  rea setup --client codex --dry-run && rea setup --client codex
  graphify install --platform codex
$( [[ "$ENV" == wsl2 ]] && echo "WSL2: capture sees programs running inside WSL, not Windows programs (docs/setup.md#wsl2).")
$( [[ "$ENV" == cloud ]] && echo "Cloud VM: the dashboard listens on 127.0.0.1 only; reach it with ssh -L 8765:127.0.0.1:8765.")
EOF
