#!/usr/bin/env bash
# scripts/setup_re.sh - install the reverse-engineering workbench next to RE Toolkit.
#
# setup.sh installs what the capture-to-code pipeline needs. This script adds the tools
# a reverse engineer reaches for once a request has been traced to a binary offset:
#
#   base     apt packages: binutils (readelf/objdump/nm/strings), gdb + debuginfod
#            (Linux symbols on demand), elfutils, strace, ltrace, file, checksec,
#            patchelf, binwalk, radare2, apktool, upx, xxd, hexyl, pefile,
#            pyelftools, and OpenJDK 25 (REA's Ghidra provider needs 25+; Ghidra and jadx run on it)
#   ghidra   Ghidra (NSA), the free decompiler REA drives through its ghidra provider
#   capa     Mandiant FLARE capa: names what a binary can do (ELF, PE, .NET)
#   floss    Mandiant FLARE FLOSS: strings, including stack, tight and decoded strings
#   jadx     jadx: DEX/APK to Java (REA's jadx provider uses it too)
#   memory   Volatility 3 (pipx, pinned) for full memory images, and dwarf2json (Go,
#            pinned) to build the Linux kernel symbol tables Volatility needs
#   diff     ghidriff (pipx, pinned): n-day patch diffing on top of Ghidra, no IDA
#   frida    Frida tools (pipx, pinned): in-process TLS hooks on every OS, incl. mobile
#   symbols  writes /etc/profile.d/re-toolkit.sh: GHIDRA_INSTALL_DIR, Ubuntu's
#            debuginfod server, and a Microsoft symbol server path for PE/PDB work
#
# Every download is pinned to a version AND a SHA-256 published by the project on its
# GitHub release page. A mismatch stops the script before anything is unpacked. To move
# to a newer release, change both values (override with the environment variables
# below) after checking the hash on the release page yourself.
#
# Default is a dry run: it prints every command and changes nothing. --yes applies.
# Needs root for apt and /opt; run with sudo, or as a user with sudo rights.
#
# Usage:  sudo bash scripts/setup_re.sh                       # dry run, all parts
#         sudo bash scripts/setup_re.sh --yes                 # install all parts
#         sudo bash scripts/setup_re.sh --yes --only base,capa # just some parts
#
# Tested on Ubuntu 26.04 LTS (WSL2) and Ubuntu 24.04 LTS. x86_64 only for the pinned
# capa/FLOSS/Ghidra-native builds; on arm64 use the apt part and build the rest.

set -euo pipefail

# --- Pinned releases (version + SHA-256 from each project's GitHub release page) -----
GHIDRA_VERSION="${GHIDRA_VERSION:-12.2}"
GHIDRA_DATE="${GHIDRA_DATE:-20261016}"
GHIDRA_SHA256="${GHIDRA_SHA256:-2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67}"
CAPA_VERSION="${CAPA_VERSION:-10.0.0}"
CAPA_SHA256="${CAPA_SHA256:-96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca}"
FLOSS_VERSION="${FLOSS_VERSION:-3.2.0}"
FLOSS_SHA256="${FLOSS_SHA256:-c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c}"
JADX_VERSION="${JADX_VERSION:-1.5.7}"
JADX_SHA256="${JADX_SHA256:-1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3}"
# PyPI and the Go module proxy check package hashes themselves (pip's wheel hashes,
# Go's checksum database), so these are pinned by version.
VOLATILITY_VERSION="${VOLATILITY_VERSION:-2.28.2}"
GHIDRIFF_VERSION="${GHIDRIFF_VERSION:-1.1.0}"
FRIDA_VERSION="${FRIDA_VERSION:-14.13.2}"
DWARF2JSON_VERSION="${DWARF2JSON_VERSION:-v0.9.0}"

# Where the downloaded tools live. One folder per tool and version, so an upgrade
# never unpacks on top of an old install (Ghidra's own guide warns against that).
PREFIX="${RE_PREFIX:-/opt/re-tools}"
BIN="${RE_BIN:-/usr/local/bin}"
PROFILE="${RE_PROFILE:-/etc/profile.d/re-toolkit.sh}"
PIPX_GLOBAL="${RE_PIPX_HOME:-/opt/pipx}"   # one shared pipx home: vol on every user's PATH
# Microsoft's public symbol server, and where PDBs are cached locally.
MS_SYMBOL_URL="https://msdl.microsoft.com/download/symbols"
SYMBOL_CACHE="${RE_SYMBOL_CACHE:-/var/cache/re-toolkit-symbols}"

APPLY=0
ONLY="base,ghidra,capa,floss,jadx,memory,diff,frida,symbols"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes) APPLY=1 ;;
    --only) ONLY="${2:?--only needs a list, e.g. base,capa}"; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

want() { [[ ",$ONLY," == *",$1,"* ]]; }   # is this part selected?
have() { command -v "$1" >/dev/null 2>&1; }
run() {
  # Print the command; run it only with --yes. Every change goes through here, so the
  # dry run shows exactly what --yes would do.
  printf '  $ %s\n' "$*"
  if [[ $APPLY -eq 1 ]]; then "$@"; fi
}

[[ "$(uname -s)" == "Linux" ]] || { echo "Linux only." >&2; exit 1; }
if [[ $APPLY -eq 1 && $EUID -ne 0 ]]; then
  echo "--yes needs root (apt, $PREFIX, $BIN, $PROFILE). Re-run with sudo." >&2
  exit 1
fi
[[ $APPLY -eq 1 ]] && echo "Applying: $ONLY" || echo "Dry run ($ONLY). Nothing will change. Re-run with --yes to apply."

fetch_verified() {
  # fetch_verified URL SHA256 DEST: download to a temp name, check the hash, then move
  # into place. Nothing is unpacked from a file whose hash doesn't match.
  local url="$1" sum="$2" dest="$3"
  run curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$dest.part" "$url"
  printf '  $ echo "%s  %s.part" | sha256sum -c -\n' "$sum" "$dest"
  if [[ $APPLY -eq 1 ]]; then
    echo "$sum  $dest.part" | sha256sum -c - || { rm -f "$dest.part"; echo "SHA-256 mismatch for $url: stopped." >&2; exit 1; }
  fi
  run mv "$dest.part" "$dest"
}

install_zip_tool() {
  # install_zip_tool NAME VERSION URL SHA256 BINARY_IN_ZIP: a single-binary release
  # (capa, FLOSS) unpacked into its own folder and linked onto PATH.
  local name="$1" ver="$2" url="$3" sum="$4" exe="$5"
  local dir="$PREFIX/$name-$ver"
  if [[ -x "$dir/$exe" ]]; then echo "  $name $ver already in $dir"; else
    run mkdir -p "$dir"
    fetch_verified "$url" "$sum" "$dir/$name.zip"
    run unzip -q -o "$dir/$name.zip" -d "$dir"
    run rm -f "$dir/$name.zip"
    run chmod 0755 "$dir/$exe"
  fi
  run ln -sfn "$dir/$exe" "$BIN/$name"
}

if want base; then
  echo; echo "base: apt packages"
  # All of these are in Ubuntu 24.04's and 26.04's main/universe archives.
  # debuginfod gives `debuginfod-find`; gdb uses the same servers automatically.
  pkgs=(binutils gdb debuginfod elfutils strace ltrace file checksec patchelf binwalk
        radare2 apktool upx-ucl xxd hexyl unzip curl bpftrace yara pipx golang-go
        python3-pefile python3-pyelftools openjdk-25-jdk-headless)
  run apt-get update -qq
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
fi

if want ghidra; then
  echo; echo "ghidra: Ghidra $GHIDRA_VERSION (REA needs JDK 25+; the base part installs OpenJDK 25)"
  gdir="$PREFIX/ghidra_${GHIDRA_VERSION}_PUBLIC"
  if [[ -x "$gdir/support/analyzeHeadless" ]]; then echo "  already in $gdir"; else
    run mkdir -p "$PREFIX"
    fetch_verified "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
      "$GHIDRA_SHA256" "$PREFIX/ghidra.zip"
    run unzip -q "$PREFIX/ghidra.zip" -d "$PREFIX"
    run rm -f "$PREFIX/ghidra.zip"
  fi
  # analyzeHeadless is Ghidra's scripted, no-GUI mode; REA and the walkthrough use it.
  run ln -sfn "$gdir/support/analyzeHeadless" "$BIN/analyzeHeadless"
  run ln -sfn "$gdir/ghidraRun" "$BIN/ghidraRun"
fi

if want capa; then
  echo; echo "capa: Mandiant FLARE capa $CAPA_VERSION (rules are built into the release binary)"
  install_zip_tool capa "$CAPA_VERSION" \
    "https://github.com/mandiant/capa/releases/download/v${CAPA_VERSION}/capa-v${CAPA_VERSION}-linux.zip" \
    "$CAPA_SHA256" capa
fi

if want floss; then
  echo; echo "floss: Mandiant FLARE FLOSS $FLOSS_VERSION"
  install_zip_tool floss "$FLOSS_VERSION" \
    "https://github.com/mandiant/flare-floss/releases/download/v${FLOSS_VERSION}/floss-v${FLOSS_VERSION}-linux.zip" \
    "$FLOSS_SHA256" floss
fi

if want jadx; then
  echo; echo "jadx: jadx $JADX_VERSION (Java; runs on the base part's OpenJDK 25)"
  jdir="$PREFIX/jadx-$JADX_VERSION"
  if [[ -x "$jdir/bin/jadx" ]]; then echo "  already in $jdir"; else
    run mkdir -p "$jdir"
    fetch_verified "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
      "$JADX_SHA256" "$jdir/jadx.zip"
    run unzip -q -o "$jdir/jadx.zip" -d "$jdir"
    run rm -f "$jdir/jadx.zip"
  fi
  run ln -sfn "$jdir/bin/jadx" "$BIN/jadx"
fi

if want memory; then
  echo; echo "memory: Volatility 3 $VOLATILITY_VERSION and dwarf2json $DWARF2JSON_VERSION"
  # A global pipx home puts vol on every user's PATH (/usr/local/bin).
  if PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx list --short 2>/dev/null | grep -q "^volatility3 $VOLATILITY_VERSION"; then
    echo "  volatility3 $VOLATILITY_VERSION already installed"
  else
    run env PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx install --force "volatility3==$VOLATILITY_VERSION"
  fi
  if [[ -x "$BIN/dwarf2json" ]]; then echo "  dwarf2json already installed"; else
    run env GOBIN="$BIN" GOPATH=/opt/go GOCACHE=/tmp/go-cache go install "github.com/volatilityfoundation/dwarf2json@$DWARF2JSON_VERSION"
  fi
fi

if want frida; then
  echo; echo "frida: Frida tools $FRIDA_VERSION (in-process TLS hooks on Linux/Win/macOS/Android/iOS)"
  if PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx list --short 2>/dev/null | grep -q "^frida-tools $FRIDA_VERSION"; then
    echo "  frida-tools $FRIDA_VERSION already installed"
  else
    run env PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx install --force "frida-tools==$FRIDA_VERSION"
  fi
fi

if want diff; then
  echo; echo "diff: ghidriff $GHIDRIFF_VERSION (patch diffing via Ghidra; needs GHIDRA_INSTALL_DIR + a JDK)"
  if PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx list --short 2>/dev/null | grep -q "^ghidriff $GHIDRIFF_VERSION"; then
    echo "  ghidriff $GHIDRIFF_VERSION already installed"
  else
    run env PIPX_HOME="$PIPX_GLOBAL" PIPX_BIN_DIR="$BIN" pipx install --force "ghidriff==$GHIDRIFF_VERSION"
  fi
fi

if want symbols; then
  echo; echo "symbols: environment for every login shell ($PROFILE)"
  # The cache is shared and world-writable with the sticky bit (like /tmp), so any
  # user's debugger or fetch_pdb.py can add PDBs but not delete someone else's.
  run mkdir -p "$SYMBOL_CACHE"
  run chmod 1777 "$SYMBOL_CACHE"
  body=$(cat <<EOF
# Written by RE Toolkit scripts/setup_re.sh. Safe to edit or delete.
# Ghidra, for REA's ghidra provider (rea doctor --provider ghidra).
export GHIDRA_INSTALL_DIR="$PREFIX/ghidra_${GHIDRA_VERSION}_PUBLIC"
# Linux symbols and sources on demand: gdb, debuginfod-find, elfutils (Ubuntu's server).
export DEBUGINFOD_URLS="\${DEBUGINFOD_URLS:-https://debuginfod.ubuntu.com}"
# Windows symbols (PDBs) for PE files: the same syntax WinDbg uses. Read by
# scripts/fetch_pdb.py; paste the cache folder into Ghidra's symbol server config.
export _NT_SYMBOL_PATH="\${_NT_SYMBOL_PATH:-srv*$SYMBOL_CACHE*$MS_SYMBOL_URL}"
EOF
)
  printf '  $ write %s:\n' "$PROFILE"
  while IFS= read -r line; do printf '      %s\n' "$line"; done <<<"$body"
  if [[ $APPLY -eq 1 ]]; then printf '%s\n' "$body" > "$PROFILE"; chmod 0644 "$PROFILE"; fi
  echo "  Open a new shell (or: source $PROFILE) to pick these up."
fi

echo; echo "Check: bash scripts/doctor.sh --re"
