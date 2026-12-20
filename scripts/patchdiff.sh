#!/usr/bin/env bash
# scripts/patchdiff.sh - n-day patch diffing: what a security update actually changed.
#
# Give it the OLD (vulnerable) and NEW (patched) build of a binary. It diffs them with
# ghidriff (a CLI diffing engine built on Ghidra, which RE Toolkit already ships, so no IDA
# is needed), writes the function-level diff, and distils the changed functions into a
# root-cause shortlist and a YARA rule that recognises the patched function - the same
# path a researcher takes from "Patch Tuesday dropped" to a 1-day/n-day lead.
#
# This is the public, open-source form of the workflow that teams like Google Project
# Zero describe: diff the patch, read the changed functions, work backward to the bug.
# Use it only on software and advisories you are authorised to research.
#
# Engines (auto-detected, override with --engine):
#   ghidriff   (default) Ghidra-based, open source, no IDA. Markdown + JSON per diff.
#   bindiff    Google BinDiff, if `bindiff` and an exporter are installed (see docs).
#
# Getting the two builds:
#   --apt PKG        download the installed version and the previous one from the Ubuntu
#                    archive (needs the package installed; uses apt's own download), then
#                    unpack both .deb files and diff the binary named by --path
#   --old F --new G  two files you already have (any OS's binaries: PE, ELF, Mach-O)
#   --msu / --msp    Windows updates: expanded with 7z; see docs/patch-diffing.md
#
# Usage:
#   bash scripts/patchdiff.sh --old vuln/clfs.sys --new patched/clfs.sys --out diff
#   bash scripts/patchdiff.sh --apt libexpat1 --path /usr/lib/x86_64-linux-gnu/libexpat.so.1.* --out diff
#   bash scripts/patchdiff.sh --old a.exe --new b.exe --engine bindiff --out diff
# Then read: diff/patchdiff.md (summary + root-cause shortlist), diff/signature.yar.

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OLD="" NEW="" OUT="" ENGINE="" APT="" PATHGLOB="" SYMBOLS=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --old) OLD="$2"; shift 2 ;;
    --new) NEW="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --engine) ENGINE="$2"; shift 2 ;;
    --apt) APT="$2"; shift 2 ;;
    --path) PATHGLOB="$2"; shift 2 ;;
    --no-symbols) SYMBOLS=0; shift ;;
    -h|--help) sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done
[[ -n "$OUT" ]] || { echo "--out DIR is required" >&2; exit 2; }
umask 077; mkdir -p "$OUT"

# ---- obtain the two builds via apt, if asked ------------------------------------------
if [[ -n "$APT" ]]; then
  [[ -n "$PATHGLOB" ]] || { echo "--apt needs --path (the binary inside the package, e.g. /usr/lib/.../libX.so.*)" >&2; exit 2; }
  command -v dpkg-deb >/dev/null || { echo "dpkg-deb missing (not a Debian/Ubuntu system?)" >&2; exit 1; }
  work="$OUT/apt"; mkdir -p "$work/old" "$work/new"
  cur="$(dpkg-query -W -f='${Version}' "$APT" 2>/dev/null || true)"
  [[ -n "$cur" ]] || { echo "$APT is not installed; install it or use --old/--new" >&2; exit 1; }
  chmod 0777 "$work/old" "$work/new"          # apt drops to the _apt user to download
  dl() { ( cd "$1" && apt-get download -o APT::Sandbox::User=root "$2" ); }
  # Every archive version, newest last.
  mapfile -t versions < <(apt-cache madison "$APT" | awk '{print $3}' | sort -V -u)
  newest="${versions[-1]}"
  if dpkg --compare-versions "$newest" gt "$cur"; then
    # A newer version than installed exists: that IS the patch. Diff installed -> newest.
    old_v="$cur"; new_v="$newest"
  else
    # Installed is newest: diff the previous archive version -> installed.
    old_v=""
    for v in "${versions[@]}"; do dpkg --compare-versions "$v" lt "$cur" && old_v="$v"; done
    new_v="$cur"
  fi
  [[ -n "$old_v" && "$old_v" != "$new_v" ]] || { echo "could not find two distinct archive versions of $APT (have: ${versions[*]}); enable -updates/-security or use --old/--new" >&2; exit 1; }
  echo "diffing $APT: $old_v (old) -> $new_v (new)"
  dl "$work/old" "$APT=$old_v"
  dl "$work/new" "$APT=$new_v"
  dpkg-deb -x "$work"/old/*.deb "$work/old/root"
  dpkg-deb -x "$work"/new/*.deb "$work/new/root"
  # PATHGLOB is a glob on purpose; find keeps it robust to odd names.
  OLD="$(find "$work/old/root" -path "$work/old/root$PATHGLOB" 2>/dev/null | sort | head -1)"
  NEW="$(find "$work/new/root" -path "$work/new/root$PATHGLOB" 2>/dev/null | sort | head -1)"
  [[ -f "$OLD" && -f "$NEW" ]] || { echo "could not find $PATHGLOB inside the packages (old=$OLD new=$NEW)" >&2; exit 1; }
fi

[[ -f "$OLD" && -f "$NEW" ]] || { echo "need --old FILE and --new FILE (or --apt PKG --path GLOB)" >&2; exit 2; }
echo "old: $OLD ($(wc -c < "$OLD") bytes, $(sha256sum "$OLD" | cut -c1-12))"
echo "new: $NEW ($(wc -c < "$NEW") bytes, $(sha256sum "$NEW" | cut -c1-12))"

# ---- choose the engine ---------------------------------------------------------------
if [[ -z "$ENGINE" ]]; then
  if command -v ghidriff >/dev/null; then ENGINE=ghidriff
  elif command -v bindiff >/dev/null; then ENGINE=bindiff
  else echo "no diffing engine: install ghidriff (sudo bash scripts/setup_re.sh --yes --only diff)" >&2; exit 1; fi
fi
echo "engine: $ENGINE"

if [[ "$ENGINE" == ghidriff ]]; then
  command -v ghidriff >/dev/null || { echo "ghidriff missing (setup_re.sh --only diff)" >&2; exit 1; }
  [[ -n "${GHIDRA_INSTALL_DIR:-}" ]] || { echo "GHIDRA_INSTALL_DIR not set (source /etc/profile.d/re-toolkit.sh)" >&2; exit 1; }
  # ghidriff: old new, Version Tracking engine (best function matching), JSON + markdown.
  # --sym-file-path lets it use PDBs/debuginfo we already fetched, when present.
  symargs=()
  [[ $SYMBOLS -eq 1 && -n "${_NT_SYMBOL_PATH:-}" ]] && symargs+=(--sym-path-list "${_NT_SYMBOL_PATH//*\*/}")
  ghidriff --engine VersionTrackingDiff -o "$OUT/ghidriff" "$OLD" "$NEW" > "$OUT/ghidriff.log" 2>&1 \
    || { echo "ghidriff failed (see $OUT/ghidriff.log):"; tail -15 "$OUT/ghidriff.log" >&2; exit 1; }
  # ghidriff writes <old>-<new>.ghidriff.json (the diff) and .ghidriff.matches.json
  # (only address/name matches). Take the diff one - the file with a 'functions' key.
  JSON=""
  while IFS= read -r f; do
    if python3 -c 'import json,sys; sys.exit(0 if "functions" in json.load(open(sys.argv[1])) else 1)' "$f" 2>/dev/null; then
      JSON="$f"; break
    fi
  done < <(find "$OUT/ghidriff" -name '*.ghidriff.json' ! -name '*matches*'; find "$OUT/ghidriff" -name '*.json' ! -name '*matches*')
  [[ -n "$JSON" ]] || { echo "ghidriff produced no diff JSON with a 'functions' key under $OUT/ghidriff" >&2; exit 1; }
  python3 "$HERE/patchdiff_signature.py" "$JSON" --old "$OLD" --new "$NEW" --out "$OUT"
elif [[ "$ENGINE" == bindiff ]]; then
  bash "$HERE/bindiff_run.sh" --old "$OLD" --new "$NEW" --out "$OUT"
  python3 "$HERE/patchdiff_signature.py" "$OUT/bindiff.json" --old "$OLD" --new "$NEW" --out "$OUT" --format bindiff
else
  echo "--engine is ghidriff or bindiff" >&2; exit 2
fi

echo
echo "Report: $OUT/patchdiff.md    Signature: $OUT/signature.yar"
