#!/usr/bin/env bash
# scripts/capture.sh - record an app's TLS traffic with ecapture, plus a manifest.
#
# Wraps `ecapture tls -m pcapng` so every capture lands in its own folder with:
#   capture.pcapng   encrypted packets + TLS secrets (Decryption Secrets Block).
#                    tshark, Wireshark and REA decrypt it with no extra steps.
#   ecapture.log     ecapture's own log (which library it hooked, warnings)
#   manifest.json    when, where, what command, ecapture/kernel version, sha256
#
# The folder is created mode 700 and the files 600: a capture holds every token and
# personal field the app sent. Don't commit it, don't paste it into tickets.
#
# Run only against apps on devices you own or are authorised to test.
#
# Usage (root):
#   sudo bash scripts/capture.sh                          # all processes, default iface
#   sudo bash scripts/capture.sh --pid 4242 -i eth0       # one process
#   sudo bash scripts/capture.sh --libssl /opt/app/lib/libssl.so.3   # app's bundled OpenSSL
#   sudo bash scripts/capture.sh --gotls /usr/local/bin/some-go-app  # Go crypto/tls app
#   sudo bash scripts/capture.sh --gnutls                 # GnuTLS apps (wget on Ubuntu...)
#   sudo bash scripts/capture.sh --gnutls /opt/app/libgnutls.so.30   # bundled GnuTLS
#   sudo bash scripts/capture.sh -i lo                    # traffic to a local service
#   sudo bash scripts/capture.sh --duration 120 --filter 'tcp port 443'
#   bash scripts/capture.sh --dry-run --pid 4242          # print the command only
# Stop with Ctrl-C (or wait for --duration). The manifest is written on exit.
#
# Interface: leave -i out and ecapture picks the active interface on the default route
# (works on eth0, ens5, enp0s3...). It attaches to ONE interface, so -i any is refused;
# use -i lo for programs talking to a service on the same machine.
# Which module: rules/yara/tls_libraries.yar tells you (OpenSSL/BoringSSL -> default,
# GnuTLS -> --gnutls, Go -> --gotls). NSS (Firefox, Thunderbird) has no pcapng mode in
# ecapture; use scripts/tls_stacks.sh for those.
# An empty capture exits with status 3 and says why it usually happens.
#
# ECAPTURE=/path/to/ecapture overrides the binary (default: ecapture on PATH).

set -euo pipefail

ECAPTURE="${ECAPTURE:-ecapture}"
OUT_ROOT="captures"
IFACE=""; PID=""; UID_FILTER=""; LIBSSL=""; GOTLS=""; GNUTLS=0; GNUTLS_LIB=""; FILTER=""; DURATION=""; DRY=0

usage() { sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -i|--iface)   IFACE="$2"; shift 2 ;;
    --pid)        PID="$2"; shift 2 ;;
    --uid)        UID_FILTER="$2"; shift 2 ;;
    --libssl)     LIBSSL="$2"; shift 2 ;;
    --gotls)      GOTLS="$2"; shift 2 ;;
    --gnutls)     GNUTLS=1
                  # Optional library path: take the next word only if it's a file.
                  if [[ -n "${2:-}" && "${2:0:1}" != "-" && -f "$2" ]]; then GNUTLS_LIB="$2"; shift; fi
                  shift ;;
    --filter)     FILTER="$2"; shift 2 ;;
    --duration)   DURATION="$2"; shift 2 ;;
    --out)        OUT_ROOT="$2"; shift 2 ;;
    --dry-run)    DRY=1; shift ;;
    -h|--help)    usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

# Numbers only for pid/uid/duration: these end up on a root command line.
for v in "$PID" "$UID_FILTER" "$DURATION"; do
  [[ -z "$v" || "$v" =~ ^[0-9]+$ ]] || { echo "pid, uid and duration must be numbers" >&2; exit 1; }
done
modules=0
[[ -n "$LIBSSL" ]] && modules=$((modules + 1)); [[ -n "$GOTLS" ]] && modules=$((modules + 1)); [[ $GNUTLS -eq 1 ]] && modules=$((modules + 1))
(( modules <= 1 )) || { echo "use only one of --libssl, --gotls, --gnutls" >&2; exit 1; }
if [[ "$IFACE" == any ]]; then
  echo "ecapture attaches to one interface, so -i any captures nothing. Leave -i out (automatic: the default-route interface) or use -i lo for local services." >&2
  exit 1
fi
if [[ -n "$IFACE" && ! -e "/sys/class/net/$IFACE" ]]; then
  have_ifaces=(/sys/class/net/*)
  echo "no such interface: $IFACE (have: ${have_ifaces[*]##*/})" >&2
  # A dry run only prints the command it would run, so a missing interface is a
  # warning there, not a failure (the interface may not be up on this host yet).
  [[ $DRY -eq 1 ]] || exit 1
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DIR="$OUT_ROOT/$STAMP"
PCAP="$DIR/capture.pcapng"

# Build the ecapture command as an array (no word splitting surprises).
if [[ -n "$GOTLS" ]]; then
  # Go programs don't use libssl; ecapture's gotls module hooks crypto/tls directly.
  CMD=("$ECAPTURE" gotls --elfpath "$GOTLS" -m pcapng -w "$PCAP")
elif [[ $GNUTLS -eq 1 ]]; then
  CMD=("$ECAPTURE" gnutls -m pcapng -w "$PCAP")
  [[ -n "$GNUTLS_LIB" ]] && CMD+=(--gnutls "$GNUTLS_LIB")
else
  CMD=("$ECAPTURE" tls -m pcapng -w "$PCAP")
  [[ -n "$LIBSSL" ]] && CMD+=(--libssl "$LIBSSL")
fi
[[ -n "$IFACE" ]] && CMD+=(-i "$IFACE")
[[ -n "$PID" ]] && CMD+=(--pid "$PID")
[[ -n "$UID_FILTER" ]] && CMD+=(--uid "$UID_FILTER")
[[ -n "$FILTER" ]] && CMD+=("$FILTER")

if [[ $DRY -eq 1 ]]; then
  printf 'would run:'; printf ' %q' "${CMD[@]}"; echo
  exit 0
fi

[[ $EUID -eq 0 ]] || { echo "ecapture needs root (eBPF). Re-run with sudo." >&2; exit 1; }
command -v "$ECAPTURE" >/dev/null || { echo "ecapture not found ($ECAPTURE). See docs/setup.md." >&2; exit 1; }

umask 077
mkdir -p "$DIR"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

write_manifest() {
  local sha="" size=0
  if [[ -f "$PCAP" ]]; then
    sha="$(sha256sum "$PCAP" | awk '{print $1}')"
    size="$(wc -c < "$PCAP" | tr -d ' ')"
  fi
  # python3 writes the JSON so quoting of the command line is always valid.
  python3 - "$DIR/manifest.json" <<PY
import json, sys
json.dump({
    "started": "$STARTED",
    "stopped": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "host": "$(hostname)",
    "kernel": "$(uname -r)",
    "ecapture_version": """$("$ECAPTURE" --version 2>&1 | head -1)""",
    "command": $(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${CMD[@]}"),
    "pcapng": "capture.pcapng",
    "pcapng_bytes": $size,
    "pcapng_sha256": "$sha",
}, open(sys.argv[1], "w"), indent=2)
PY
  echo
  if [[ "$size" -eq 0 ]]; then
    echo "WARNING: nothing was captured ($DIR)." >&2
    echo "  Usually: the program uses a TLS library this module doesn't hook (check it with" >&2
    echo "  yara rules/yara/tls_libraries.yar <binary>), the traffic went over another" >&2
    echo "  interface (-i lo for local services), or it sent nothing while capturing." >&2
    echo "  ecapture's own log: $DIR/ecapture.log" >&2
    EMPTY=1
  else
    echo "Saved $DIR ($size bytes). Next:"
    echo "  bash scripts/trace.sh --pcap $PCAP --app /path/to/the/app --out $DIR/trace"
  fi
}
EMPTY=0
trap write_manifest EXIT

printf 'running:'; printf ' %q' "${CMD[@]}"; echo
echo "Use the app now. Ctrl-C to stop."
if [[ -n "$DURATION" ]]; then
  # SIGINT (not SIGKILL) so ecapture flushes the pcapng and closes it cleanly.
  timeout --signal=INT "$DURATION" "${CMD[@]}" >"$DIR/ecapture.log" 2>&1 || true
else
  "${CMD[@]}" >"$DIR/ecapture.log" 2>&1 || true
fi
write_manifest
trap - EXIT
[[ $EMPTY -eq 0 ]] || exit 3
