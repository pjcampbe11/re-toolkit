#!/usr/bin/env bash
# scripts/trace_web.sh - turn a browser case folder into a full trace.
#
# A case folder comes from capture_web.sh (Linux side) plus windows/capture-web.ps1
# (browser side), or from capture-web.ps1 -Capture local alone. It holds:
#   upstream.pcap   the TLS streams (recording proxy, or tcpdump with --no-proxy)
#   keys.log        the browser's TLS key log (SSLKEYLOGFILE)
#
# What this does:
#   1. capture.pcapng  = packets + keys in one file (editcap --inject-secrets), the same
#      shape ecapture writes, so every other tool here opens it with no --keylog.
#   2. assets/         = the JavaScript, HTML and JSON the site served, pulled out of the
#      decrypted capture (scripts/web_assets.py). For a website this IS the app's code.
#   3. trace/          = scripts/trace.sh with --app assets/: each request the page sent,
#      tied to the script line that built it, plus the hunt rule, ATT&CK map, report.
#
# Usage:
#   bash scripts/trace_web.sh CASE_DIR [extra trace.sh options, e.g. --vt --llm --all]
#   bash scripts/trace_web.sh ~/cases/web1 --app ./extra-src     # add more code to search
#   bash scripts/trace_web.sh --keylog other.log CASE_DIR        # key log kept elsewhere
#   bash scripts/trace_web.sh CASE_DIR --out RESULTS_DIR   # write results elsewhere
#   bash scripts/trace_web.sh CASE_DIR --include-browser   # also trace the browser's own
#                                                          # background requests
# By default only requests a web page sent are traced (their Sec-Fetch-Site, Referer or
# Origin headers say so). The browser's own traffic - update checks, safe browsing,
# account and sync calls - is listed separately in browser-traffic.txt, not dropped
# silently: sometimes that IS the finding.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE=""; KEYLOG=""; EXTRA=(); PAGE=(--page-only); RES=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keylog) KEYLOG="$2"; shift 2 ;;
    --include-browser) PAGE=(); shift ;;
    --out) RES="$2"; shift 2 ;;
    -h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
    *) if [[ -z "$CASE" && -d "$1" ]]; then CASE="$1"; shift; else EXTRA+=("$1"); shift; fi ;;
  esac
done
[[ -n "$CASE" ]] || { echo "usage: bash scripts/trace_web.sh CASE_DIR [trace.sh options]" >&2; exit 1; }
CASE="${CASE%/}"
[[ -n "$KEYLOG" ]] || KEYLOG="$CASE/keys.log"
umask 077
# Results go into the case folder unless --out says otherwise (the dashboard uses that).
RES="${RES:-$CASE}"; RES="${RES%/}"
mkdir -p "$RES"

RAW=""
for f in "$CASE/upstream.pcap" "$CASE/wire.pcap"; do
  [[ -s "$f" ]] && { RAW="$f"; break; }
done
OUTPCAP="$RES/capture.pcapng"

if [[ -n "$RAW" ]]; then
  [[ -s "$KEYLOG" ]] || { echo "no key log at $KEYLOG: copy the browser's keys.log there first (capture-web.ps1 -SendTo)" >&2; exit 1; }
  grep -qE '^(CLIENT_RANDOM|CLIENT_TRAFFIC_SECRET_0) ' "$KEYLOG" \
    || { echo "$KEYLOG has no TLS secrets (see the WARNING capture-web.ps1 printed)" >&2; exit 1; }
  # Rebuild when the packets or the keys are newer than the merged file.
  if [[ ! -s "$OUTPCAP" || "$RAW" -nt "$OUTPCAP" || "$KEYLOG" -nt "$OUTPCAP" ]]; then
    # Keys log can have Windows line ends (CRLF); editcap wants plain lines.
    tr -d '\r' < "$KEYLOG" > "$RES/.keys.lf"
    editcap -F pcapng --inject-secrets "tls,$RES/.keys.lf" "$RAW" "$OUTPCAP"
    rm -f "$RES/.keys.lf"
    echo "merged $RAW + $(grep -c '_SECRET\|CLIENT_RANDOM' "$KEYLOG") key lines -> $OUTPCAP"
  fi
elif [[ -s "$CASE/capture.pcapng" ]]; then
  OUTPCAP="$CASE/capture.pcapng"   # already merged (or an ecapture pcapng with its keys)
else
  echo "no packets in $CASE (expected upstream.pcap, wire.pcap or capture.pcapng)" >&2; exit 1
fi

# capture-web.ps1 -App runs a program, not a browser: none of its requests carry fetch
# metadata, so trace all of them.
if [[ -f "$CASE/case.json" ]] && python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1], encoding="utf-8-sig")).get("browser") is False else 1)' "$CASE/case.json" 2>/dev/null; then
  PAGE=()
fi

echo
if [[ ${#PAGE[@]} -gt 0 ]]; then
  echo "== Requests the page sent =="
  python3 "$HERE/requests_from_pcap.py" "$OUTPCAP" --summary --initiator page
  python3 "$HERE/requests_from_pcap.py" "$OUTPCAP" --summary --initiator other > "$RES/browser-traffic.txt"
  echo "(the browser's own background requests: $(tail -1 "$RES/browser-traffic.txt") -> $RES/browser-traffic.txt;"
  echo " --include-browser traces them too)"
else
  echo "== Requests =="
  python3 "$HERE/requests_from_pcap.py" "$OUTPCAP" --summary
fi

echo
echo "== Code the site served =="
python3 "$HERE/web_assets.py" "$OUTPCAP" --out "$RES/assets"

APPS=()
if compgen -G "$RES/assets/*" >/dev/null; then APPS=(--app "$RES/assets"); fi
has_app=0
for a in "${EXTRA[@]}"; do [[ "$a" == --app ]] && has_app=1; done
if [[ ${#APPS[@]} -eq 0 && $has_app -eq 0 ]]; then
  echo "No scripts were served in the clear (cached, or a non-web app). Requests above;" >&2
  echo "add --app DIR with the code to search to get a full trace." >&2
  exit 0
fi

echo
bash "$HERE/trace.sh" --pcap "$OUTPCAP" "${APPS[@]}" "${PAGE[@]}" --out "$RES/trace" "${EXTRA[@]}"
