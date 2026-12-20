#!/usr/bin/env bash
# examples/walkthrough.sh - the whole toolkit against real, installed Linux programs.
#
# Nothing here is a fixture. On a stock Ubuntu machine it:
#   1. Ubuntu Pro client (`pro status`, Python + OpenSSL): capture its HTTPS call, list
#      what it sent, and trace the request to the line of Python that builds it
#   2. curl (C, libcurl + OpenSSL): which function handed the request to TLS (gdb and
#      bpftrace call stacks), the library offset, and Ghidra's decompile of that function
#      through REA; capa and checksec on the binary
#   3. wget (GnuTLS): YARA picks the ecapture module, --gnutls captures it
#   4. openssl s_client holding a request in memory: YARA on the live process, a core
#      dump, and where the captured host and path sit in that memory
#   5. Windows binaries from the C: drive (WSL2 only): matching PDBs from Microsoft's
#      symbol server, capa and FLOSS on curl.exe
# Each part writes into its own folder; SUMMARY.md lists what was found and the exact
# commands, so you can re-run any piece by hand.
#
# Needs: root (eBPF, ptrace), network, the full bootstrap (scripts/bootstrap.sh --yes).
# Takes ~10-15 minutes (capa and the first Ghidra import are the slow parts).
#
# Usage:  sudo bash examples/walkthrough.sh [--out DIR] [--copy-to DIR] [--skip-windows]
#   --copy-to /mnt/c/Users/you/re-toolkit-walkthrough   also copy the results there (WSL2)

set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="/var/tmp/re-toolkit-walkthrough-$(date -u +%Y%m%dT%H%M%SZ)" COPY="" WIN=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift ;; --copy-to) COPY="$2"; shift ;; --skip-windows) WIN=0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac; shift
done
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 1; }
# Login-shell environment: GHIDRA_INSTALL_DIR, DEBUGINFOD_URLS, _NT_SYMBOL_PATH.
# shellcheck source=/dev/null
[[ -f /etc/profile.d/re-toolkit.sh ]] && . /etc/profile.d/re-toolkit.sh
umask 077; mkdir -p "$OUT"; cd "$REPO" || exit 1
S="$OUT/SUMMARY.md"
log() { printf '\n\033[1m== %s\033[0m\n' "$*"; printf '\n## %s\n\n' "$*" >> "$S"; }
note() { echo "$*"; echo "$*" >> "$S"; }
# shellcheck disable=SC2016  # the backticks are Markdown, not command substitution
cmd() { printf '```bash\n%s\n```\n\n' "$*" >> "$S"; echo "\$ $*"; eval "$*"; }
first_pcap() { local f; for f in "$1"/captures/*/capture.pcapng; do [[ -s "$f" ]] && { echo "$f"; return; }; done; echo "$1/NO-CAPTURE"; }
{ echo "# RE Toolkit walkthrough: real programs"; echo; echo "$(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2), kernel $(uname -r), $(date -u +%FT%TZ)"; } > "$S"

# --------------------------------------------------------------------------------------
log "1. Ubuntu Pro client: from captured request to the line of Python"
note "\`pro\` is Python; Python's ssl module uses the system OpenSSL, so the default (tls) module applies:"
cmd "yara -w rules/yara/tls_libraries.yar /usr/lib/python3*/lib-dynload/_ssl.*.so"
D="$OUT/1-pro"; mkdir -p "$D"
# Capture in the background, run the program, wait for the capture to finish.
bash scripts/capture.sh --duration 25 --filter 'tcp port 443' --out "$D/captures" > "$D/capture.log" 2>&1 &
CAP=$!; sleep 6
pro status --format json > /dev/null 2>&1
wait $CAP; tail -2 "$D/capture.log"
PCAP="$(first_pcap "$D")"
note "Captured with: \`sudo bash scripts/capture.sh --duration 25 --filter 'tcp port 443' --out $D/captures\` while \`pro status\` ran."
cmd "python3 scripts/requests_from_pcap.py '$PCAP' --summary"
cmd "bash scripts/trace.sh --pcap '$PCAP' --app /usr/lib/python3/dist-packages/uaclient --out '$D/trace' > '$D/trace.log' 2>&1; sed -n '/\\[3\\]/,/\\[4\\]/p' '$D/trace.log'"
cmd "head -40 '$D/trace/matches.md'"
cmd "cat '$D/trace/mitre.md'"

# --------------------------------------------------------------------------------------
log "2. curl: who handed the request to TLS, and what that function is"
D="$OUT/2-curl"; mkdir -p "$D"
cmd "checksec --file=/usr/bin/curl --output=csv"
cmd "bash scripts/tls_stacks.sh --engine gdb --count 3 --out '$D/stacks-gdb' -- curl -s --http1.1 -o /dev/null 'https://www.iana.org/help/example-domains?probe=walkthrough'"
cmd "sed -n '1,40p' '$D/stacks-gdb/stacks.md'"
# The first stack frame outside libssl: its library, offset, and (from the library's
# .eh_frame unwind table) the start of the function it's in.
read -r LIB OFF FN < <(python3 - "$D/stacks-gdb/stacks.jsonl" <<'PY'
import json, sys
r = next(r for r in map(json.loads, open(sys.argv[1])) if r.get("kind") == "http1")
f = next(f for f in r["frames"] if f.get("object") == r["caller_object"])
print(r["caller_object"], f["file_offset"], r["caller_function_offset"] or "none")
PY
)
note "Caller: \`$(basename "$LIB")@$OFF\`, inside the function that starts at file offset \`$FN\` (from .eh_frame). The 5 bytes before a return address are the call:"
cmd "objdump -d --start-address=\$(( $OFF - 5 )) --stop-address=$OFF '$LIB' | tail -1"
note "Ghidra (through REA) decompiles that function from its real start:"
cmd "timeout 900 rea decompile '$LIB' --file-offset=$FN --provider ghidra --json > '$D/decompile.json' 2> '$D/decompile.err'; python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); r=d[\"raw_result\"]; print(r[\"value\"][:3000]); print(\"limitations:\", r.get(\"limitations\") or \"none\"); print(\"selection:\", r.get(\"selection\"))' '$D/decompile.json'"
cmd "bash scripts/tls_stacks.sh --engine bpftrace --count 3 --duration 30 --out '$D/stacks-bpftrace' -- curl -s --http1.1 -o /dev/null https://www.iana.org/"
cmd "timeout 900 capa -q /usr/bin/curl | sed -n '1,40p'"

# --------------------------------------------------------------------------------------
log "3. wget: YARA picks the module (GnuTLS), --gnutls captures it"
D="$OUT/3-wget"; mkdir -p "$D"
cmd "yara -w rules/yara/tls_libraries.yar \$(ldd /usr/bin/wget | awk '/gnutls/{print \$3}')"
bash scripts/capture.sh --gnutls --duration 20 --filter 'tcp port 443' --out "$D/captures" > "$D/capture.log" 2>&1 &
CAP=$!; sleep 6
wget -q -O /dev/null 'https://www.iana.org/domains/reserved?probe=wget'
wait $CAP
note "Captured with: \`sudo bash scripts/capture.sh --gnutls --duration 20 --filter 'tcp port 443'\` while wget ran."
cmd "python3 scripts/requests_from_pcap.py '$(first_pcap "$D")' --summary"

# --------------------------------------------------------------------------------------
log "4. Memory: a request held by a live process"
D="$OUT/4-memory"; mkdir -p "$D"
bash scripts/capture.sh --duration 15 --filter 'tcp port 443' --out "$D/captures" > "$D/capture.log" 2>&1 &
CAP=$!; sleep 5
# openssl s_client sends one request and keeps the connection (and its buffers) open.
( printf 'GET /walkthrough/memory-probe HTTP/1.1\r\nHost: example.com\r\nX-Walkthrough-Probe: 1\r\n\r\n'; sleep 120 ) \
  | openssl s_client -quiet -connect example.com:443 -servername example.com > /dev/null 2>&1 &
sleep 4
SPID="$(pgrep -n -x openssl)"
wait $CAP
PCAP="$(first_pcap "$D")"
python3 scripts/requests_from_pcap.py "$PCAP" > "$D/requests.jsonl"
python3 scripts/yara_from_requests.py "$D/requests.jsonl" > "$D/hunt.yar"
mkdir -p "$D/trace" && cp "$D/requests.jsonl" "$D/hunt.yar" "$D/trace/"
note "openssl s_client (pid $SPID) sent \`GET /walkthrough/memory-probe\` to example.com; the capture saw it:"
cmd "python3 scripts/requests_from_pcap.py '$PCAP' --summary"
cmd "bash scripts/memory.sh scan --pid $SPID --trace '$D/trace'"
cmd "bash scripts/memory.sh dump --pid $SPID --out '$D/mem'"
cmd "bash scripts/memory.sh hunt '$D/mem/core.$SPID' --trace '$D/trace'"
kill "$SPID" 2>/dev/null

# --------------------------------------------------------------------------------------
if [[ $WIN -eq 1 && -d /mnt/c/Windows/System32 ]]; then
  log "5. Windows binaries from the C: drive: symbols, capa, FLOSS"
  D="$OUT/5-windows"; mkdir -p "$D"
  cp /mnt/c/Windows/System32/curl.exe "$D/curl.exe"
  cmd "python3 scripts/fetch_pdb.py '$D/curl.exe' /mnt/c/Windows/System32/winhttp.dll /mnt/c/Windows/System32/kernel32.dll"
  cmd "timeout 900 capa -q '$D/curl.exe' | sed -n '1,45p'"
  cmd "timeout 900 floss -q --only decoded stack tight -- '$D/curl.exe' | head -30"
fi

{ echo; echo "---"; echo "Everything above ran on this machine; outputs are in the numbered folders next to this file."; } >> "$S"
if [[ -n "$COPY" ]]; then
  mkdir -p "$COPY" && cp -r "$OUT"/. "$COPY"/ && echo "copied to $COPY"
fi
echo; echo "Results: $OUT (SUMMARY.md)"
