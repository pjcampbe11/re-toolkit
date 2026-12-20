#!/usr/bin/env bash
# tests/fixtures/make_fixture.sh
#
# Rebuilds tests/fixtures/demo_tls_dsb.pcapng, the capture the tests read.
#
# Why this file is shaped like ecapture output:
#   ecapture's pcap/pcapng mode writes the ENCRYPTED packets plus the TLS
#   session secrets in a pcapng Decryption Secrets Block (DSB). Wireshark and
#   tshark read the DSB and decrypt automatically. This script produces the
#   same thing without eBPF: Node writes its TLS keys to a keylog file
#   (--tls-keylog), dumpcap records loopback, and editcap injects the keys
#   into the capture as a DSB.
#
# Requirements: node 18+, openssl, dumpcap and editcap (both ship with
# tshark/Wireshark), and permission to capture on loopback (root, or the
# wireshark group with dumpcap capabilities).
#
# Run from the repo root:  bash tests/fixtures/make_fixture.sh

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/demo_tls_dsb.pcapng"
PORT="${DEMO_PORT:-8443}"
WORK="$(mktemp -d)"
# Always clean up the temp dir and any background process we started.
cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  if [[ -n "${CAP_PID:-}" ]]; then kill "$CAP_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

for tool in node openssl dumpcap editcap; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done

# 1. Throwaway self-signed cert. Lives only in $WORK and is deleted on exit.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=demo.test" \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1

# 2. Start the loopback server.
FIXTURE_KEY="$WORK/key.pem" FIXTURE_CERT="$WORK/cert.pem" DEMO_PORT="$PORT" \
  node "$HERE/fixture_server.js" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

# 3. Start recording loopback, filtered to the fixture port only.
dumpcap -q -i lo -f "tcp port $PORT" -w "$WORK/raw.pcapng" >"$WORK/dumpcap.log" 2>&1 &
CAP_PID=$!

# Give the server and capture a moment to come up.
for _ in $(seq 1 50); do
  grep -q listening "$WORK/server.log" 2>/dev/null && break
  sleep 0.1
done
sleep 1

# 4. Run the demo app. --tls-keylog writes NSS-format session secrets, the
#    same format ecapture writes in keylog mode.
DEMO_PORT="$PORT" node --tls-keylog="$WORK/keys.log" "$HERE/demo-app/src/main.js"

# 5. Stop capturing (SIGINT lets dumpcap flush), then stop the server.
sleep 1
kill -INT "$CAP_PID"; wait "$CAP_PID" 2>/dev/null || true; CAP_PID=""
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""

# 6. Embed the keys as a Decryption Secrets Block, like ecapture's pcapng mode.
editcap --inject-secrets "tls,$WORK/keys.log" "$WORK/raw.pcapng" "$OUT"

echo "wrote $OUT ($(wc -c <"$OUT") bytes, $(wc -l <"$WORK/keys.log") key lines embedded)"
