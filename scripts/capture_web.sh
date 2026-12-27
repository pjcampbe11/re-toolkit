#!/usr/bin/env bash
# scripts/capture_web.sh - capture a browser (or any proxy-aware app) running on ANOTHER
# machine: Windows next to WSL2, the laptop you SSH from, the host of a container.
#
# eBPF capture (capture.sh) only sees programs on this box. A browser on Windows never
# sends a packet through WSL2 or your cloud VM, so this script gives it a path that does:
#
#   browser (Windows, SSLKEYLOGFILE set) --proxy--> this box --TLS, untouched--> site
#                                                   ^ the proxy records this leg
#
# Default: scripts/tunnel_proxy.py on 127.0.0.1:8080, recording every tunnel straight
# into upstream.pcap. No root, no tcpdump, nothing dropped. The browser reaches the port
# through WSL2's localhost forwarding, a container's -p 127.0.0.1:8080:8080, or an SSH
# forward (capture-web.ps1 -SshTunnel sets that up: ssh -L 8080:127.0.0.1:8080).
#
# The proxy never decrypts anything (no CA; the real certificate reaches the browser).
# The browser's TLS key log does the decrypting later: windows/capture-web.ps1 writes it
# and copies it into the case folder. Then:
#   bash scripts/trace_web.sh CASE_DIR
#
# Output (folder mode 700, files 600; owned by you when run with sudo):
#   CASE/upstream.pcap    the proxied TLS streams, as TCP packets with the real addresses
#   CASE/tunnels.jsonl    one line per connection: host, port, bytes each way
#   CASE/manifest.json    when, where, mode, sha256
#   CASE/keys.log         copied in by capture-web.ps1 (or you); not created here
#   CASE/wire.pcap        only with --tcpdump: the same leg as the NIC saw it
#
# Usage:
#   bash scripts/capture_web.sh                              # proxy on 127.0.0.1:8080
#   bash scripts/capture_web.sh --case ~/cases/web1          # fixed folder name
#   bash scripts/capture_web.sh --listen 0.0.0.0 --allow-remote   # inside a container
#   sudo bash scripts/capture_web.sh --tcpdump               # also keep a NIC capture
#   sudo bash scripts/capture_web.sh --no-proxy              # tcpdump only (ssh -D, LAN gateway)
#   bash scripts/capture_web.sh --dry-run                    # print what would run
# Options:
#   --case DIR       case folder (default: cases/web-<UTC timestamp>)
#   --port N         proxy port (default 8080)
#   --listen ADDR    proxy bind address (default 127.0.0.1)
#   --allow-remote   needed with a non-loopback --listen (anyone reaching it can use it)
#   --tcpdump        also record the NIC with tcpdump into wire.pcap (root)
#   --no-proxy       no proxy: tcpdump the box's traffic into upstream.pcap (root). For
#                    `ssh -D` from the browser side, or a box the traffic is routed through
#   -i IFACE         tcpdump interface (default: any)
#   --filter BPF     tcpdump filter (default: tcp port 443 or tcp port 80)
#   --duration N     stop after N seconds (default: Ctrl-C)
#   --dry-run        print the commands, run nothing
# Run only against sites and apps you're authorised to test.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE=""; PORT=8080; LISTEN=127.0.0.1; ALLOW_REMOTE=0; PROXY=1; TCPDUMP=0; IFACE=any
FILTER="tcp port 443 or tcp port 80"; DURATION=""; DRY=0

usage() { sed -n '2,49p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --case)         CASE="$2"; shift 2 ;;
    --port)         PORT="$2"; shift 2 ;;
    --listen)       LISTEN="$2"; shift 2 ;;
    --allow-remote) ALLOW_REMOTE=1; shift ;;
    --tcpdump)      TCPDUMP=1; shift ;;
    --no-proxy)     PROXY=0; TCPDUMP=1; shift ;;
    -i|--iface)     IFACE="$2"; shift 2 ;;
    --filter)       FILTER="$2"; shift 2 ;;
    --duration)     DURATION="$2"; shift 2 ;;
    --dry-run)      DRY=1; shift ;;
    -h|--help)      usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

for v in "$PORT" "$DURATION"; do
  [[ -z "$v" || "$v" =~ ^[0-9]+$ ]] || { echo "port and duration must be numbers" >&2; exit 1; }
done
if [[ $PROXY -eq 1 && $TCPDUMP -eq 1 && ( "$PORT" == 443 || "$PORT" == 80 ) && "$FILTER" == "tcp port 443 or tcp port 80" ]]; then
  # The browser->proxy leg would match the default filter and be recorded twice.
  echo "pick a proxy port other than 80/443, or pass your own --filter" >&2; exit 1
fi
if [[ $PROXY -eq 1 && "$LISTEN" != 127.* && "$LISTEN" != "::1" && "$LISTEN" != localhost && $ALLOW_REMOTE -eq 0 ]]; then
  echo "--listen $LISTEN is reachable from other machines; add --allow-remote if you mean it" >&2; exit 1
fi
[[ -n "$CASE" ]] || CASE="cases/web-$(date -u +%Y%m%dT%H%M%SZ)"

PROXY_CMD=(python3 "$HERE/tunnel_proxy.py" --listen "$LISTEN" --port "$PORT"
           --log "$CASE/tunnels.jsonl" --pcap "$CASE/upstream.pcap")
[[ $ALLOW_REMOTE -eq 1 ]] && PROXY_CMD+=(--allow-remote)
WIRE="$CASE/wire.pcap"; [[ $PROXY -eq 0 ]] && WIRE="$CASE/upstream.pcap"
# -s 0: whole packets. -B 32768: a 32 MiB kernel buffer (the 2 MiB default drops packets
# during a fast page load). -Z root: tcpdump normally drops to the "tcpdump" user before
# opening the file, which then can't write into a private folder.
TCPDUMP_CMD=(tcpdump -i "$IFACE" -s 0 -B 32768 -n -Z root -w "$WIRE" "$FILTER")

if [[ $DRY -eq 1 ]]; then
  if [[ $PROXY -eq 1 ]]; then printf 'would run:'; printf ' %q' "${PROXY_CMD[@]}"; echo; fi
  if [[ $TCPDUMP -eq 1 ]]; then printf 'would run:'; printf ' %q' "${TCPDUMP_CMD[@]}"; echo; fi
  exit 0
fi

if [[ $TCPDUMP -eq 1 ]]; then
  [[ $EUID -eq 0 ]] || { echo "tcpdump needs root: re-run with sudo (or drop --tcpdump / --no-proxy)" >&2; exit 1; }
  command -v tcpdump >/dev/null || { echo "tcpdump not found: sudo apt-get install -y tcpdump" >&2; exit 1; }
fi

umask 077
mkdir -p "$CASE"
chmod 700 "$CASE" 2>/dev/null || true
# Under sudo, hand the folder to the person who ran it, so scp/cp of keys.log works.
OWNER="${SUDO_USER:-}"
if [[ -n "$OWNER" ]]; then chown "$OWNER": "$CASE"; fi
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

TCPDUMP_PID=""; PROXY_PID=""
finish() {
  trap - EXIT INT TERM
  local pid _
  for pid in $PROXY_PID $TCPDUMP_PID; do kill -TERM "$pid" 2>/dev/null || true; done
  # Up to 10 s each to flush and exit, then make sure they're gone.
  for pid in $PROXY_PID $TCPDUMP_PID; do
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    kill -KILL "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  local size=0 sha=""
  if [[ -f "$CASE/upstream.pcap" ]]; then
    size="$(wc -c < "$CASE/upstream.pcap" | tr -d ' ')"
    sha="$(sha256sum "$CASE/upstream.pcap" | awk '{print $1}')"
  fi
  python3 - "$CASE/manifest.json" "$STARTED" "$size" "$sha" "$PROXY" "$LISTEN:$PORT" "$TCPDUMP" "$IFACE" "$FILTER" <<'PY'
import json, socket, sys, time
out, started, size, sha, proxy, addr, tcpdump, iface, filt = sys.argv[1:]
json.dump({
    "kind": "web",
    "started": started,
    "stopped": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "host": socket.gethostname(),
    "mode": "recording proxy" if proxy == "1" else "tcpdump only (ssh -D or routed)",
    "proxy": addr if proxy == "1" else None,
    "tcpdump": {"interface": iface, "filter": filt} if tcpdump == "1" else None,
    "pcap": "upstream.pcap",
    "pcap_bytes": int(size),
    "pcap_sha256": sha,
    "keylog": "keys.log (copied in by capture-web.ps1)",
}, open(out, "w"), indent=2)
PY
  if [[ -n "$OWNER" ]]; then chown -R "$OWNER": "$CASE"; fi
  echo
  if [[ $TCPDUMP -eq 1 ]]; then
    local dropped
    dropped="$(grep -oE '[0-9]+ packets dropped by kernel' "$CASE/tcpdump.log" 2>/dev/null | grep -oE '^[0-9]+' || echo 0)"
    if [[ "${dropped:-0}" -gt 0 ]]; then
      echo "WARNING: tcpdump: the kernel dropped $dropped packets; some responses will be incomplete." >&2
    fi
  fi
  if [[ "$size" -le 24 ]]; then
    echo "WARNING: nothing recorded in $CASE." >&2
    echo "  Check that the browser really used the proxy (capture-web.ps1 says 'proxy ... is up')." >&2
  else
    echo "Saved $CASE ($size bytes)."
    if [[ -f "$CASE/keys.log" ]]; then echo "keys.log is already there. Next:"
    else echo "Copy the browser's keys.log into $CASE (capture-web.ps1 -SendTo does it), then:"; fi
    echo "  bash scripts/trace_web.sh $CASE"
  fi
}
trap finish EXIT INT TERM

if [[ $TCPDUMP -eq 1 ]]; then
  "${TCPDUMP_CMD[@]}" 2>"$CASE/tcpdump.log" &
  TCPDUMP_PID=$!
  sleep 1
  kill -0 "$TCPDUMP_PID" 2>/dev/null || { cat "$CASE/tcpdump.log" >&2; echo "tcpdump failed to start" >&2; exit 1; }
fi
if [[ $PROXY -eq 1 ]]; then
  "${PROXY_CMD[@]}" >/dev/null 2>"$CASE/proxy.log" &
  PROXY_PID=$!
  sleep 1
  kill -0 "$PROXY_PID" 2>/dev/null || { cat "$CASE/proxy.log" >&2; echo "proxy failed to start" >&2; exit 1; }
  echo "Proxy:   http://$LISTEN:$PORT  (also socks5://$LISTEN:$PORT), recording to $CASE/upstream.pcap"
else
  echo "No proxy. On the browser's machine: ssh -N -D 1080 ${OWNER:-$(id -un)}@$(hostname)"
fi
echo "Case:    $CASE"
[[ $TCPDUMP -eq 1 ]] && echo "tcpdump: -i $IFACE '$FILTER' -> $WIRE"
echo "Browse now (windows/capture-web.ps1). Ctrl-C here when done."

if [[ -n "$DURATION" ]]; then
  sleep "$DURATION" & wait $! || true
else
  # Wait for Ctrl-C (it lands in finish()). `wait` returns when the signal arrives.
  wait || true
fi
