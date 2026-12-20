#!/usr/bin/env bash
# scripts/memory.sh - memory analysis hooks: live process scans, process dumps, and
# Volatility 3 on full memory images.
#
#   scan  --pid PID [--trace DIR] [--rules FILE...]
#         YARA straight against a running process's memory (yara takes a PID). Runs the
#         repo's rule sets plus, with --trace, the hunt rule built from that capture
#         (DIR/hunt.yar): "is the code or data that talked to X in this process now?"
#   dump  --pid PID --out DIR
#         A core file of the running process with gdb's gcore (the process is paused for
#         the copy, then continues), plus its memory map. Mode 600: it holds everything
#         the process held, keys and tokens included.
#   hunt  CORE --trace DIR [--preview N]
#         Where the capture's hosts, paths, header and field names sit in that memory,
#         by address and region (mem_hunt.py).
#   vol   IMAGE --out DIR [--os windows|linux] [--trace DIR] [--symbols DIR]
#         Volatility 3 on a full memory image (from a VM snapshot, LiME, AVML, winpmem,
#         DumpIt...): process list, command lines and network connections, saved as
#         JSON; with --trace, connections to the capture's destination IPs are flagged.
#         Windows images: Volatility fetches kernel symbols from Microsoft's symbol
#         server itself. Linux images: you need a symbol table (ISF) for that exact
#         kernel (--symbols DIR holding linux/<name>.json.xz); see docs/memory.md.
#
# Needs root (or ptrace rights over the target) for scan and dump.
#
# Examples:
#   sudo bash scripts/memory.sh scan --pid 4242 --trace trace
#   sudo bash scripts/memory.sh dump --pid 4242 --out mem
#   python3 ... or: bash scripts/memory.sh hunt mem/core.4242 --trace trace
#   bash scripts/memory.sh vol win10.raw --os windows --out vol --trace trace

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RULES_DIR="$HERE/../rules/yara"
cmd="${1:-}"; shift || true

need() { command -v "$1" >/dev/null || { echo "$1 missing: $2" >&2; exit 1; }; }
pid_ok() { [[ "$1" =~ ^[0-9]+$ && -d "/proc/$1" ]] || { echo "no such process: $1" >&2; exit 2; }; }

case "$cmd" in
  scan)
    PID="" TRACE="" RULES=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --pid) PID="$2"; shift ;; --trace) TRACE="$2"; shift ;;
        --rules) RULES+=("$2"); shift ;; *) echo "unknown option: $1" >&2; exit 2 ;;
      esac; shift
    done
    pid_ok "$PID"
    YARA="$(command -v yara || command -v yr || true)"
    [[ -n "$YARA" ]] || { echo "yara missing: sudo apt-get install yara" >&2; exit 1; }
    [[ ${#RULES[@]} -gt 0 ]] || mapfile -t RULES < <(ls "$RULES_DIR"/*.yar)
    [[ -n "$TRACE" && -s "$TRACE/hunt.yar" ]] && RULES+=("$TRACE/hunt.yar")
    echo "YARA on pid $PID ($(tr '\0\n' '  ' < "/proc/$PID/cmdline" | cut -c1-80)), ${#RULES[@]} rule file(s):"
    # No -s: matched strings would print secret values. Rule names say enough to act on.
    out="$("$YARA" -w "${RULES[@]}" "$PID" 2>&1)" || { echo "$out" >&2; exit 1; }
    if [[ -n "$out" ]]; then while IFS= read -r l; do echo "  $l"; done <<<"$out"; else echo "  no matches"; fi
    ;;
  dump)
    PID="" OUT=""
    while [[ $# -gt 0 ]]; do
      case "$1" in --pid) PID="$2"; shift ;; --out) OUT="$2"; shift ;; *) echo "unknown option: $1" >&2; exit 2 ;; esac; shift
    done
    pid_ok "$PID"; [[ -n "$OUT" ]] || { echo "--out DIR required" >&2; exit 2; }
    need gcore "sudo apt-get install gdb"
    umask 077; mkdir -p "$OUT"
    cp "/proc/$PID/maps" "$OUT/maps.$PID"
    echo "gcore: pausing pid $PID for the copy..."
    gcore -o "$OUT/core" "$PID" > "$OUT/gcore.log" 2>&1 || { cat "$OUT/gcore.log" >&2; exit 1; }
    chmod 600 "$OUT"/core.*
    echo "  $(wc -c < "$OUT/core.$PID") bytes  $OUT/core.$PID"
    echo "  next: bash scripts/memory.sh hunt $OUT/core.$PID --trace <trace dir>"
    ;;
  hunt)
    CORE="${1:?core file}"; shift
    TRACE="" EXTRA=()
    while [[ $# -gt 0 ]]; do
      case "$1" in --trace) TRACE="$2"; shift ;; *) EXTRA+=("$1") ;; esac; shift
    done
    ARGS=()
    [[ -n "$TRACE" ]] && ARGS+=(--requests "$TRACE/requests.jsonl")
    python3 "$HERE/mem_hunt.py" "$CORE" "${ARGS[@]}" "${EXTRA[@]}"
    ;;
  vol)
    IMAGE="${1:?memory image}"; shift
    OUT="" OSNAME="" TRACE="" SYMS=()
    while [[ $# -gt 0 ]]; do
      case "$1" in --out) OUT="$2"; shift ;; --os) OSNAME="$2"; shift ;; --trace) TRACE="$2"; shift ;;
        --symbols) SYMS=(-s "$2"); shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;; esac; shift
    done
    [[ -n "$OUT" ]] || { echo "--out DIR required" >&2; exit 2; }
    need vol "pipx install volatility3 (or scripts/setup_re.sh --only memory)"
    umask 077; mkdir -p "$OUT"
    if [[ -z "$OSNAME" ]]; then
      # banners.Banners finds Linux kernel banners; Windows images have none.
      if vol -q "${SYMS[@]}" -f "$IMAGE" banners.Banners 2>/dev/null | grep -q "Linux version"; then OSNAME=linux; else OSNAME=windows; fi
      echo "image looks like: $OSNAME (override with --os)"
    fi
    if [[ "$OSNAME" == windows ]]; then PLUGINS=(windows.info windows.pslist windows.cmdline windows.netscan)
    else PLUGINS=(linux.pslist linux.psaux linux.sockstat); fi
    okcount=0
    for p in "${PLUGINS[@]}"; do
      printf '  %-18s ' "$p"
      if vol -q "${SYMS[@]}" -r json -f "$IMAGE" "$p" > "$OUT/$p.json" 2> "$OUT/$p.err"; then
        echo "ok"; okcount=$((okcount + 1))
      else
        echo "failed: $(grep -m1 -iE 'unsatisfied|error|symbol' "$OUT/$p.err" | cut -c1-90)"
      fi
    done
    if [[ $okcount -eq 0 ]]; then
      echo "No plugin ran. Linux images need a symbol table for that exact kernel (--symbols DIR); see docs/memory.md." >&2
      exit 1
    fi
    ARGS=("$OUT")
    [[ -n "$TRACE" ]] && ARGS+=(--requests "$TRACE/requests.jsonl")
    python3 "$HERE/vol_net.py" "${ARGS[@]}"
    ;;
  *)
    sed -n '2,32p' "$0"; exit 2 ;;
esac
