#!/usr/bin/env bash
# scripts/tls_stacks.sh - catch every TLS write in a process and record WHO made it:
# the call stack at the moment the plaintext is handed to the TLS library.
#
# ecapture (capture.sh) tells you WHAT left. This tells you which function sent it,
# straight from the running program, with no source and no decompiling. It's the Linux
# equivalent of setting a breakpoint on the send path in a Windows debugger
# (OllyDbg / x64dbg / WinDbg) and reading the stack.
#
# Two engines:
#   gdb       (default) breakpoints on the TLS write functions, a full backtrace at each,
#             symbols from the binary, its debug files, or debuginfod (DEBUGINFOD_URLS).
#             The target pauses briefly at each write; fine for analysis, not production.
#   bpftrace  uprobes + ustack: no pausing, lower overhead. Symbols come from the
#             binaries' own symbol tables only (no debuginfod), so stripped code shows
#             as addresses. Needs root and a kernel with uprobes + BTF (Ubuntu, WSL2).
#
# Hooked functions (whichever the process has loaded):
#   OpenSSL / BoringSSL   SSL_write, SSL_write_ex
#   GnuTLS                gnutls_record_send
#   NSS                   PR_Write (also fires for plain sockets; NSS apps only)
#   Go crypto/tls         crypto/tls.(*Conn).Write   (gdb engine; --go)
#
# What is recorded: function, byte count, a classification of the buffer (an HTTP/1.x
# request line with the query string removed, an HTTP/2 preface/frame, or "other"), and
# the stack. Buffer CONTENTS are not kept unless you pass --preview N (bytes, hex+text),
# because they hold tokens and personal data. Output folder is created mode 700.
#
# Usage:
#   sudo bash scripts/tls_stacks.sh --pid 4242 --count 20 --out stacks
#   sudo bash scripts/tls_stacks.sh --out stacks -- curl -s https://example.com
#   sudo bash scripts/tls_stacks.sh --engine bpftrace --pid 4242 --duration 30 --out stacks
#   sudo bash scripts/tls_stacks.sh --go --pid 4242 --out stacks        # Go program
# Then:  python3 scripts/tls_stacks.py stacks/raw.log > stacks/stacks.jsonl  (done for you)

# shellcheck disable=SC2016  # $rsi, $retoolkit_hits etc. are gdb syntax, written literally
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ENGINE=gdb PID="" COUNT=50 DURATION=60 OUT="" PREVIEW=0 GO=0
CMD=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --engine) ENGINE="$2"; shift ;;
    --pid) PID="$2"; shift ;;
    --count) COUNT="$2"; shift ;;
    --duration) DURATION="$2"; shift ;;
    --out) OUT="$2"; shift ;;
    --preview) PREVIEW="$2"; shift ;;
    --go) GO=1 ;;
    --) shift; CMD=("$@"); break ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
[[ -n "$OUT" ]] || { echo "--out DIR is required" >&2; exit 2; }
[[ -n "$PID" || ${#CMD[@]} -gt 0 ]] || { echo "give --pid PID or -- command [args]" >&2; exit 2; }
[[ "$COUNT" =~ ^[0-9]+$ && "$DURATION" =~ ^[0-9]+$ && "$PREVIEW" =~ ^[0-9]+$ ]] || { echo "--count, --duration, --preview take numbers" >&2; exit 2; }
if [[ -n "$PID" ]]; then
  [[ "$PID" =~ ^[0-9]+$ && -d "/proc/$PID" ]] || { echo "no such process: $PID" >&2; exit 2; }
fi
umask 077
mkdir -p "$OUT"
RAW="$OUT/raw.log"
# Bytes to read from each buffer: enough to classify it (request line), or the preview.
GRAB=$(( PREVIEW > 96 ? PREVIEW : 96 ))
case "$(uname -m)" in
  x86_64)  A_BUF='$rsi' A_LEN='$rdx' GO_BUF='$rbx' GO_LEN='$rcx' ;;    # SysV / Go ABIInternal
  aarch64) A_BUF='$x1'  A_LEN='$x2'  GO_BUF='$x1'  GO_LEN='$x2' ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac

if [[ "$ENGINE" == gdb ]]; then
  command -v gdb >/dev/null || { echo "gdb missing: sudo apt-get install gdb (or scripts/setup_re.sh)" >&2; exit 1; }
  GDBS="$OUT/hooks.gdb"
  {
    echo "set pagination off"
    echo "set confirm off"
    echo "set print frame-arguments none"
    echo "set breakpoint pending on"
    # debuginfod fetches debug info for system libraries when DEBUGINFOD_URLS is set.
    if [[ -n "${DEBUGINFOD_URLS:-}" ]]; then echo "set debuginfod enabled on"; else echo "set debuginfod enabled off"; fi
    echo "set \$retoolkit_hits = 0"
    hook() {  # hook FUNCTION BUF_EXPR LEN_EXPR
      # Each hit prints a marker line, the first GRAB bytes as hex, and a backtrace,
      # then continues. After COUNT hits gdb detaches and the program carries on.
      printf 'break %s\ncommands\nsilent\nset $retoolkit_hits = $retoolkit_hits + 1\n' "$1"
      printf 'printf "@@HIT fn=%s len=%%lu tid=%%d\\n", (unsigned long)(%s), $_thread\n' "$1" "$3"
      # On the first hit, record the memory map so stack addresses can be turned into
      # library@file-offset (what rea decompile --file-offset and Ghidra take).
      printf 'if $retoolkit_hits == 1\n  printf "@@MAPS\\n"\n  info proc mappings\n  printf "@@MAPSEND\\n"\nend\n'
      printf 'if (%s) > 0\n  x/%dxb %s\nend\n' "$3" "$GRAB" "$2"
      printf 'printf "@@BT\\n"\nbt 40\nprintf "@@END\\n"\n'
      printf 'if $retoolkit_hits >= %d\n  detach\n  quit\nend\ncontinue\nend\n' "$COUNT"
    }
    if [[ $GO -eq 1 ]]; then
      hook "'crypto/tls.(*Conn).Write'" "$GO_BUF" "$GO_LEN"
    else
      hook SSL_write "$A_BUF" "$A_LEN"
      hook SSL_write_ex "$A_BUF" "$A_LEN"
      hook gnutls_record_send "$A_BUF" "$A_LEN"
      hook PR_Write "$A_BUF" "$A_LEN"
    fi
    if [[ -n "$PID" ]]; then echo "continue"; else echo "run"; fi
  } > "$GDBS"
  echo "gdb: hooking TLS writes (up to $COUNT hits or ${DURATION}s); log: $RAW"
  set +e
  if [[ -n "$PID" ]]; then
    # SIGINT at the deadline interrupts gdb; -batch then quits, which DETACHES from an
    # attached process (it keeps running). We never kill the target.
    timeout -s INT -k 10 "$DURATION" gdb -q -nx -batch -p "$PID" -x "$GDBS" > "$RAW" 2>&1
  else
    timeout -s INT -k 10 "$DURATION" gdb -q -nx -batch -x "$GDBS" --args "${CMD[@]}" > "$RAW" 2>&1
  fi
  set -e
  [[ -n "$PID" && ! -d "/proc/$PID" ]] && echo "note: process $PID has exited (it may have finished on its own)"
elif [[ "$ENGINE" == bpftrace ]]; then
  command -v bpftrace >/dev/null || { echo "bpftrace missing: sudo apt-get install bpftrace" >&2; exit 1; }
  [[ $EUID -eq 0 ]] || { echo "bpftrace needs root" >&2; exit 1; }
  [[ $GO -eq 0 ]] || { echo "--go is gdb-only (Go's register ABI and stack moves defeat uprobe arguments)" >&2; exit 2; }
  if [[ ${#CMD[@]} -gt 0 ]]; then
    "${CMD[@]}" & PID=$!
    sleep 0.2
  fi
  # Find the TLS libraries this process has mapped, so uprobes attach to the right file.
  mapfile -t LIBS < <(awk '{print $6}' "/proc/$PID/maps" | grep -E '/lib(ssl|gnutls|nss3|nspr4)[^/]*\.so' | sort -u)
  EXE="$(readlink -f "/proc/$PID/exe")"
  PROBES=()
  for lib in "${LIBS[@]}" "$EXE"; do
    for fn in SSL_write SSL_write_ex gnutls_record_send PR_Write; do
      if nm -D --defined-only "$lib" 2>/dev/null | awk '{print $3}' | grep -qx "$fn"; then PROBES+=("uprobe:$lib:$fn"); fi
    done
  done
  [[ ${#PROBES[@]} -gt 0 ]] || { echo "no TLS write functions found in $EXE or its libraries" >&2; exit 1; }
  BT="$OUT/hooks.bt"
  {
    printf '%s\n' "$(IFS=,; echo "${PROBES[*]}")"
    printf '/pid == %d/\n{\n' "$PID"
    printf '  printf("@@HIT fn=%%s len=%%lu tid=%%d\\n", func, (uint64)arg2, tid);\n'
    printf '  printf("@@BUF %%r\\n", buf(arg1, %d));\n' "$GRAB"
    printf '  printf("@@BT\\n"); print(ustack(perf, 40)); printf("@@END\\n");\n'
    printf '  @hits = @hits + 1; if (@hits >= %d) { exit(); }\n}\n' "$COUNT"
    printf 'interval:s:%d { exit(); }\nEND { clear(@hits); }\n' "$DURATION"
  } > "$BT"
  echo "bpftrace: ${#PROBES[@]} probe(s) on pid $PID (up to $COUNT hits or ${DURATION}s); log: $RAW"
  # The memory map first, so stack addresses can be turned into library@file-offset.
  sed 's/^/@@MAP /' "/proc/$PID/maps" > "$RAW"
  set +e
  BPFTRACE_MAX_STRLEN=200 bpftrace "$BT" >> "$RAW" 2>&1
  set -e
  if [[ ${#CMD[@]} -gt 0 ]]; then wait "$PID" 2>/dev/null || true; fi
else
  echo "--engine is gdb or bpftrace" >&2; exit 2
fi

if [[ -n "$PID" && -e "/proc/$PID/exe" ]]; then EXE="$(readlink -f "/proc/$PID/exe")";
elif [[ ${#CMD[@]} -gt 0 ]]; then EXE="$(readlink -f "$(command -v "${CMD[0]}")" 2>/dev/null || echo "${CMD[0]}")"; fi
python3 "$HERE/tls_stacks.py" "$RAW" --preview "$PREVIEW" --out "$OUT" ${EXE:+--exe "$EXE"}
# raw.log holds buffer bytes (possibly tokens). Keep it only when a preview was asked for;
# tls_stacks.py has already copied the engine's own messages to diagnostics.log.
[[ $PREVIEW -gt 0 ]] || rm -f "$RAW"
exit 0
