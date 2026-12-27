#!/usr/bin/env bash
# scripts/doctor.sh - check that this Linux host can run every part of RE Toolkit.
#
# Read-only. Installs nothing, changes nothing, never prints secret values.
#
# Each check prints PASS, WARN, FAIL or SKIP:
#   FAIL  a required piece is missing or too old; the step that needs it won't work
#   WARN  optional piece missing (Ghidra/IDA/Hopper, YARA, VirusTotal key), or a
#         capture-time requirement that only matters on the capture host
#   SKIP  not checked (for example, capture checks when not running as root)
#
# Exit code: 0 if no FAIL, 1 otherwise. Safe to run in CI.
#
# Usage:  bash scripts/doctor.sh            # everything
#         bash scripts/doctor.sh --analysis # skip capture-host checks (analysis box only)
#         bash scripts/doctor.sh --re       # also check the RE workbench (setup_re.sh)
#         (flags combine: --analysis --re)

set -uo pipefail   # no -e: every check must run even if an earlier one fails

ANALYSIS_ONLY=0 RE=0
for arg in "$@"; do
  case "$arg" in
    --analysis) ANALYSIS_ONLY=1 ;;
    --re) RE=1 ;;
    *) echo "unknown option: $arg (use --analysis and/or --re)" >&2; exit 2 ;;
  esac
done

FAILS=0
# Colour only when writing to a terminal, so logs and CI output stay clean.
if [[ -t 1 ]]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'; else G=; Y=; R=; D=; N=; fi

pass() { printf '  %sPASS%s  %-22s %s\n' "$G" "$N" "$1" "$2"; }
warn() { printf '  %sWARN%s  %-22s %s\n' "$Y" "$N" "$1" "$2"; }
fail() { printf '  %sFAIL%s  %-22s %s\n' "$R" "$N" "$1" "$2"; FAILS=$((FAILS + 1)); }
skip() { printf '  %sSKIP%s  %-22s %s\n' "$D" "$N" "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }

# version_ge A B -> true if version A >= B, comparing dotted numbers field by field.
# Pure bash on purpose: Ubuntu 26.04 ships the Rust coreutils (uutils) by default, and
# not depending on GNU-only flags (sort -V and friends) keeps this the same everywhere.
version_ge() {
  local IFS=. i
  local -a a b
  read -r -a a <<< "${1//[!0-9.]/}"
  read -r -a b <<< "${2//[!0-9.]/}"
  for ((i = 0; i < ${#a[@]} || i < ${#b[@]}; i++)); do
    local x=$((10#${a[i]:-0})) y=$((10#${b[i]:-0}))
    ((x > y)) && return 0
    ((x < y)) && return 1
  done
  return 0
}

echo "RE Toolkit doctor ($(date -u +%Y-%m-%dT%H:%M:%SZ))"

# ---------------------------------------------------------------------------------------
echo; echo "Host"
if [[ "$(uname -s)" != "Linux" ]]; then
  fail "os" "$(uname -s): this toolkit supports Linux only (ecapture needs eBPF)"
else
  distro="$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null)"
  pass "os" "${distro:-Linux}, kernel $(uname -r) $(uname -m)"
fi
# WSL2: Microsoft's kernel has eBPF and BTF, so capture works, but only for programs
# running INSIDE the WSL Linux VM. Windows apps don't go through it. Say so up front.
if grep -qi microsoft /proc/version 2>/dev/null; then
  if [[ -n "${WSL_INTEROP:-}" || -d /run/WSL ]]; then
    warn "wsl2" "WSL2 detected: capture sees Linux processes in WSL only, not Windows apps; for Windows browsers use capture_web.sh (docs/web-capture.md)"
  else
    warn "wsl" "WSL detected: WSL1 has no Linux kernel and can't run eBPF; convert with: wsl --set-version <distro> 2"
  fi
fi

# ---------------------------------------------------------------------------------------
if [[ $ANALYSIS_ONLY -eq 0 ]]; then
  echo; echo "Capture (ecapture, eBPF)"
  kver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+')"
  case "$(uname -m)" in
    x86_64)  need=4.18 ;;
    aarch64) need=5.5 ;;
    *)       need=99 ;;
  esac
  if version_ge "$kver" "$need"; then pass "kernel" "$kver (need >= $need on $(uname -m))"
  else fail "kernel" "$kver is older than $need, the ecapture minimum on $(uname -m)"; fi

  # BTF lets ecapture use its CO-RE build, which works across kernel versions.
  if [[ -r /sys/kernel/btf/vmlinux ]]; then pass "btf" "/sys/kernel/btf/vmlinux present (CO-RE mode)"
  else warn "btf" "no kernel BTF; ecapture needs its non-CO-RE build and kernel headers"; fi

  if have ecapture; then
    pass "ecapture" "$(ecapture --version 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1) at $(command -v ecapture)"
  else
    fail "ecapture" "not on PATH. See docs/setup.md#3-ecapture"
  fi

  if [[ $EUID -ne 0 ]]; then
    skip "bpf syscall" "run as root to test it (sudo bash scripts/doctor.sh)"
  elif have python3; then
    # Real test, not a guess: create (and close) one tiny BPF array map. Containers,
    # sandboxes and some VMs block bpf() even for root; this catches that before you
    # spend time on a capture that can't start.
    if python3 - <<'PY' 2>/dev/null
import ctypes, os, struct, sys
nr = {"x86_64": 321, "aarch64": 280}.get(os.uname().machine)
if nr is None:
    sys.exit(2)
libc = ctypes.CDLL(None, use_errno=True)
attr = struct.pack("IIII", 2, 4, 4, 1) + b"\0" * 56   # BPF_MAP_TYPE_ARRAY, 1 entry
buf = ctypes.create_string_buffer(attr, len(attr))
fd = libc.syscall(nr, 0, buf, len(attr))               # BPF_MAP_CREATE
if fd < 0:
    sys.exit(1)
os.close(fd)
PY
    then pass "bpf syscall" "root can create BPF maps"
    else fail "bpf syscall" "bpf() refused (container/sandbox/lockdown). ecapture can't capture on this host"; fi

    # Older kernels charge BPF maps to RLIMIT_MEMLOCK; ecapture raises it, which needs
    # CAP_SYS_RESOURCE. Kernels >= 5.11 account BPF memory to cgroups instead.
    if [[ "$(ulimit -Hl)" == "unlimited" ]] || version_ge "$kver" 5.11; then
      pass "memlock" "hard limit $(ulimit -Hl); kernel $kver"
    else
      warn "memlock" "hard limit $(ulimit -Hl) KiB on kernel < 5.11; raise it if ecapture reports memlock errors"
    fi
  else
    skip "bpf syscall" "python3 missing, can't test"
  fi
fi

# ---------------------------------------------------------------------------------------
echo; echo "Decode and parse"
if have tshark; then
  tv="$(tshark --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  if version_ge "$tv" 4.0.0; then pass "tshark" "$tv"; else fail "tshark" "$tv (need 4.x or newer)"; fi
else fail "tshark" "missing: sudo apt install tshark"; fi
# editcap merges a browser's key log into its capture (trace_web.sh); tcpdump is only for
# capture_web.sh --tcpdump / --no-proxy (the default recording proxy needs neither root nor it).
if have editcap; then pass "editcap" "present (trace_web.sh)"; else fail "editcap" "missing (ships with tshark/wireshark-common)"; fi
if have tcpdump; then pass "tcpdump" "present (capture_web.sh --tcpdump / --no-proxy)"
else warn "tcpdump" "missing: only needed for capture_web.sh --tcpdump/--no-proxy (sudo apt install tcpdump)"; fi
if have capinfos; then pass "capinfos" "present"; else fail "capinfos" "missing (ships with tshark/wireshark-common)"; fi
if have prlimit && prlimit --version 2>&1 | grep -q util-linux; then pass "prlimit" "util-linux (REA uses it to cap tshark)"
else fail "prlimit" "missing util-linux prlimit; REA's pcap tools refuse to run without it"; fi
if have python3; then
  pv="$(python3 -c 'import platform; print(platform.python_version())')"
  if version_ge "$pv" 3.11.5; then pass "python3" "$pv"; else fail "python3" "$pv (graphify needs 3.11.5+)"; fi
else fail "python3" "missing"; fi

# ---------------------------------------------------------------------------------------
echo; echo "Agent tooling"
if have node; then
  nv="$(node --version | tr -d v)"
  # REA 7.1's own engine range (package.json): ^22.23.4 || ^24.22.1 || >=26.12.1.
  # Ubuntu 26.04's packaged nodejs (22.22.x) is below it: install a current LTS.
  major="${nv%%.*}"
  ok=0
  { [[ $major -eq 22 ]] && version_ge "$nv" 22.23.4; } && ok=1
  { [[ $major -eq 24 ]] && version_ge "$nv" 24.22.1; } && ok=1
  { [[ $major -ge 26 ]] && version_ge "$nv" 26.12.1; } && ok=1
  if [[ $ok -eq 1 ]]; then pass "node" "$nv"
  else fail "node" "$nv: REA 7.1 needs 22.23.4+, 24.22.1+ or 26.12.1+ (docs/setup.md#2-nodejs-and-python)"; fi
else fail "node" "missing"; fi

if have rea; then
  rv="$(rea --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  # Packet capture tools (inspect_pcap_capture, inspect_packet_capture) arrived after
  # 6.x. A fork or old install that predates them can't read the capture.
  if ! version_ge "${rv:-0}" 7.0.0; then
    fail "rea" "${rv:-unknown}: too old for pcap inspection, need 7.x (npm i -g rea-agents@latest, or sync your fork)"
  # --version doesn't check Node; a real (read-only) command does: REA's pcap client
  # probe checks the runtime and finds tshark/capinfos without reading any capture.
  elif out="$(timeout 120 rea inspect-pcap-client --json 2>&1)"; then
    pass "rea" "$rv (pcap tools ready)"
  else
    fail "rea" "$rv installed but not usable: $(printf '%s' "$out" | grep -m1 -oE '(REA requires|capability|error)[^"]{0,140}' || echo 'run: rea inspect-pcap-client')"
  fi
else fail "rea" "missing: npm i -g rea-agents (or bash scripts/setup.sh)"; fi

if have graphify; then pass "graphify" "$(graphify --version 2>&1 | head -1)"
else fail "graphify" "missing: uv tool install graphifyy (two y's)"; fi

if have codex; then
  cv="$(codex --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  if version_ge "${cv:-0}" 0.177.1; then pass "codex" "$cv"
  else warn "codex" "${cv:-unknown}: GPT-6.3 Astra with ChatGPT sign-in needs 0.177.1+"; fi
else warn "codex" "missing: the scripts work without it; the agent step needs it (npm i -g @openai/codex)"; fi

# ---------------------------------------------------------------------------------------
echo; echo "Reverse engineering and intel (optional)"
if have rea; then
  # rea doctor --provider X --json is read-only and doesn't start the engine.
  for p in ghidra ida hopper; do
    out="$(timeout 60 rea doctor --provider "$p" --json 2>/dev/null)"
    if printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("healthy") or d.get("ok") else 1)' 2>/dev/null; then
      pass "rea:$p" "ready"
    else
      # REA says which of its own checks failed and how to fix it; pass that on.
      why="$(printf '%s' "$out" | python3 -c 'import json,sys
d = json.load(sys.stdin)
bad = [c for c in d.get("scope_checks", []) if c.get("ok") is False]
print("; ".join("%s: %s" % (c.get("name"), c.get("remediation") or c.get("detail") or "failed") for c in bad[:2]))' 2>/dev/null)"
      case "$p" in
        ghidra) warn "rea:$p" "not ready: ${why:-set GHIDRA_INSTALL_DIR and install a JDK 25+} (docs/reverse-engineering.md)";;
        ida)    warn "rea:$p" "not ready: set REA_IDA_MCP_CONFIG (docs/reverse-engineering.md)";;
        hopper) warn "rea:$p" "not ready: Hopper is macOS/Linux; see rea setup --install-hopper";;
      esac
    fi
  done
else
  skip "rea providers" "rea not installed"
fi
if have yr; then pass "yara" "YARA-X $(yr --version 2>&1 | head -1)"
elif have yara; then pass "yara" "YARA $(yara --version 2>&1)"
else warn "yara" "missing: sudo apt install yara (or YARA-X)"; fi
if [[ -n "${VT_API_KEY:-}" ]]; then pass "virustotal" "VT_API_KEY is set (value not shown)"
else warn "virustotal" "VT_API_KEY not set: vt_enrich.py works in --dry-run only"; fi

# ---------------------------------------------------------------------------------------
if [[ $RE -eq 1 ]]; then
  echo; echo "RE workbench (scripts/setup_re.sh)"
  tool() {  # tool NAME COMMAND... : PASS with the first line of its version output
    local name="$1"; shift
    if have "$1"; then pass "$name" "$("$@" 2>&1 | grep -m1 . | cut -c1-70)"
    else warn "$name" "missing: sudo bash scripts/setup_re.sh --yes"; fi
  }
  tool gdb gdb --version
  tool bpftrace bpftrace --version
  tool radare2 r2 -v
  tool capa capa --version
  tool floss floss --version
  tool jadx jadx --version
  tool checksec checksec --version
  tool binwalk binwalk --help
  tool volatility3 vol --help
  tool dwarf2json dwarf2json --help
  tool ghidriff ghidriff --version
  tool frida frida --version
  # REA (and Ghidra) use $JAVA_HOME when it's set, else the java on PATH, so check that one.
  # CI runners and SDKMAN often preset JAVA_HOME to an older JDK.
  javabin="java"; [[ -n "${JAVA_HOME:-}" ]] && javabin="$JAVA_HOME/bin/java"
  if [[ -x "$javabin" ]] || have "$javabin"; then
    jv="$("$javabin" -version 2>&1 | grep -m1 ' version ' | grep -oE '"[0-9]+' | tr -d '"')"  # JAVA_TOOL_OPTIONS lines may come first
    if (( ${jv:-0} >= 25 )); then pass "java" "JDK $jv${JAVA_HOME:+ (JAVA_HOME)} (REA's Ghidra provider needs 25+)"
    else
      jdk25=""
      for d in /usr/lib/jvm/java-2[5-9]-openjdk-* /usr/lib/jvm/temurin-2[5-9]-jdk-*; do
        [[ -x "$d/bin/java" ]] && { jdk25="$d"; break; }
      done
      if [[ -n "$jdk25" ]]; then
        warn "java" "REA would use JDK ${jv:-?}${JAVA_HOME:+ from JAVA_HOME}; it needs 25+, which is installed: export JAVA_HOME=$jdk25"
      else
        warn "java" "JDK ${jv:-?}: REA's Ghidra provider needs 25+ (setup_re.sh installs OpenJDK 25)"
      fi
    fi
  else warn "java" "missing: setup_re.sh installs OpenJDK 25"; fi
  if [[ -x "${GHIDRA_INSTALL_DIR:-/nonexistent}/support/analyzeHeadless" ]]; then pass "ghidra" "$GHIDRA_INSTALL_DIR"
  else warn "ghidra" "GHIDRA_INSTALL_DIR not set or wrong: open a login shell after setup_re.sh (source /etc/profile.d/re-toolkit.sh)"; fi
  if [[ -n "${DEBUGINFOD_URLS:-}" ]]; then pass "debuginfod" "$DEBUGINFOD_URLS"
  else warn "debuginfod" "DEBUGINFOD_URLS not set: gdb won't fetch symbols (setup_re.sh sets Ubuntu's server)"; fi
  if [[ -n "${_NT_SYMBOL_PATH:-}" ]]; then pass "ms symbols" "$_NT_SYMBOL_PATH"
  else warn "ms symbols" "_NT_SYMBOL_PATH not set: fetch_pdb.py uses ~/.cache/re-toolkit-symbols + msdl"; fi
fi

echo
if [[ $FAILS -eq 0 ]]; then echo "${G}No failures.${N}"; else echo "${R}$FAILS failure(s).${N} Fix those before the step that needs them."; fi
exit $(( FAILS > 0 ))
