# Setup: Ubuntu 24.04, Ubuntu 26.04 and WSL2

RE Toolkit runs on Linux only. ecapture needs eBPF, which only the Linux kernel
has. Tested on Ubuntu 24.04 LTS and 26.04 LTS, the two releases CI runs on, and set up
the same way on WSL2 (Ubuntu 24.04/26.04 inside it).

- [1. System packages](#1-system-packages)
- [2. Node.js and Python](#2-nodejs-and-python)
- [3. ecapture](#3-ecapture)
- [4. REA, graphify and Codex](#4-rea-graphify-and-codex)
- [5. Optional: Ghidra, IDA, Hopper, VirusTotal](#5-optional-ghidra-ida-hopper-virustotal)
- [6. Check everything](#6-check-everything)
- [WSL2](#wsl2)
- [Ubuntu 26.04 notes](#ubuntu-2604-notes)
- [Troubleshooting](#troubleshooting)

## 1. System packages

```bash
# Answer tshark's "let non-root users capture?" prompt with No, so apt doesn't stop.
# Analysis only reads files; capture is done by ecapture as root.
echo 'wireshark-common wireshark-common/install-setuid boolean false' | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  tshark yara 7zip squashfs-tools rpm2cpio zstd util-linux git python3 curl
```

Same command on 24.04 and 26.04. `tshark` gives `tshark`, `capinfos` and `editcap`.
`7zip`, `squashfs-tools`, `rpm2cpio` and `zstd` let `unpack.py` open 7z/rar/msi/dmg/iso,
squashfs/AppImage/snap, rpm and zstd. Without them those formats are listed as skipped
and everything else still works.

## 2. Node.js and Python

- **Node.js**: REA 7.1 needs 22.23.4+ (22.x), 24.22.1+ (24.x) or 26.12.1+. Ubuntu 26.04's
  packaged `nodejs` is 22.22.x, which is too old, and 24.04's is older still: install a current LTS
  from [nodejs.org](https://nodejs.org/en/download) (nvm, or the NodeSource packages). `doctor.sh`
  checks the exact range. One way, checksum-verified, into `/usr/local` (ahead of the
  distro's Node on PATH):

  ```bash
  cd /tmp && BASE=https://nodejs.org/dist/latest-v24.x
  curl -fsSLO "$BASE/SHASUMS256.txt"
  T="$(grep -oE 'node-v24\.[0-9]+\.[0-9]+-linux-x64\.tar\.xz' SHASUMS256.txt | head -1)"
  curl -fsSLO "$BASE/$T" && grep " $T\$" SHASUMS256.txt | sha256sum -c -
  sudo tar -xJf "$T" -C /usr/local --strip-components=1 && hash -r && node --version
  ```
- **Python**: 3.11.5 or newer (graphify's minimum). Both Ubuntu releases ship a newer one.
  The toolkit's own scripts are Python standard library only: no pip installs.
- **uv** for graphify: `curl -LsSf https://astral.sh/uv/install.sh | sh`
  ([docs](https://docs.astral.sh/uv/)), or use `pipx`.

## 3. ecapture

Two ways. Either gives you one static binary; put it on root's PATH.

**Release binary.** Download the `linux-amd64` (or `arm64`) tarball for the latest
release from [github.com/gojue/ecapture/releases](https://github.com/gojue/ecapture/releases),
check it against the release's checksum file, and install it:

```bash
sha256sum -c checksum-*.txt --ignore-missing
tar xzf ecapture-*-linux-amd64.tar.gz
sudo install -m 0755 ecapture-*-linux-amd64/ecapture /usr/local/bin/ecapture
```

**Build from source** (tested: v2.12.2, Ubuntu 24.04, clang 18):

```bash
sudo apt-get install -y git make clang llvm libelf-dev libpcap-dev flex bison golang-go
sudo apt-get install -y bpftool || sudo apt-get install -y linux-tools-common   # 26.04 / 24.04
bash scripts/build_ecapture.sh
sudo install -m 0755 ecapture-src/bin/ecapture /usr/local/bin/ecapture
```

The script builds ecapture's CO-RE version (`make core`). It needs kernel BTF
(`/sys/kernel/btf/vmlinux`), which stock Ubuntu kernels have, and no kernel headers. Its
`go.mod` asks for a newer Go than Ubuntu ships; the script sets `GOTOOLCHAIN` so Go
fetches that version itself.

## 4. REA, graphify and Codex

```bash
npm install -g @openai/codex      # then run `codex` once and sign in
bash scripts/setup.sh             # dry run: shows every command
bash scripts/setup.sh --yes       # installs rea-agents 7.1.0 and graphifyy, registers both with Codex
```

`setup.sh` runs `rea setup --client codex`, which shows its plan and asks before it
changes `~/.codex/config.toml`. graphify's package name on PyPI is `graphifyy`, with two
y's. In Codex its skill is `$graphify`.

**If you run REA from a fork** (for example a GitHub fork of morluto/rea), sync it first.
The packet-capture tools (`inspect_pcap_capture`, `inspect_packet_capture`) arrived in
REA 7; a fork synced before that can't read the capture, and `doctor.sh` flags it:

```bash
gh repo sync <you>/rea --source morluto/rea   # or "Sync fork" on GitHub
```

## 5. Optional: Ghidra, IDA, Hopper, VirusTotal

- Ghidra/IDA/Hopper: [reverse-engineering.md](reverse-engineering.md).
- VirusTotal: `export VT_API_KEY=...` in the shell you run `trace.sh --vt` or the
  dashboard from. See [virustotal.md](virustotal.md).

## 6. Check everything

```bash
sudo bash scripts/doctor.sh      # as root, so it can test the bpf() syscall for real
bash scripts/doctor.sh --analysis   # on a machine that only analyses captures
```

Each line is PASS, WARN, FAIL or SKIP. FAIL means a step won't work; WARN means an
optional piece is missing.

## WSL2

Works, with one limit that matters: **ecapture in WSL2 sees programs running inside the
WSL Linux VM, not Windows programs.** For Windows browsers and proxy-aware programs,
`scripts/capture_web.sh` in WSL plus `windows\capture-web.ps1` on Windows route the
traffic through WSL and capture it there ([web-capture.md](web-capture.md)). For other
Windows programs, hook the TLS call on Windows ([windows.md](windows.md)).

Steps:

1. Use WSL2, not WSL1: `wsl --list --verbose` in PowerShell shows the version; convert
   with `wsl --set-version <distro> 2`. WSL1 has no Linux kernel, so no eBPF.
2. Update the WSL kernel: `wsl --update`, then `wsl --shutdown` and reopen.
3. In the distro, follow steps 1 to 4 above. Then `sudo bash scripts/doctor.sh`: the
   `btf` and `bpf syscall` lines tell you whether this kernel can capture. Microsoft's
   WSL2 kernel ships with BTF; if your build doesn't have it, doctor says so.
4. Network interface: WSL2's default (NAT) networking has `eth0`. With mirrored
   networking the names follow Windows' adapters: list them with `ip -br link` and pass
   the right one to `capture.sh -i`. Loopback traffic (`-i lo`) works either way.
5. The dashboard binds to 127.0.0.1 inside WSL. With WSL's default localhost forwarding,
   open the printed `http://127.0.0.1:8765/?token=...` URL in a Windows browser.
6. Keep cases on the Linux filesystem (`~/cases`), not under `/mnt/c`: unpacking and
   YARA over `/mnt/c` are much slower, and Windows may lock files.

## Ubuntu 26.04 notes

- Ubuntu 26.04's coreutils are the Rust rewrite (uutils). The scripts here avoid
  GNU-only flags (no `sort -V`, no `stat -c`), so they behave the same on 24.04 and 26.04.
- 7-Zip comes from the `7zip` package (`p7zip-full` is gone or transitional).
- tshark is 4.6 on 26.04 and 4.2 on 24.04; both are supported (4.x or newer).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `doctor.sh`: `bpf syscall` FAIL | You're in a container, sandbox or locked-down VM, or Secure Boot lockdown blocks BPF. Capture on a normal host or VM; analysis still works here. |
| ecapture: `could not set memlock limit` | Run as real root (not a container root without CAP_SYS_RESOURCE). Kernels ≥ 5.11 don't need the limit raised. |
| ecapture runs but the capture is empty | The app's TLS library isn't the one hooked. Run the "Before you capture" playbook, or `yara rules/yara/tls_libraries.yar <app>`, and use `--libssl <path>` or `--gotls <binary>`. For dynamically linked apps, also check `ldd <app> \| grep -E 'ssl\|tls\|nss'`: the TLS library may come in through another library such as libcurl. |
| `rea` FAIL: too old for pcap inspection | `npm i -g rea-agents@7.1.0`, or sync your fork. |
| REA: `capability_unavailable` for pcap | REA's pcap tools need util-linux `prlimit` at `/usr/bin/prlimit` (Linux). |
| graphify: command not found | `uv tool update-shell`, then open a new shell. |
| `$graphify` does nothing in Codex | Re-run `graphify install --platform codex`, restart Codex. |
| `tshark failed (3): ... permission to read` on a file you own | Ubuntu 24.04+ ships a Wireshark AppArmor profile that can deny `tshark` reads outside a few allowed paths, regardless of file mode. Put it in complain mode: `sudo aa-complain /usr/bin/tshark` (or `/usr/sbin/tshark`), or copy the capture under `$HOME` or `/tmp` and re-run. |
