# Changelog

## v0.2.1

The dashboard does everything browser capture does.

- **Browser cases panel**: lists every `capture_web.sh` case folder under the dashboard's roots (size, TLS secrets in `keys.log`, proxy connections, browser or program, URLs, traced or not). Click one to load it; the Web playbooks light up. New `GET /api/cases`.
- A browser case's `keys.log` is picked up automatically by every playbook that reads a capture (Quick triage, Full trace, hunt rule...), not only Web trace.
- New **Web** playbook group: Web trace, **Web trace + browser traffic** (`--include-browser`), **What the page sent (quick)** (page-only requests plus the site's code, no full trace), Browser capture commands.
- Web trace results get their tabs: Report, Requests, Code matches, YARA, Hunt rule from `trace/`, plus **Site code** (`assets-index.json`) and **Browser's own** (`browser-traffic.txt`). Before, a Web trace run showed only its log.
- Status bar shows `editcap` and `tcpdump`. Capture and key log hints mention browser cases.
- New GIF of the browser-case flow (`docs/demos/dashboard-web.gif`, `demos/record_dashboard.py --web`); the main dashboard GIF re-recorded.
- README: dashboard section, table of contents (now lists every subsection), At a glance, Safety, Limits and Sources cover browser capture.
- **Capture a website from the dashboard**: start and stop the recording proxy (no root; `--capture-port`, `--capture-dir`, `--no-capture`; `/api/capture`), with the `ssh -L` line that forwards both the dashboard and the proxy from a server, and the `capture-web.ps1` line for the case. Stopping the server stops the proxy.
- **Windows launcher** (`windows/launcher.ps1`): lets the dashboard open sites in Chrome/Edge and run programs you approved (`-AllowApp`) on your PC, through the proxy, with `keys.log` copied back to the server. Loopback only, Host + Origin + token checks, http(s) URLs only, allowed programs only. The dashboard's CSP allows loopback in `connect-src` for it.
- Verified on Windows 11 in real Chrome against a dashboard reachable only over SSH (a container with nothing but sshd published, standing in for an AWS instance): start, launch a site and a program from the page, keys copied back, stop, Web trace with all its tabs; the launcher refused requests without the token, from another origin, for a `file:` URL, an unlisted program and a case path with shell characters.
- `capture-web.ps1`: `ssh -n` for its own ssh calls (without a console, ssh waited forever on stdin), and an explicit exit code 0 on success.
- Tests: `/api/cases`, the new playbooks (including that `keys.log` is found by itself and the browser's request is left out), the Browser cases flow in a real browser; capture start/record/stop/trace through the API; the launcher flow in a real browser against a stand-in launcher with the same Host/Origin/token/CORS contract; a PowerShell parse of `launcher.ps1`.

## v0.2.0

Websites and Windows programs, captured however you're connected to the Linux box.

- **Browser capture from another machine** ([docs/web-capture.md](docs/web-capture.md)): browse a site in Chrome/Edge on Windows (or run a program) and capture it on Linux, over WSL2, an SSH login to a server or cloud VM, a container, or with no Linux box at all. Two commands per setup, verified live on Windows 11 for each.
- `scripts/tunnel_proxy.py`: a pass-through HTTP CONNECT/SOCKS5 proxy (no CA, nothing decrypted) that records every tunnel straight into a pcap with the real addresses: no root, and nothing dropped. tcpdump lost segments of large downloads on WSL2 with zero reported drops; the proxy's capture is complete by construction. IPv4 and IPv6. Runs on Windows' Python too.
- `scripts/capture_web.sh`: starts the recording proxy for a case folder (`--tcpdump` adds a NIC capture, `--no-proxy` is tcpdump-only for `ssh -D`).
- `windows/capture-web.ps1` (Windows PowerShell 5.1): starts Chrome (default; Edge signs in with your Windows account on its own) with a fresh private profile and `SSLKEYLOGFILE`, routes it through the proxy (`-Proxy`, `-SshTunnel` with its own `ssh -L` forward and a check that the proxy answers, `-SshSocks`, `-Capture local`), `-Headless` for SSH sessions and automation, `-App`/`-Chromium` for programs, and `-SendTo` (WSL, scp, folder) plus `-RunTrace`.
- `scripts/trace_web.sh`: merges packets and keys, pulls the site's code out of the capture (`scripts/web_assets.py`: HTTP/1.1 and HTTP/2, decompressed, incomplete downloads flagged, unfetched source maps listed), splits the page's requests from the browser's own, and runs `trace.sh` on the site's scripts.
- `requests_from_pcap.py`: every request gets `initiator` (`page` from Sec-Fetch-Site/Referer/Origin, or `other`) and `page_origin`; `--initiator page|other` filters. `trace.sh --page-only`.
- Dashboard: "Web trace (browser case)" and "Browser capture commands" playbooks.
- Fixes: `deploy/Dockerfile`'s example tag (`re-toolkit`, the old one had a space); bootstrap installs `tcpdump`.
- Tests: the recording proxy over CONNECT and SOCKS5 (a 1.3 MB download byte-identical out of the pcap), IPv6 packets, page/browser classification, asset naming, `trace_web.sh` on a recorded case, `capture_web.sh` without root, a PowerShell parse of `capture-web.ps1`.

## v0.1.1

Windows programs, verified on Windows 11, and the dashboard from another machine.

- **Windows walkthrough** ([docs/windows.md](docs/windows.md)): catch a Windows program's TLS sends on Windows, then find and decompile the sending function on Linux. Run end to end against Windows' own `curl.exe` (SChannel) with Frida, x64dbg and WinDbg, which all name the same caller; their logs are test fixtures.
- **Dashboard from another machine**: README section for WSL2, SSH/cloud (`ssh -L 8765:127.0.0.1:8765`, same port on both ends) and containers, tested.
- `frida/tls_hooks.js`, fixed: uses Frida 17's API (on Frida 17 every buffer note came out `unreadable`); hooks SChannel's `EncryptMessage` (it was listed but not hooked); frames carry real module and file offsets (an unnamed frame used to show its absolute address as a name); the 2-second rescan no longer hooks functions twice; `PREVIEW` writes real bytes.
- `debuggers/x64dbg_tls_stacks.py`, rewritten against the real x64dbg Automate client (the old one called methods the client doesn't have): `--pid`, `--exe` or `--session`, SChannel notes, exact caller plus a stack scan limited to module memory, stops reading at the stack top, survives a slow first start, never leaves the program paused.
- `debuggers/windbg_tls_stacks.js`, fixed: it now loads (a placeholder definition of `host` hid WinDbg's own `host` object); hooks the right names (`sspicli!EncryptMessage`, `libssl_3_x64!...`); honest about pending breakpoints.
- `scripts/tls_stacks.py`: `--binaries DIR` turns module offsets into file offsets and finds function starts in PE `.pdata` and ELF `.eh_frame`; reads WinDbg's plain `k` output and unsymbolized `module+0xRVA` frames; reads `rva=`/`off=` frames; keeps real module names instead of guessing `.dll`; keeps a WinDbg symbol's `+0x` displacement.
- Tests: Frida live against curl (run in CI), the x64dbg script against a stand-in client, PE/ELF offset mapping, the recorded Windows logs.

## v0.1.0

First public release of RE Toolkit.

- Capture an app's TLS traffic with eBPF (ecapture), no proxy or CA, and list every request that carries data (field names only).
- Trace each request to the `file:line` in source or the byte offset in a compiled binary that built it, cross-checked by REA and graphify.
- Reverse-engineering workbench: Ghidra (via REA), capa, FLOSS, radare2, checksec, binwalk, jadx.
- Live TLS call stacks (gdb/bpftrace), Frida hooks for Windows/macOS/Android/iOS, and Immunity/x64dbg/WinDbg scripts.
- Windows symbols from the Microsoft symbol server (verified PDBs); Linux debuginfod.
- Memory analysis: live process scan, core dumps, and Volatility 3 on full images.
- N-day patch diffing (ghidriff) with a ranked root-cause shortlist and a patched-vs-vulnerable signature.
- Fuzz-harness generator (AFL++/libFuzzer) for a located parser.
- MITRE ATT&CK + ATLAS mapping with Navigator layers; Maltego and Sysmon integration.
- One-command install for local, WSL2, cloud (cloud-init) and container; a local dashboard with playbooks; a full test suite.
