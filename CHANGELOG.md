# Changelog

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
