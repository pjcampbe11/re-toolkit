# Changelog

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
