# Field guide

Command-first, for people who already reverse engineer. Each block is a situation and the
exact commands. Full flags are in each script's `--help`. Assumes `bash scripts/bootstrap.sh
--yes` has run and you've opened a login shell (so `GHIDRA_INSTALL_DIR`, `DEBUGINFOD_URLS`
and `_NT_SYMBOL_PATH` are set). Run only against what you're authorised to test.

## What is this app sending, and which code sends it

```bash
# 1. which TLS library -> which capture module
yara rules/yara/tls_libraries.yar ./app            # OpenSSL/BoringSSL -> default; GnuTLS -> --gnutls; Go -> --gotls

# 2. capture (root). Leave -i out to auto-pick the default route; -i lo for a local service
sudo bash scripts/capture.sh --pid "$(pgrep -n app)"           # OpenSSL/BoringSSL
sudo bash scripts/capture.sh --gnutls --pid "$(pgrep -n app)"  # GnuTLS (wget, etc.)
sudo bash scripts/capture.sh --gotls /usr/local/bin/app        # Go

# 3. everything at once: what left, REA cross-check, file:line/offset, hunt rule, YARA, VT plan, ATT&CK/ATLAS
bash scripts/trace.sh --pcap captures/*/capture.pcapng --app ./app --out trace
# add: --vt (live VirusTotal) --capa (capabilities) --mobile (APK/IPA -> ATT&CK Mobile) --llm (model review)
sed -n '/Likely/,$p' trace/report.md
```

Inputs other than a live capture: `--pcap x.pcap --keylog keys.log` (SSLKEYLOGFILE), or `--pcap session.har`.

## A website, or a program on another machine (Windows, your laptop)

```bash
bash scripts/capture_web.sh --case ~/cases/web1          # recording pass-through proxy, 127.0.0.1:8080, no root
```

```powershell
# on Windows, pick one; -RunTrace runs trace_web.sh on the Linux side when it's done
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo wsl:~/cases/web1 -RunTrace        # WSL2
.\windows\capture-web.ps1 -SshTunnel you@vm -Url https://site -SendTo you@vm:cases/web1 -RunTrace          # SSH/cloud: ssh -L 18080:127.0.0.1:8080
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Headless -Seconds 20 -Url https://a,https://b              # no window
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -App node -AppArgs agent.js -SendTo wsl:~/cases/agent       # a program
.\windows\capture-web.ps1 -Capture local -Url https://site                                                  # no Linux box (Python on Windows)
```

```bash
bash scripts/trace_web.sh ~/cases/web1                   # merge keys, pull the site's JS out, page-only trace
bash scripts/trace_web.sh ~/cases/web1 --include-browser # plus the browser's own requests
python3 scripts/web_assets.py capture.pcapng --out assets --all   # every response body, not just code
python3 scripts/requests_from_pcap.py capture.pcapng --summary --initiator page   # Sec-Fetch/Referer/Origin
```

Details and the verified output: [web-capture.md](web-capture.md).

## Who called the TLS write (no source, no proxy)

```bash
sudo bash scripts/tls_stacks.sh --count 10 --out stacks -- curl -s https://host/path   # spawn
sudo bash scripts/tls_stacks.sh --engine bpftrace --pid 1234 --duration 30 --out stacks # no pausing
sudo bash scripts/tls_stacks.sh --go --pid 1234 --out stacks                            # Go
cat stacks/stacks.md     # caller = first frame outside the TLS lib, as library@0xFILEOFFSET (+ function start)
```

Windows / macOS / Android / iOS: the hook runs there, the analysis back on Linux.

```powershell
# on Windows (pip install frida-tools); -q -t N = no prompt, stay N s
frida -n App.exe -l frida\tls_hooks.js -o tls_stacks.txt
frida -q -t 10 -l frida\tls_hooks.js -o tls_stacks.txt -f C:\path\app.exe -- <args>
python debuggers\x64dbg_tls_stacks.py --x64dbg C:\x64dbg\release\x64\x64dbg.exe --pid 1234
# WinDbg/cdb: .logopen C:\t.txt ; .scriptload debuggers\windbg_tls_stacks.js ; !tlshooks ; g
```

```bash
# back on Linux, with the program's own .exe/.dll in bins/ (not Windows' DLLs)
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks --binaries bins --exe app.exe
# caller: app.exe@0x84d5e (function at 0x84c10)  <- .pdata gives the function start
rea decompile bins/app.exe --file-offset=0x84c10 --provider ghidra
```

Android/iOS: `frida -U -f com.app -l frida/tls_hooks.js -o tls_stacks.txt`. Hooked:
SChannel `EncryptMessage`, `SSL_write(_ex)`, `gnutls_record_send`, NSS `PR_Write`. Not
hookable: browsers/Electron (BoringSSL compiled in, no exports). Full Windows run:
[windows.md](windows.md).

## From an offset to the function (REA + Ghidra)

```bash
# offset -> function start via .eh_frame (what the stack tool prints as "function at 0x..")
rea decompile ./lib --file-offset=0xFUNCSTART --provider ghidra --json | jq -r '.raw_result.value'
rea function ./lib --procedure 0xADDR --provider ghidra --json          # full function + evidence
rea search ./lib "/v1/collect" --kind strings --provider ghidra --json  # find the string, then xrefs
```

Engines: `rea doctor --provider ghidra|ida|hopper|jadx --json`. Ghidra ships here; IDA/Hopper/JADX per docs/reverse-engineering.md.

## Symbols

```bash
debuginfod-find debuginfo /usr/bin/curl                 # Linux, on demand (DEBUGINFOD_URLS)
python3 scripts/fetch_pdb.py app.exe *.dll              # Windows PDBs from the MS symbol server, GUID+age verified
python3 scripts/fetch_pdb.py unpacked/ --json           # every PE under a tree
# the cache (_NT_SYMBOL_PATH) drops straight into Ghidra's symbol-server config and WinDbg
```

## Capabilities, strings, packers

```bash
capa -q ./bin | sed -n '1,40p'                          # capabilities + ATT&CK/MBC
floss -q ./bin | head -40                               # stack/tight/decoded strings (obfuscated)
yara rules/yara/packers.yar ./bin                       # packed? (strings useless until unpacked: upx -d)
python3 scripts/unpack.py ./app.apk --out unpacked      # APK/IPA/deb/rpm/asar/AppImage/7z... recursively, safely
```

## Memory

```bash
sudo bash scripts/memory.sh scan --pid 1234 --trace trace       # YARA (+ hunt rule) on live process memory
sudo bash scripts/memory.sh dump --pid 1234 --out mem           # gcore, mode 600
bash scripts/memory.sh hunt mem/core.1234 --trace trace         # where captured hosts/paths/fields live, by region
bash scripts/memory.sh vol image.raw --os linux --symbols syms --out vol --trace trace  # Volatility 3 + conn/process map
```

Linux image symbols (ISF): `dwarf2json linux --elf vmlinux --system-map System.map | xz > syms/linux/<kernel>.json.xz`.

## N-day patch diffing

```bash
# Ubuntu package: installed vs the archive's other version, auto
bash scripts/patchdiff.sh --apt libexpat1 --path "/usr/lib/x86_64-linux-gnu/libexpat.so.1*" --out diff
# two files you have (any OS)
bash scripts/patchdiff.sh --old vuln/clfs.sys --new patched/clfs.sys --out diff
sed -n '/Likely fix/,/## /p' diff/patchdiff.md     # ranked fix sites + the added checks
cat diff/signature.yar                             # YARA that tells patched from vulnerable (strings absent from old)
```

Then open the top function: `rea decompile <new> --file-offset=<addr> --provider ghidra --json`.

## Fuzz the parser you found

```bash
python3 scripts/fuzz_harness.py --target parse_response --header proto.h --source src/proto.c --trace trace --out fuzz
# edit the two TODOs in fuzz/harness.c and fuzz/build.sh, then:
bash fuzz/build.sh && bash fuzz/run.sh            # libFuzzer; "bash fuzz/run.sh afl" for AFL++ multi-core
```

## Pivot and correlate

```bash
python3 scripts/export_maltego.py trace                 # code -> URL -> domain -> IP as maltego.csv (3rd-party table import)
python3 scripts/sysmon_events.py sysmon.xml --requests trace/requests.jsonl   # which process connected where (Sysmon)
python3 scripts/mitre_map.py trace --mobile             # ATT&CK + ATLAS, writes an ATT&CK Navigator layer
```

## Dashboard

```bash
python3 dashboard/server.py --root ~/cases              # open the printed http://127.0.0.1:8765/?token=...
```
Playbook buttons bundle these steps (full trace, find-the-code, binary triage, ATT&CK map, Windows symbols, ...).
Browser cases under `--root` are listed in the *Browser cases* panel: click one, then *Web trace* or *What the page sent*;
a case's `keys.log` is used by every playbook. `GET /api/cases` returns the same list.
*Capture a website* starts/stops the recording proxy; on a server: `ssh -L 8765:127.0.0.1:8765 -L 8080:127.0.0.1:8080 you@server`.
`.\windows\launcher.ps1 -SendTo you@server [-AllowApp node]` on the PC lets the dashboard open sites and programs there.
