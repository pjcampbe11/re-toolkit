# Reverse engineering: binaries, packages, Ghidra, IDA, Hopper, YARA

When the app is source code, `match_source.py` gives you `file:line` and graphify walks
the call graph. When it's compiled, you get `binary@0xOFFSET`: the byte offset of the
endpoint string in the file. This page is how you get from that offset to the function
that builds the request, using REA's connections to Ghidra, IDA or Hopper, plus the YARA
side of the toolkit.

- [The binary path, step by step](#the-binary-path-step-by-step)
- [Set up an engine](#set-up-an-engine)
- [Packages: APK, IPA, deb, rpm, AppImage, Electron](#packages-apk-ipa-deb-rpm-appimage-electron)
- [YARA](#yara)
- [What was tested](#what-was-tested)

## The binary path, step by step

```text
capture ──► requests_from_pcap.py ──► match_source.py ──► libnet.so@0x20b8
                                                                │
                      REA (Ghidra / IDA / Hopper) ◄─────────────┘
   file offset ─► address ─► function that references the string ─► decompiled C ─► callers
```

1. Run `trace.sh` (or the dashboard's **Find the code**). A compiled hit looks like:

   ```text
   frame 21  POST telemetry.demo.test/v1/collect  ->  beacon@0x20b8
   ```

   The offset is where `/v1/collect` sits in the file. The tests check it byte for byte.

2. Open it in an engine through REA and decompile at that offset (commands from REA 7.1's
   docs; pick the provider you have):

   ```bash
   rea decompile ./beacon --file-offset=0x20b8 --provider ghidra --json
   rea address-to-file-offset ./beacon <address> --provider ghidra --json   # the reverse
   rea search ./beacon . --kind procedures --mode regex --provider ghidra --json
   ```

   A string offset usually lands in a data section, not code. If the decompile call
   says so, find what references it: search for the string, take its address, and ask
   the engine for cross-references (in Codex, just ask: REA exposes these as tools).

3. Walk callers from that function back to whatever triggers it (startup, a timer, a
   button, an SDK's init). That's what `prompts/codex-trace.md` has Codex do for every
   request.

Static and position-independent binaries both work: `match_source.py` reports file
offsets, which don't depend on the load address.

## Set up an engine

REA talks to each engine through a provider. `rea doctor --provider <name> --json`
checks one without starting it, and `bash scripts/doctor.sh` runs that for all three.

### Ghidra (free)

```bash
# Extract Ghidra and install a JDK it supports (see Ghidra's release notes), then:
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.2_PUBLIC
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64   # optional if java is on PATH
rea doctor --provider ghidra --json
rea setup --client codex          # re-run so Codex's REA registration sees the variable
```

### IDA

REA connects to IDA through an MCP registration file: either an IDA instance you have
open (attached) or a headless worker. Write the registration as REA's
[IDA provider guide](https://github.com/morluto/rea/blob/main/docs/providers/ida-provider.md)
describes, then:

```bash
export REA_IDA_MCP_CONFIG=/absolute/path/to/ida-mcp.json
export REA_ANALYSIS_PROVIDER=ida
rea doctor --provider ida --json
rea setup --client codex
```

### Hopper

```bash
rea setup --install-hopper        # REA's guided Hopper install (reviewed plan, asks first)
rea doctor --provider hopper --json
```

### Android: JADX

For APKs, REA's JADX provider decompiles DEX to Java (`rea doctor --provider jadx`). The
toolkit's `unpack.py` already pulls `classes*.dex`, native `lib/*/*.so` and resources out
of the APK, so `match_source.py` finds strings in DEX (as offsets) and in native
libraries; JADX then gives you the Java.

## Packages: APK, IPA, deb, rpm, AppImage, Electron

`unpack.py` opens the package first (by magic bytes, recursively, safely). See
[file-formats.md](file-formats.md) for the full list. What to look at in each:

| Package | Where the network code usually is |
| --- | --- |
| APK / AAB / XAPK | `classes*.dex` (app + SDKs), `lib/<abi>/*.so` (native), `assets/` (React Native bundles, Flutter assets) |
| IPA | `Payload/<App>.app/<App>` (Mach-O; universal binaries are split per architecture), `Frameworks/*.framework` |
| Electron (`app.asar`) | `dist/*.js`, `main.js`, preload scripts. If there are `.map` files, hits come back on original source lines |
| deb / rpm | `usr/lib`, `opt/<app>`, `usr/bin`; the `data.tar.*` inside a deb |
| AppImage / snap | the squashfs inside; read at its offset, the runtime is never run |
| JAR / WAR / AAR | `.class` files (string constants are readable), nested JARs |

## YARA

Five rule files ship in `rules/yara/`. They run in `trace.sh`, the dashboard playbooks,
plain `yara -r`, or REA (`rea inspect-yara-matches FILE --rule-paths rules/yara/X.yar`).

| File | Answers | Example hit |
| --- | --- | --- |
| `tls_libraries.yar` | Which TLS library, so which ecapture module (tls, gnutls, nss, gotls), or none | `TLS_Lib_Go_crypto_tls` → use `capture.sh --gotls` |
| `cert_pinning.yar` | Does it pin certificates (why a proxy fails and ecapture doesn't) | `Pinning_OkHttp_CertificatePinner` |
| `embedded_secrets.yar` | Credentials compiled in: AWS, Google, PEM keys, Slack, Stripe live secret, GitHub | `Secret_AWS_Access_Key_ID` |
| `analytics_sdks.yar` | Analytics, attribution, ads and crash SDKs by their endpoints | `SDK_Mixpanel` |
| `packers.yar` | Packed binaries (strings and decompilation are useless until unpacked) | `Packer_UPX` |

Plus the one built from the capture: `yara_from_requests.py` writes a rule per
destination host (host string, or two of its paths and custom headers), to hunt for the
same code in other binaries, other versions, a software share, or a VirusTotal Retrohunt.

```bash
python3 scripts/yara_from_requests.py trace/requests.jsonl --only-data > hunt.yar
yara -r hunt.yar /srv/software-share
```

## What was tested

| Piece | How |
| --- | --- |
| `match_source.py` offsets on ELF (C, OpenSSL) and static Go binaries, UTF-16 strings | Test suite: compiles both, checks the bytes at the reported offset |
| `unpack.py`, every format listed in file-formats.md | Test suite, one real sample per format, plus hostile samples |
| YARA rules, true and false positives; hunt rule on source and binary | Test suite |
| REA 7.1.0: `inspect-pcap-capture`, `inspect-web-network-capture` (HAR), `inspect-yara-matches` | Test suite |
| REA with Ghidra, IDA, Hopper, JADX | Not run here (no engine installed in the build environment). Commands are from REA 7.1.0's own documentation; `doctor.sh` checks each provider's readiness |

## More tools in the workbench

`scripts/setup_re.sh` installs these; `scripts/doctor.sh --re` checks them. Full commands
are in [field-guide.md](field-guide.md).

| Tool | What it does | Command |
| --- | --- | --- |
| capa (Mandiant FLARE) | names a binary's capabilities, mapped to ATT&CK/MBC | `capa -q ./bin`, or `scripts/capa_batch.py` in `trace.sh --capa` |
| FLOSS (Mandiant FLARE) | recovers stack, tight and decoded (obfuscated) strings | `floss -q ./bin` |
| radare2 | scriptable disassembly/analysis | `r2 ./bin` |
| checksec | RELRO/canary/NX/PIE/RPATH at a glance | `checksec --file=./bin` |
| tls_stacks.sh | who called the TLS write, live (gdb/bpftrace, Go) | see field guide |
| fetch_pdb.py | Windows PDBs from the MS symbol server, GUID+age verified | `scripts/fetch_pdb.py app.exe *.dll` |
| debuginfod | Linux debug symbols on demand | `debuginfod-find debuginfo ./bin` |
| Volatility 3 + dwarf2json | memory images and live cores | [memory.md](memory.md) |
| ghidriff | n-day patch diffing (no IDA) | [patch-diffing.md](patch-diffing.md) |
| Frida | in-process TLS hooks on every OS, incl. mobile | [../frida/README.md](../frida/README.md) |
| fuzz_harness.py | scaffold an AFL++/libFuzzer harness for a located parser | [fuzzing.md](fuzzing.md) |

### Symbol servers

`setup_re.sh` writes `/etc/profile.d/re-toolkit.sh` with `DEBUGINFOD_URLS` (Ubuntu's
server, for Linux symbols) and `_NT_SYMBOL_PATH` (`srv*<cache>*https://msdl.microsoft.com/download/symbols`,
WinDbg syntax, for Windows PDBs). `fetch_pdb.py` fills that cache; point Ghidra's symbol
server config at the same folder, and WinDbg reads it directly.
