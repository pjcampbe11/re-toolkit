# RE Toolkit

**See what an app sends, where it goes, and the exact code that built it — then take it all the way down to the function, the patch, and the bug.**

## Why use it

You need to know what a piece of software really does on the network: an app you're about to roll out, a vendor agent running on your servers, a binary someone pulled off a host during an incident. The usual tools only answer half of it. A proxy breaks on certificate pinning and shows you traffic but not the code behind it. A decompiler shows you code but not which part matters. RE Toolkit joins the two. It shows you exactly what left, where it went and the code that sent it, then lets you follow that code as deep as the job needs.

What it gets done for you:

- **See what data leaves.** Every request that carries data, field by field, with no proxy and no CA to install, including from apps that pin their certificates.
- **Name the responsible code.** The `file:line` in source or the function in a compiled binary, then proof from the live call stack.
- **Turn findings into detections.** YARA and hunt rules for the same endpoints across other builds and hosts, an ATT&CK/ATLAS layer, a Maltego graph.
- **Go deeper when it matters.** Decompile it, read it from memory, diff a security patch to find the fix, fuzz the parser you found.
- **Websites and Windows programs too.** Browse a site in Chrome on Windows (or run a Windows program) and capture it on Linux, whether you're on WSL2, SSH'd into a cloud VM or in a container. Two commands, no CA, no root, and each request traced to the script line that sent it.
- **Work on the machine in front of you.** One command sets it up on a laptop, WSL2, a cloud VM or a container, and every step is tested in CI.

How you use it: capture, run `trace.sh`, read `trace/report.md`, follow the code. The [walkthrough](docs/walkthrough.md) runs it start to finish on a real example.

![Which step answers which question](docs/images/which-tool.svg)

RE Toolkit started as a simple question: when an app on my own machine makes an HTTPS call, *which line of its code built that request?* Answering it well turns out to touch most of modern reverse engineering — capturing TLS without a proxy, tying bytes on the wire back to a function, reading that function in a decompiler, diffing it against a patched build, and fuzzing it. So RE Toolkit grew into a full workbench for that whole path, with every piece wired to the next and tested end to end on a real machine.

RE Toolkit records an app's TLS traffic in the clear with eBPF — no CA certificate, so certificate pinning doesn't stop it — lists every request that carries data, and points each one at the `file:line` in source or the byte offset in a compiled binary that most likely built it. From there it hands off to a decompiler, catches the call stack of the live send, follows the request into memory, maps the behaviour to MITRE ATT&CK and ATLAS, diffs security patches to find n-days, and scaffolds a fuzz harness for the parser it found.

It builds on three well-known tools — [ecapture](https://github.com/gojue/ecapture) (eBPF TLS capture), [REA](https://github.com/morluto/rea) (reverse engineering for agents, driving Ghidra/IDA/Hopper), and [graphify](https://github.com/Graphify-Labs/graphify) (code knowledge graphs) — and adds, around them, a reverse-engineering workbench (Ghidra, capa, FLOSS, radare2, Volatility 3), live call-stack tracing, Windows/macOS/mobile hooks via Frida and the native debuggers, Windows symbol-server and Linux debuginfod support, n-day patch diffing, MITRE mapping, Maltego and Sysmon integration, a fuzz-harness generator, one-command setup for laptop/WSL2/cloud/container, a local dashboard, and a test suite that runs on every push.

> Run it only against apps and systems you own or are authorised to test. A capture holds every token and personal field the app sent: captures and trace folders are created private and are gitignored.

![RE Toolkit pipeline](docs/images/pipeline.svg)

## Contents

- [Use cases](#use-cases)
- [The idea](#the-idea)
- [At a glance](#at-a-glance)
- [How it works](#how-it-works)
- [Install anywhere](#install-anywhere)
- [Usage](#usage)
  - [Capture and trace](#capture-and-trace)
  - [Websites and Windows browsers, however you connect](#websites-and-windows-browsers-however-you-connect)
  - [Who called the TLS write](#who-called-the-tls-write)
  - [From an offset to the function](#from-an-offset-to-the-function)
  - [Capabilities, strings, packers, symbols](#capabilities-strings-packers-symbols)
  - [Memory analysis](#memory-analysis)
  - [N-day patch diffing](#n-day-patch-diffing)
  - [Fuzz the parser you found](#fuzz-the-parser-you-found)
  - [YARA, hunt rules, VirusTotal](#yara-hunt-rules-virustotal)
  - [MITRE ATT&CK / ATLAS, Maltego, Sysmon](#mitre-attck--atlas-maltego-sysmon)
  - [Model review and Codex](#model-review-and-codex)
- [Dashboard](#dashboard)
  - [Open the dashboard from another machine (SSH, cloud, WSL2)](#open-the-dashboard-from-another-machine-ssh-cloud-wsl2)
- [Platforms](#platforms)
- [Testing and what was verified](#testing-and-what-was-verified)
- [Safety and privacy](#safety-and-privacy)
- [Limits](#limits)
- [Sources](#sources)
- [License](#license)

Deeper docs: [Walkthrough (start to finish)](docs/walkthrough.md) · [Websites and Windows browsers](docs/web-capture.md) · [Windows programs](docs/windows.md) · [Field guide (command-first)](docs/field-guide.md) · [Setup](docs/setup.md) · [Reverse engineering](docs/reverse-engineering.md) · [Patch diffing](docs/patch-diffing.md) · [Memory](docs/memory.md) · [Integrations: MITRE/Maltego/Sysmon/Frida](docs/integrations.md) · [Fuzzing](docs/fuzzing.md) · [File formats](docs/file-formats.md) · [VirusTotal](docs/virustotal.md) · [Model review](docs/llm.md) · [Dashboard](docs/dashboard.md) · [Codex prompt](prompts/codex-trace.md)

## Use cases

Each one is a real job, the commands that do it, and what you end up with. Run them only against software and systems you own or are authorised to test.

**Privacy check before you roll out an app.** Find out what personal data the app sends, to whom, and which code sends it, before it reaches your users.
`capture.sh` while you use the app, then `trace.sh`. You get every request with its field names (`device_id`, `locale`, `email`...), the host it went to, and the `file:line` that built it, ready for a data-protection review.

**What does this website send, and which script sends it?** A web app your company is about to adopt, a vendor portal, your own site's third-party tags. Find every request the page makes, with its fields, and the line of JavaScript behind each.
`capture_web.sh` on Linux, `capture-web.ps1` on Windows to browse the site in Chrome, then `trace_web.sh`. You get the page's requests separated from the browser's own, the site's code pulled out of the capture, and `file:line` for each request. It works over WSL2, SSH, a cloud VM or a container: [docs/web-capture.md](docs/web-capture.md).

**Vendor or third-party software review.** A monitoring agent, an SDK or a desktop client is "phoning home". Find out what it sends and how often.
Same capture and trace, plus `yara -r rules/yara/analytics_sdks.yar ./app` to name the analytics, attribution and crash SDKs bundled inside. You get evidence to take back to the vendor, or to block specific hosts without breaking the product.

**Secrets shipped in a build.** Check whether a release carries live API keys, cloud credentials or private keys, and whether the app actually sends them.
`yara -r rules/yara/embedded_secrets.yar ./app` finds them; the trace shows whether one goes out in a request. You get the file, the key type and the request that leaks it.

**Incident response on an unknown binary.** A binary turned up on a host. What does it talk to, what can it do, and where else is it?
In a lab VM: capture and trace it, `capa -q` for its capabilities, `tls_stacks.sh` for the code making the calls, and `memory.sh` when the traffic can't be hooked. Then `yara_from_requests.py` builds a hunt rule and `mitre_map.py` an ATT&CK layer. You get indicators, a fleet-wide sweep rule and a report the rest of the team can read.

**N-day patch triage.** A vendor shipped a security update with no details. Find out what it fixed, and which of your hosts are still vulnerable.
`patchdiff.sh --apt <package>` (or `--old`/`--new` for any two builds) diffs the binaries, ranks the changed functions by how much each looks like a fix, and writes a YARA signature that tells a patched build from an unpatched one.

**Product security on your own code.** Before release, confirm your app sends only what it's supposed to, then harden the parser that handles server responses.
Capture and trace your own build to diff intended traffic against actual traffic. Then `fuzz_harness.py` scaffolds an AFL++/libFuzzer harness for the parser the trace located, seeded from real captured messages.

**AI application review.** Find out what an app sends to model APIs (prompts, user data, keys) and whether an AI key is compiled into it.
The trace flags requests to OpenAI, Anthropic, Gemini and other model endpoints, and `mitre_map.py` maps them, and any embedded AI keys, to MITRE ATLAS techniques. You get the exact fields sent to the model and the code that sends them.

**Detection engineering.** Turn any of the above into content your SOC can use.
`yara_from_requests.py` makes hunt rules from captured endpoints, `mitre_map.py` writes an ATT&CK Navigator layer, `export_maltego.py` builds a code → URL → domain → IP graph, and `sysmon_events.py` ties Sysmon network events back to the requests.

## The idea

A request leaving an app is the visible end of a thread that runs all the way back through the code. The classic way to read it — a man-in-the-middle proxy with a trusted CA — fails the moment an app pins its certificate, and it tells you *what* left but nothing about *which code* sent it. eBPF changes the first half: [ecapture](https://github.com/gojue/ecapture) hooks the TLS library itself, below the socket and above the cipher, so it reads the plaintext the app actually handed to OpenSSL (or BoringSSL, GnuTLS, NSS, Go's `crypto/tls`) with no proxy and no certificate to refuse. RE Toolkit is what you build on top once you have that: a way to pull the whole thread — request → field names → the function that assembled them → its callers → the bug or the patch.

## At a glance

| Question | Answered by | Output |
| --- | --- | --- |
| What left the app? | ecapture + `requests_from_pcap.py` (tshark), cross-checked by REA | every HTTP/1.x and HTTP/2 request, field **names** only, flagged if it carries data |
| What does a website send, from a Windows browser? | `capture_web.sh` (recording proxy) + `capture-web.ps1` + `trace_web.sh` | the page's requests (apart from the browser's own), the site's scripts, and the script line behind each request |
| Where did it go? | the same, plus VirusTotal | host, IP, TLS SNI; reputation and categories |
| Which code built it? | `unpack.py` + `match_source.py` | ranked `file:line` / `file@0xOFFSET` candidates per request |
| Who actually sent it, live? | `tls_stacks.sh` (gdb/bpftrace), Frida, or the Windows debuggers | the call stack at each TLS write, caller as `library@0xOFFSET` + function start |
| What is that function? | REA → Ghidra / IDA / Hopper, or `llm_review.py` | decompiled code, callers, where each field comes from |
| What can the binary do? | capa (ATT&CK/MBC), FLOSS, YARA | capabilities, deobfuscated strings, secrets, pinning, SDKs, packers |
| Is this request still in memory? | `memory.sh` (core dump, Volatility 3) | where captured hosts/paths/fields live; which process connected where |
| What did a patch change? | `patchdiff.sh` (ghidriff) | ranked fix sites, the added checks, a YARA sig that tells patched from vulnerable |
| How do I fuzz the parser? | `fuzz_harness.py` | a buildable AFL++/libFuzzer harness + seed corpus |
| How does this map to ATT&CK/ATLAS? | `mitre_map.py` | techniques with evidence + an ATT&CK Navigator layer |

Inputs: ecapture pcapng, any pcap + TLS keylog, HAR, browser case folders (`upstream.pcap` + `keys.log`); source trees, APK/AAB/XAPK, IPA, JAR/AAR/WAR, Electron asar, deb, rpm, AppImage/snap/squashfs, 7z/rar/msi/dmg/iso, tarballs, ELF, PE, Mach-O (incl. universal), DEX, .class, .NET, minified JS with source maps. Full list: [docs/file-formats.md](docs/file-formats.md).

## How it works

ecapture attaches eBPF probes to the app's TLS library. In pcapng mode it writes the encrypted packets plus the session keys (a Decryption Secrets Block), so Wireshark, tshark and REA decrypt the file with nothing else. There is no proxy in the middle, so a pinned app has nothing to refuse:

![Where ecapture reads TLS data compared with a proxy](docs/images/tls-hook.svg)

From the capture, `requests_from_pcap.py` lists every request and the names of the fields it sent. `match_source.py` searches the app for what a developer had to type — host, path, field names, custom headers — weighted and ranked per file. A hit is a lead; the call path confirms it, and when the code is compiled, the live call stack (`tls_stacks.sh` / Frida) and the decompiler (REA + Ghidra) take over:

![From a captured request to the code that built it](docs/images/attribution.svg)

## Install anywhere

One command builds the whole kit on a fresh Ubuntu machine — laptop, server, WSL2, a cloud VM, or a container:

```bash
git clone https://github.com/pjcampbe11/re-toolkit.git && cd re-toolkit
sudo bash scripts/bootstrap.sh            # dry run: shows the plan and detects the environment
sudo bash scripts/bootstrap.sh --yes      # full install: capture pipeline + RE workbench + memory + diff + frida
```

`bootstrap.sh` detects local/WSL2/cloud/container, installs the apt packages, Node 24 (checksum-verified), REA, graphify, ecapture (built from source, pinned), and the reverse-engineering workbench, then runs `doctor.sh`. For a cloud VM, paste [`deploy/cloud-init.yaml`](deploy/cloud-init.yaml) as user-data; for an analysis container, build [`deploy/Dockerfile`](deploy/Dockerfile). Profiles: `--profile full` (default), `capture`, or `analysis` (files only, no eBPF — for containers). Add just the RE workbench to an existing install with `sudo bash scripts/setup_re.sh --yes`.

![setup.sh dry run and doctor.sh](docs/demos/01-setup.gif)

Full instructions, including WSL2: [docs/setup.md](docs/setup.md).

## Usage

> **New to reverse engineering?** You don't need an RE background to get the first,
> most useful answers out of this. Capturing traffic and reading `trace/report.md` tells you
> what an app sends and which source line sent it, using nothing but the commands below. The
> deeper steps (decompiling, diffing a patch, fuzzing) are there when a job needs them, and
> each one has a short explainer and a tip where it comes up. If you'd rather click than type,
> the [dashboard](#dashboard) runs the common sequences as buttons. Start with the
> [walkthrough](docs/walkthrough.md) for a narrated run, or [a worked
> example](docs/walkthrough.md#worked-example-a-privacy-check-on-an-app).

The GIFs below are recordings of the real commands against this repo's test material (`bash demos/prepare.sh`, then `python3 demos/record.py`). Nothing in them is mocked.

### Capture and trace

```bash
yara rules/yara/tls_libraries.yar ./app                 # which TLS library -> which module
sudo bash scripts/capture.sh --pid 4242                 # OpenSSL/BoringSSL; --gnutls / --gotls for the others
bash scripts/trace.sh --pcap captures/*/capture.pcapng --app ./app --out trace
#   add: --vt (live VirusTotal) --capa (capabilities) --mobile (ATT&CK Mobile) --llm (model review)
```

`trace.sh` unpacks the app, lists what left, has REA read the capture independently, matches each request to code, builds a hunt rule, runs YARA, maps to ATT&CK/ATLAS, exports for Maltego, and writes `trace/report.md`.

> **Tip.** Run step one first: `yara rules/yara/tls_libraries.yar ./app` names the TLS library, which decides the capture mode. If it comes back empty the app is probably statically linked (common with Go), and you capture with `--gotls <binary>` or fall back to [memory analysis](#memory-analysis). `trace.sh` reads a plain pcap or a HAR too, so you can try the whole flow on traffic you already have before you capture anything live.

![picking the module and building the capture command](docs/demos/02-capture.gif)

A live capture, recorded as root on Ubuntu 26.04 under WSL2: ecapture hooks curl's OpenSSL, the pcapng is decrypted with the keys it carries, REA agrees, and the request lands on `src/telemetry.js:31`. No CA, no proxy.

![live ecapture capture on Ubuntu 26.04 under WSL2](docs/demos/live-capture.gif)

![trace.sh end to end](docs/demos/03-trace.gif)

Captures can also be a plain pcap plus a TLS keylog, or a HAR from DevTools/mitmproxy/Burp:

```bash
python3 scripts/requests_from_pcap.py capture.pcapng --summary
python3 scripts/requests_from_pcap.py any.pcap --keylog keys.log
python3 scripts/requests_from_pcap.py session.har --summary --only-data
```

![what left: pcapng and HAR](docs/demos/04-what-left.gif)

### Websites and Windows browsers, however you connect

eBPF sees programs on the Linux box. A browser on Windows (next to WSL2, or on the laptop you SSH from) never sends a packet through it, so the toolkit routes the browser through it instead. A pass-through proxy on Linux records every TLS stream straight into a pcap (no CA, nothing decrypted in the middle, no root, nothing dropped), and Chrome writes its own TLS keys for decrypting it later.

![Browse on Windows, capture and trace on Linux](docs/images/web-capture.svg)

```bash
bash scripts/capture_web.sh --case ~/cases/web1                  # Linux: the recording proxy
```

```powershell
# Windows, one line for how you reach the Linux box:
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo wsl:~/cases/web1 -RunTrace          # WSL2
.\windows\capture-web.ps1 -SshTunnel you@server -Url https://site -SendTo you@server:cases/web1 -RunTrace      # SSH / cloud VM
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo C:\cases\web1                       # container (-p 127.0.0.1:8080:8080)
.\windows\capture-web.ps1 -Capture local -Url https://site                                                    # no Linux box yet
```

A Chrome window opens with a fresh private profile: browse, close it, and `-RunTrace` prints the requests the page sent and the line of the site's JavaScript behind each. `trace_web.sh` pulls the site's scripts out of the decrypted capture to search, keeps the browser's own background requests in a separate list, and hands the rest to `trace.sh`. `-Headless` runs with no window (over an SSH session into Windows, or in automation), and `-App` does the same for any Windows program that honours proxy variables and writes a key log (Node.js, Python, Chromium/Electron).

> **Tip.** Read the rows that carry data first, and look at hosts that aren't the site you opened: those were sent by something the page loaded (analytics, ads, fonts), and the matched `file:line` says which script. Minified bundles all match on line 1; if the page referenced a source map, `assets-index.json` lists it, and dropping that `.map` into `assets/` turns the hit into the original `src/...` file and line.

Every setup above was run live on Windows 11; the details, the output and troubleshooting are in [docs/web-capture.md](docs/web-capture.md).

### Who called the TLS write

A string match tells you where the code *probably* is. To prove which code *actually* made a
call, catch the stack at the moment of the send. The toolkit records each caller as a
position inside a file on disk, which is exactly what a decompiler wants:

![From a live call stack to the function that sent it](docs/images/stack-to-function.svg)

> **New to this?** A live address like `0x7f3a...` is different every run, because the OS
> loads libraries at a random base (ASLR). Subtract the library's load base and you get the
> *file offset*, a fixed position inside the file on disk that you, a decompiler, and a
> teammate on another machine all see the same way. `tls_stacks.sh` does that subtraction for
> you and also finds the start of the enclosing function, so you can open it directly.


`match_source.py` finds the string; the live call stack proves who sent it, with no source and no proxy. On Linux, `tls_stacks.sh` breakpoints the TLS write functions (gdb) or uses eBPF uprobes (bpftrace), and resolves each caller to `library@0xFILEOFFSET` plus the start of its function (from `.eh_frame`), which is exactly what the decompiler wants:

```bash
sudo bash scripts/tls_stacks.sh --count 10 --out stacks -- curl -s https://host/path
sudo bash scripts/tls_stacks.sh --engine bpftrace --pid 1234 --duration 30 --out stacks
```

On **Windows, macOS, Android and iOS**, where ecapture can't reach, [Frida](frida/README.md) does the same in-process and prints the same format:

```bash
frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt    # Android/iOS
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
```

Native Windows debuggers are covered too, same output: [`debuggers/x64dbg_tls_stacks.py`](debuggers/x64dbg_tls_stacks.py), [`debuggers/windbg_tls_stacks.js`](debuggers/windbg_tls_stacks.js), and the legacy [`debuggers/immunity_tls_stacks.py`](debuggers/immunity_tls_stacks.py). They run **on Windows** next to the program, hooking SChannel (`EncryptMessage`, Windows' own TLS) as well as OpenSSL and NSS; you bring the log back to Linux, and `tls_stacks.py --binaries` turns each frame into a file offset and function start from the `.exe`'s own unwind table. **[Windows programs: which code sent it](docs/windows.md)** walks through it end to end on Windows' own `curl.exe`, with Frida, x64dbg and WinDbg agreeing on the same function.

### From an offset to the function

A compiled hit is a byte offset. Hand it to Ghidra (free, ships here), IDA or Hopper through REA:

```bash
python3 scripts/match_source.py trace/requests.jsonl ./bin --format markdown   # beacon@0x20b8
rea decompile ./bin/beacon --file-offset=0x20b8 --provider ghidra --json       # or ida / hopper
```

![byte offsets in ELF and Go binaries](docs/demos/08-native.gif)

> **Tip.** A string match is a lead, not a verdict. The same host or field name can sit in dead code, a test fixture, or a bundled SDK the app never calls. Confirm it with the call path (the live stack above, or the decompiler's xrefs) before you name it the sender. In a stripped binary, start from the offset's cross-references and walk *up* to the exported function.

Engine setup and the walk from offset to function to callers: [docs/reverse-engineering.md](docs/reverse-engineering.md).

### Capabilities, strings, packers, symbols

```bash
capa -q ./bin                                   # capabilities, mapped to ATT&CK/MBC (Mandiant FLARE)
floss -q ./bin                                  # stack, tight and decoded (obfuscated) strings
yara rules/yara/packers.yar ./bin               # packed? strings are useless until unpacked
python3 scripts/fetch_pdb.py app.exe *.dll      # Windows PDBs from the MS symbol server, GUID+age verified
debuginfod-find debuginfo ./bin                 # Linux debug symbols on demand
```

The symbol cache (`_NT_SYMBOL_PATH`, WinDbg syntax) drops straight into Ghidra's symbol-server config.

### Memory analysis

When the TLS stack can't be hooked (static, custom or unusual TLS), the plaintext still passes through memory. The app has to assemble a readable request before it encrypts it, so the hosts, paths and field names from your capture are sitting in the process's heap. You scan live memory or a core dump for them:

```bash
sudo bash scripts/memory.sh scan --pid 1234 --trace trace       # YARA + hunt rule on live process memory
sudo bash scripts/memory.sh dump --pid 1234 --out mem           # gcore
bash scripts/memory.sh hunt mem/core.1234 --trace trace         # where captured hosts/paths/fields live, by region
bash scripts/memory.sh vol image.raw --os linux --symbols syms --out vol --trace trace   # Volatility 3 + conn/process map
```

[docs/memory.md](docs/memory.md).

### N-day patch diffing

When a vendor ships a security update, the fix is in the diff. `patchdiff.sh` diffs the old and new build with [ghidriff](https://github.com/clearbluejar/ghidriff) (Ghidra-based, no IDA), ranks the changed functions by how much each looks like a fix, and writes a YARA signature that tells a patched build from a vulnerable one:

```bash
bash scripts/patchdiff.sh --apt libexpat1 --path "/usr/lib/x86_64-linux-gnu/libexpat.so.1*" --out diff
bash scripts/patchdiff.sh --old vuln/clfs.sys --new patched/clfs.sys --out diff
sed -n '/Likely fix/,/## /p' diff/patchdiff.md
```

![From a security update to the fix it made](docs/images/patch-diff.svg)

> **Why this matters even if you never RE.** When a vendor ships a security fix, attackers
> diff it to find the bug, so the gap between patch and exploit is short. The same diff tells
> *you* what was actually broken (to judge your exposure) and hands you a YARA signature that
> says which of your hosts are still on the vulnerable build. Start with the top-ranked
> function's diff: a new `if (len > ...) return error` is the classic shape of a memory-safety
> fix.

This is the public, open-source form of the workflow Project Zero and others describe for root-causing n-days. [docs/patch-diffing.md](docs/patch-diffing.md).

### Fuzz the parser you found

Once you've located a parser, fuzz it. `fuzz_harness.py` scaffolds a coverage-guided harness (AFL++ and libFuzzer), seeded from the trace:

```bash
python3 scripts/fuzz_harness.py --target parse_response --header proto.h --source src/proto.c --trace trace --out fuzz
bash fuzz/build.sh && bash fuzz/run.sh          # or: bash fuzz/run.sh afl
```

[docs/fuzzing.md](docs/fuzzing.md).

### YARA, hunt rules, VirusTotal

```bash
yara -w -r rules/yara/*.yar ./app                               # secrets, pinning, SDKs, TLS lib, packers, AI keys
python3 scripts/yara_from_requests.py trace/requests.jsonl --only-data > hunt.yar
yara -r hunt.yar /srv/software                                  # the same endpoints in other builds/apps/shares
python3 scripts/vt_enrich.py --requests trace/requests.jsonl --files ./app --binaries-only --dry-run
```

| Rule file | Tells you |
| --- | --- |
| `tls_libraries.yar` | which ecapture module to use, or that none fits |
| `cert_pinning.yar` | the app pins certificates (why a proxy fails) |
| `embedded_secrets.yar` | AWS, Google, PEM keys, Slack, Stripe live, GitHub, and OpenAI/Anthropic API keys in the app |
| `analytics_sdks.yar` | analytics, attribution, ads and crash SDKs by endpoint |
| `packers.yar` | UPX-packed binaries |

![YARA sweep and hunt rule](docs/demos/09-yara.gif) ![VirusTotal dry run](docs/demos/10-virustotal.gif)

VirusTotal is lookup-only (no upload code), paced for the free tier, cached; internal names and private IPs are never sent. [docs/virustotal.md](docs/virustotal.md).

### MITRE ATT&CK / ATLAS, Maltego, Sysmon

```bash
python3 scripts/mitre_map.py trace --mobile          # ATT&CK + ATLAS, writes an ATT&CK Navigator layer
python3 scripts/export_maltego.py trace              # code -> URL -> domain -> IP as maltego.csv
python3 scripts/sysmon_events.py sysmon.xml --requests trace/requests.jsonl   # which process connected where
```

Every technique ID is checked against MITRE's own published data (`build_mitre_table.py`), so a typo or a retired technique fails CI. [docs/integrations.md](docs/integrations.md).

### Model review and Codex

```bash
python3 scripts/llm_review.py trace --app ./app --dry-run                  # read the exact prompts first
python3 scripts/llm_review.py trace --app ./app --provider ollama --model qwen2.5:7b
cd ./app && codex -m gpt-6.3-astra     # then /goal and paste prompts/codex-trace.md
```

Names only, never values; secrets in code excerpts are redacted; a non-local endpoint needs `--allow-remote`; the answer is schema-checked and labelled an opinion. [docs/llm.md](docs/llm.md).

![model review: prompts preview and the remote guard](docs/demos/14-model-review.gif)

## Dashboard

```bash
python3 dashboard/server.py --root ~/cases
# open the printed http://127.0.0.1:8765/?token=... (on WSL2: in a Windows browser)
```

Pick a capture and an app, press a playbook, watch it run, read the results in tabs.

![dashboard](docs/demos/dashboard.gif)

**Browser cases are built in.** The *Browser cases* panel lists every `capture_web.sh` case folder under the dashboard's roots: its size, how many TLS secrets its `keys.log` holds, how many connections the proxy made, which browser or program, and the URLs opened. Click one to load it; the case's `keys.log` is used automatically, and the Web playbooks light up. *Web trace* runs `trace_web.sh` and shows its report, code matches, the site's code and the browser's own traffic as tabs. Every other playbook (Quick triage, Full trace...) also reads a browser case as it is.

![dashboard: browser case to web trace](docs/demos/dashboard-web.gif)

**Capture from the dashboard, even on a server you SSH into.** *Capture a website* starts and stops the recording proxy on the dashboard's machine (no root). On a server, one `ssh -L 8765:127.0.0.1:8765 -L 8080:127.0.0.1:8080 you@server` brings both the dashboard and the proxy to your PC, and the panel shows the exact `capture-web.ps1` line for the case. With `windows\launcher.ps1` running on your PC, the dashboard's **Open** and **Run program** buttons start Chrome/Edge (or a program you approved) on your PC for you; `keys.log` comes back to the server by itself when the browser closes. The launcher listens on your PC's `127.0.0.1` only and answers only the dashboard, with a token. Verified from Chrome on Windows 11 against a dashboard reachable only over SSH: [docs/web-capture.md](docs/web-capture.md#from-the-dashboard-wsl2-or-a-server-you-ssh-into-aws-included).

| Group | Playbooks |
| --- | --- |
| Core | Full trace · Quick triage · Find the code · Full trace + capa |
| Web | Web trace (browser case) · Web trace + browser traffic · What the page sent (quick) · Browser capture commands |
| Reverse engineering | Package deep dive · Secrets and pinning · SDK inventory · Code graph · Binary triage · Windows symbols |
| Intel | ATT&CK + ATLAS map · Maltego export · VirusTotal plan / live |
| AI assist | Model review · Preview prompts |
| Setup | Host check · Capture command |

Local-only, token-protected, no shell. Add your own combinations in `dashboard/playbooks.json`: [docs/dashboard.md](docs/dashboard.md).

### Open the dashboard from another machine (SSH, cloud, WSL2)

The dashboard listens on the machine's own `127.0.0.1` only, so nothing else on the network can reach it. To use it from your laptop's browser, bring that port to you:

**WSL2 → your Windows browser.** Nothing to do: start it in Ubuntu and open the printed `http://127.0.0.1:8765/?token=...` in Edge or Chrome on Windows. WSL forwards localhost by default.

**A remote or cloud Ubuntu box you SSH into.** One command from your laptop (Linux, macOS, or Windows PowerShell, which has `ssh` built in) both logs you in and opens the tunnel:

```bash
ssh -L 8765:127.0.0.1:8765 you@your-server          # keep this session open
cd re-toolkit && python3 dashboard/server.py --root ~/cases   # run this inside it
```

Then open the printed `http://127.0.0.1:8765/?token=...` on your laptop. The tunnel lasts as long as that SSH session.

> **Keep the same port number on both sides of `-L`.** The dashboard only answers requests addressed to its own `127.0.0.1:PORT`/`localhost:PORT` (that blocks DNS-rebinding attacks), so `-L 9000:127.0.0.1:8765` gets `403 bad Host header`. If 8765 is busy on your laptop, move both ends: `ssh -L 8766:127.0.0.1:8766 ...` and `server.py --port 8766`.

**In a container.** Start it with `--host 0.0.0.0` (allowed only inside a container) and publish it to loopback: `docker run -p 127.0.0.1:8765:8765 ...`.

The same forwards work for **capturing a browser on your laptop** through the box: see [Websites and Windows browsers](#websites-and-windows-browsers-however-you-connect) (`capture-web.ps1 -SshTunnel` opens its own forward to the capture proxy, next to this one).

If WSL2 ever refuses the connection, localhost forwarding has been turned off: put `localhostForwarding=true` under `[wsl2]` in `%UserProfile%\.wslconfig`, then run `wsl --shutdown` and start Ubuntu again.

## Platforms

Capture needs Linux (eBPF); the analysis half runs anywhere, and Frida reaches Windows, macOS, Android and iOS.

| Platform | Status |
| --- | --- |
| Ubuntu 26.04 LTS | Supported. CI runs the suite and a live capture; verified on a real WSL2 install |
| Ubuntu 24.04 LTS | Supported. CI runs the suite and a live capture |
| WSL2 (Ubuntu 24.04/26.04) | Supported. eBPF captures programs inside WSL; Windows browsers and proxy-aware programs are captured through `capture_web.sh` ([docs/web-capture.md](docs/web-capture.md)), and other Windows programs are hooked with Frida or a debugger ([docs/windows.md](docs/windows.md)) |
| Cloud VM | `deploy/cloud-init.yaml`; dashboard and browser capture through SSH tunnels |
| Containers | Analysis profile (no eBPF capture); browser capture works with no extra capabilities. `deploy/Dockerfile` |
| Windows | Browsers and proxy-aware programs: `windows/capture-web.ps1` (Chrome/Edge, Node.js, Electron; verified on Windows 11 over WSL2, SSH, a container and on its own). Other programs: the hook step runs on Windows (Frida, x64dbg, WinDbg; verified against `curl.exe`/SChannel). Analysis on Linux or WSL2. [docs/web-capture.md](docs/web-capture.md) · [docs/windows.md](docs/windows.md) |
| macOS / Android / iOS | Via Frida, for the hook step; analysis on Linux |

## Testing and what was verified

```bash
python3 -m pytest tests -q        # 230+ tests
```

![the test suite](docs/demos/13-tests.gif)

The suite covers decryption and parsing, REA agreement, code matching (ELF/Go offsets byte for byte, source maps), every file format (nested, with traversal/symlink/zip-bomb refused), YARA, VirusTotal (fake API), the model review (fake Ollama/OpenAI/Anthropic), the dashboard (token, Host header, path roots), the MITRE mapping (every ID real and current), patch-diff ranking and signatures, the fuzz harness (compiles and runs), the TLS-stack tools (the parser on gdb, bpftrace, Frida, x64dbg and WinDbg logs, including real ones recorded on Windows; PE `.pdata` and ELF `.eh_frame` function starts; the x64dbg script against a stand-in for its client; Frida live against curl), PDB fetching (CodeView + MSF parsing, GUID/age match), memory scan/dump/hunt, browser capture (the recording proxy over CONNECT and SOCKS5, a 1.3 MB download that must come out of the pcap byte-identical, IPv6 packets, page/browser classification, asset extraction, `trace_web.sh` on a recorded case, and a PowerShell parse of `capture-web.ps1`), shellcheck, and every doc link.

Beyond the unit tests, the whole kit was installed and run on a **real Ubuntu 26.04.1 machine under WSL2** (kernel 6.18):

- `doctor.sh` passes the real `bpf()` syscall test; the full suite passes (141 on the machine, 195+ in the sandbox).
- A **live ecapture capture** of curl decrypts, cross-checks with REA, and matches to `src/telemetry.js:31`.
- The RE workbench installed and ran on real binaries: **capa** and **FLOSS** on `/usr/bin/curl` and Windows `curl.exe`; **fetch_pdb.py** downloaded verified PDBs for `kernel32.dll`, `ntdll.dll`, `winhttp.dll`, `notepad.exe` from Microsoft's symbol server; **REA's Ghidra provider** (Ghidra 12.2, JDK 25) decompiled real functions; **tls_stacks.sh** caught curl's `SSL_write` caller and the offset landed exactly after the `call SSL_write@plt`.
- **Patch diffing** ran end to end on a real security update, **libexpat1 2.7.4-1 → 2.7.4-1ubuntu0.5**: ghidriff reported 2 added and 54 modified functions, the shortlist ranked the real fix function first with its added bounds checks, and the generated YARA signature matched the patched build and not the vulnerable one.
- On Windows 11, against Windows' own `curl.exe` (SChannel): **Frida** (`frida/tls_hooks.js`, Frida 17), **x64dbg** (`x64dbg_tls_stacks.py` with x64dbg Automate) and **WinDbg** (`windbg_tls_stacks.js` in cdb) all caught the send and named the same caller; `tls_stacks.py --binaries` found its function start in `.pdata`, which matches WinDbg's Microsoft symbols and the disassembly, and **REA's Ghidra provider** decompiled that function from the PE by file offset. The three logs are test fixtures, and the Frida script also runs live against curl in CI.
- **Browser capture** on the same Windows 11 PC (Chrome/Edge 159, Windows PowerShell 5.1): through WSL2, through an SSH login (port forward, and `ssh -D`), through a Docker container with `--cap-drop ALL`, and with no Linux box (`-Capture local`, over IPv6). Each one delivered `keys.log` to the right place, decrypted, pulled the site's scripts out byte-exact and traced the page's requests; `-RunTrace` ran the trace over SSH. A Node.js program run with `-App` was traced to its source line. The dashboard did the whole loop from Chrome on Windows against a server reachable only over SSH: start the capture, open a site and run a program on the PC through `windows/launcher.ps1`, stop, Web trace.

Not re-tested per release: IDA/Hopper engines (commands follow REA's docs), live VirusTotal and the hosted OpenAI/Anthropic APIs (no keys; formats follow the providers' docs and are checked against fakes), the Windows debugger scripts (they need Windows; their recorded logs and a stand-in for the x64dbg client are tested), and Frida on Android/iOS devices.

## Safety and privacy

- Captures, browser case folders and trace folders are created private (mode 700/600; owner-only ACL on Windows) and gitignored. A browser's `keys.log` decrypts everything in its capture, so it's treated like a password file.
- The browser-capture proxy is pass-through: no CA, nothing decrypted or re-signed in the middle. It binds 127.0.0.1 unless you pass `--allow-remote`, and the browser runs in a fresh private profile each time (your cookies and logins aren't used).
- No captured value appears in any output unless you pass `--preview`.
- Nothing from the app is executed. Archives can't write outside the output folder; AppImages are read, never run.
- VirusTotal is lookup-only; internal names and private IPs never leave the machine.
- A model sees only names, paths and short code excerpts with secrets redacted, and only a local one unless you opt in.
- The dashboard listens on 127.0.0.1 and needs a per-start token; keys come from the environment, never command lines or the browser.
- Every pinned download (ecapture, Ghidra, capa, FLOSS, jadx, Node) is verified against a published SHA-256 before use.

## Limits

- Capture covers the TLS libraries ecapture has modules for. rustls, mbedTLS and wolfSSL have none (`tls_libraries.yar` tells you); use the library's keylog support, Frida, or the debugger hooks instead.
- HTTP/3/QUIC and non-HTTP protocols inside TLS aren't parsed by `requests_from_pcap.py` (tshark and REA can still read the packets). Browser capture turns QUIC off so pages fall back to HTTP/2.
- Browser capture needs a program that writes a TLS key log and honours a proxy (Chromium/Edge, Firefox, Node.js, Python, OpenSSL-based tools). Windows' own TLS (Schannel: .NET, WinHTTP, `curl.exe`) writes none: use the Frida or debugger hooks in [docs/windows.md](docs/windows.md).
- A string match is a lead, not proof; confirm with the call stack or the decompiler.
- Patch diffing and fuzzing are only as good as the two builds / the harness you give them, and are for authorised research.

## Sources

- ecapture — <https://github.com/gojue/ecapture>, <https://ecapture.cc>
- REA — <https://github.com/morluto/rea> · graphify — <https://github.com/Graphify-Labs/graphify>
- Ghidra (NSA) — <https://github.com/NationalSecurityAgency/ghidra>
- capa & FLOSS (Mandiant FLARE) — <https://github.com/mandiant/capa>, <https://github.com/mandiant/flare-floss>
- Volatility 3 & dwarf2json — <https://github.com/volatilityfoundation/volatility3>, <https://github.com/volatilityfoundation/dwarf2json>
- ghidriff — <https://github.com/clearbluejar/ghidriff> · BinDiff (Google) — <https://github.com/google/bindiff> · Diaphora — <https://github.com/joxeankoret/diaphora>
- Frida — <https://frida.re> · x64dbg — <https://github.com/x64dbg/x64dbg> · jadx — <https://github.com/skylot/jadx>
- AFL++ — <https://github.com/AFLplusplus/AFLplusplus> · libFuzzer — <https://llvm.org/docs/LibFuzzer.html>
- MITRE ATT&CK — <https://attack.mitre.org> · MITRE ATLAS — <https://atlas.mitre.org> · ATT&CK Navigator — <https://github.com/mitre-attack/attack-navigator>
- Microsoft symbol server & PDB format — <https://learn.microsoft.com/windows/win32/debug/symbol-servers-and-symbol-stores>, <https://llvm.org/docs/PDB/>
- Sysinternals Sysmon — <https://learn.microsoft.com/sysinternals/downloads/sysmon> · Maltego table import — <https://docs.maltego.com>
- Wireshark TLS decryption, SSLKEYLOGFILE and pcapng Decryption Secrets Blocks — <https://wiki.wireshark.org/TLS> · editcap `--inject-secrets` — <https://www.wireshark.org/docs/man-pages/editcap.html>
- Fetch Metadata request headers (`Sec-Fetch-Site`), used to tell a page's requests from the browser's own — <https://www.w3.org/TR/fetch-metadata/>
- HTTP CONNECT (RFC 9110 §9.3.6) — <https://www.rfc-editor.org/rfc/rfc9110#name-connect> · SOCKS5 (RFC 1928) — <https://www.rfc-editor.org/rfc/rfc1928>
- Node.js `--tls-keylog` and `NODE_USE_ENV_PROXY` — <https://nodejs.org/api/cli.html>
- VirusTotal API v3 — <https://docs.virustotal.com/docs/api-overview>
- Ollama API — <https://docs.ollama.com/api/chat> · Anthropic Messages API — <https://platform.claude.com/docs/en/api/messages>

## License

[MIT](LICENSE). Use, change and share it, including in commercial tools; keep the copyright notice. The YARA rules match public endpoint names and documented credential formats.
