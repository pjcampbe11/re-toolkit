# Walkthrough: one run, start to finish

A narrative version of a single investigation, for when you've just finished
`bash scripts/bootstrap.sh --yes`, `doctor.sh` is green, and you're looking at a prompt
wondering what to actually type. The [field guide](field-guide.md) is the terse,
expert-facing version of the same path; this one explains why each step is there.

By the end of one run you can answer, with evidence: **what did this app send, where did
it go, and which code sent it?** That's the question behind a privacy review, a vendor
assessment, an incident or a release check, and it's usually the slow part of all of them.

The whole tool is one loop: **capture what an app sends, tie each request back to the code
that built it, then go down into that code.** You rarely run every step. You stop at the
point that answers your question.

Run it only against apps and systems you own or are authorised to test. A capture holds
every token and personal field the app sent, so `captures/` and `trace/` are gitignored.

- [Try it with no target](#try-it-with-no-target)
- [Step 1 — pick the capture module](#step-1--pick-the-capture-module)
- [Step 2 — capture the traffic](#step-2--capture-the-traffic)
- [Step 3 — trace it (the main event)](#step-3--trace-it-the-main-event)
- [Step 4 — confirm who sent it](#step-4--confirm-who-sent-it)
- [Step 5 — go into the code](#step-5--go-into-the-code)
- [Worked example: a privacy check on an app](#worked-example-a-privacy-check-on-an-app)
- [Where to go next](#where-to-go-next)
- [If something doesn't work](#if-something-doesnt-work)

## Try it with no target

Before you point it at anything real, run the loop against the repo's own test material so
you can see each step's output:

```bash
bash demos/prepare.sh                 # lays down a sample app, a capture and binaries
```

Then follow steps 1–3 below against what it creates. That's exactly what the README GIFs
record — nothing in them is mocked.

## Step 1 — pick the capture module

```bash
yara rules/yara/tls_libraries.yar ./app
```

ecapture hooks the app's TLS library, so you need to know which one it is. OpenSSL and
BoringSSL use the default module; GnuTLS and Go each need a flag (next step). If this also
reports certificate pinning, that only confirms why a proxy would have failed — it doesn't
affect you, because there's no proxy in this approach.

If it reports no known TLS library, the app may be statically linked or using something
unusual. Skip to [memory analysis](#where-to-go-next) in that case.

## Step 2 — capture the traffic

```bash
sudo bash scripts/capture.sh --pid 4242          # add --gnutls or --gotls if step 1 said so
```

Start the app and do the thing you want to observe — sign in, sync, open a screen. ecapture
writes `captures/<timestamp>/capture.pcapng` with the TLS session keys stored inside it
(a Decryption Secrets Block), so the file decrypts later with nothing else. Press Ctrl-C
when you're done. There is no CA to install and no proxy in the middle, so a pinned app has
nothing to reject.

Leave `-i` out and ecapture picks the default-route interface; use `-i lo` for a program
talking to a service on the same machine.

Already have traffic from elsewhere? You can start at step 3 instead with a plain pcap plus
a TLS keylog, or a HAR exported from DevTools, Burp or mitmproxy:

```bash
python3 scripts/requests_from_pcap.py capture.pcapng --summary
python3 scripts/requests_from_pcap.py any.pcap --keylog keys.log
python3 scripts/requests_from_pcap.py session.har  --summary --only-data
```

## Step 3 — trace it (the main event)

```bash
bash scripts/trace.sh --pcap captures/*/capture.pcapng --app ./app --out trace
```

This is the one command that does most of the work. It unpacks the app, lists every request
that carried data (field names only, not values), has REA read the capture independently as
a cross-check, matches each request to the `file:line` in source or the `binary@0xOFFSET` in
a compiled binary that most likely built it, builds a hunt rule, runs YARA, maps the
behaviour to MITRE ATT&CK/ATLAS, and writes **`trace/report.md`**.

Open `trace/report.md` and read it. For many investigations you are done here: you can see
what left, where it went, and the code that sent it. Useful add-ons:

```bash
bash scripts/trace.sh --pcap captures/*/capture.pcapng --app ./app --out trace \
  --capa      # capabilities (what the binary can do), mapped to ATT&CK
  --llm       # a local or API model's second opinion on each match
  --vt        # live VirusTotal lookups (lookup-only, free-tier paced, internal names never sent)
  --mobile    # use ATT&CK Mobile instead of Enterprise
```

Each match carries a confidence: `confirmed`, `likely`, or `unconfirmed`. A `likely` is a
lead, not proof. Step 4 is how you turn it into proof.

## Step 4 — confirm who sent it

A string that matches a host or field name tells you where the code *probably* is. To prove
which code actually made the call, catch the live call stack at the moment of the send:

```bash
sudo bash scripts/tls_stacks.sh --count 10 --out stacks -- curl -s https://host/path
```

Each caller resolves to `library@0xFILEOFFSET` plus the start of its function — which is
exactly the input the decompiler wants in step 5. On **Windows, macOS, Android and iOS**,
where ecapture can't reach, Frida does the same in-process and prints the same format:

```bash
frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
```

Native Windows debuggers (x64dbg, WinDbg) produce the same output too. For a Windows
program the hook runs on Windows and the rest of this walkthrough runs on Linux, with
copies of the program's `.exe`/`.dll` passed to `tls_stacks.py --binaries`:
[Windows programs: which code sent it](windows.md) walks through it end to end.

## Step 5 — go into the code

If the hit is in source, the trace already gave you `file:line` — open it and read the call
path. If it's a compiled binary, the hit is a byte offset; hand it to Ghidra (free, ships
here) through REA:

```bash
python3 scripts/match_source.py trace/requests.jsonl ./bin --format markdown   # -> beacon@0x20b8
rea decompile ./bin/beacon --file-offset=0x20b8 --provider ghidra --json       # or ida / hopper
```

Supporting looks, when the decompiled function alone isn't enough:

```bash
capa -q ./bin                                   # what the binary is capable of
floss -q ./bin                                  # stack, tight and decoded (hidden) strings
python3 scripts/fetch_pdb.py app.exe *.dll      # Windows symbols from the MS symbol server
debuginfod-find debuginfo ./bin                 # Linux debug symbols on demand
```

At this point you've gone from a packet on the wire to the named function that produced it.
That's the core loop.

## Worked example: a privacy check on an app

The steps above are the general path. Here is one specific job, run end to end, with the
real output.

**The job.** Your team wants to roll out a desktop app. Before it reaches users, you need to
know what it sends about them, where it goes, and which code is responsible, so the privacy
review is based on evidence instead of the vendor's word.

The repo's demo app stands in for the real one. It's a small Node app that fetches remote
config, sends telemetry and uploads crash reports, which is a typical mix. Its traffic was
captured with ecapture exactly as in step 2, so you can reproduce every result below.

**1. Set up the case.**

```bash
bash demos/prepare.sh && cd /tmp/re-toolkit-demo
# cases/capture.pcapng   the app's captured traffic (keys embedded, as ecapture writes it)
# cases/demo-app/        the app's code
```

With a real app, this is where you run `capture.sh` while you use it (step 2).

**2. Trace it.**

```bash
bash scripts/trace.sh --pcap cases/capture.pcapng --app cases/demo-app --out trace
```

```
[1] What left: decrypting and listing HTTP requests
 frame  proto  method  host                 path                why / fields
     8  http1  GET     cfg.demo.test        /config             query: app_version,locale
    21  http2  POST    telemetry.demo.test  /v1/collect         body: device_id,events,install_id
    43  http1  PUT     crash.demo.test      /api/crash-reports  body+authorization: device_id,stack
    55  http1  GET     cfg.demo.test        /healthz            no data: -
4 requests, 3 carry data

[2] Cross-check: REA reads the same capture independently
  REA: 4 request URIs, 3 TLS server names, coverage complete

[3] Which code: matching requests to file:line and binary offsets
     frame 8  GET cfg.demo.test/config                      ->  src/remote_config.js:19
    frame 21  POST telemetry.demo.test/v1/collect           ->  src/telemetry.js:31
    frame 43  PUT crash.demo.test/api/crash-reports         ->  src/crash.js:19
```

Already the picture is clear: three hosts, three of four requests carry data, and REA,
reading the same capture separately, agrees on what was there.

**3. Read the report and the code.** `trace/report.md` gives each request its fields, its
best code match with a score, and the runners-up. The telemetry request is the one a privacy
review cares about most:

```
### frame 21: POST telemetry.demo.test/v1/collect
- Fields sent: device_id, events, install_id; body 101 bytes
- Most likely code: src/telemetry.js:31 (score 10, matched /v1/collect, collect,
  device_id, events, install_id, x-sdk-version)
```

Open that line and the match is confirmed: the code builds exactly that body and sends it
(excerpt from `src/telemetry.js`):

```js
const body = JSON.stringify({
  device_id: deviceId,
  install_id: 'inst-7f3a',
  events: [{ name: 'app_open', ts: 1766160000 }],
});
const req = session.request({
  ':method': 'POST',
  ':path': '/v1/collect',          // src/telemetry.js:31
  ':authority': ENDPOINTS.telemetry,
  'x-sdk-version': '4.2.0',
});
```

**4. Find it everywhere else.** The trace wrote `trace/hunt.yar` from the captured endpoints.
Sweep every other build you have:

```bash
yara -r trace/hunt.yar cases/
```

It matches the same endpoints in the Electron build (`app.asar`, the minified bundle and its
source map) and in both native binaries (`beacon`, `beacon-go`). So the telemetry isn't
limited to one build, and the review applies to every platform you ship.

**5. Write it up.** What you hand the privacy review, all backed by files in `trace/`:

| Finding | Evidence | Action to discuss |
| --- | --- | --- |
| A persistent device ID and install ID go to a telemetry host on every launch | frame 21, `src/telemetry.js:31` | Disclose it, offer an opt-out, or block `telemetry.demo.test` |
| Crash reports send the device ID, a stack trace and an auth header | frame 43, `src/crash.js:19` | Check stacks can't contain user data; confirm retention |
| Config fetch sends the user's locale | frame 8, `src/remote_config.js:19` | Low risk; note it |
| The same endpoints are in the Electron and native builds | `yara -r trace/hunt.yar` | Review covers all platforms |

The ATT&CK section of the report lists the locale field as *System Language Discovery*.
That's a description of the behaviour, not a verdict: it's what the field would mean if the
software were malicious, which is useful context for the reviewer but not an accusation.

From here, the same trace feeds the other jobs in the README's
[use cases](../README.md#use-cases): a hunt rule for the SOC, an ATT&CK layer, a Maltego graph.

## Where to go next

These are branches you take only when the specific job calls for them:

| You want to… | Run |
| --- | --- |
| Do the same for a website, or a program on Windows | `bash scripts/capture_web.sh` on Linux, `.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo wsl:~/cases/web1 -RunTrace` on Windows ([docs/web-capture.md](web-capture.md), every way you connect) |
| Hunt the same endpoints across other builds or shares | `python3 scripts/yara_from_requests.py trace/requests.jsonl --only-data > hunt.yar` then `yara -r hunt.yar /srv/software` |
| Read plaintext from memory (TLS stack can't be hooked) | `sudo bash scripts/memory.sh scan --pid 1234 --trace trace` |
| Fuzz a parser you located | `python3 scripts/fuzz_harness.py --target parse_response --source src/proto.c --trace trace --out fuzz` |
| Root-cause a vendor's security patch (n-day) | `bash scripts/patchdiff.sh --apt libexpat1 --path "/usr/lib/x86_64-linux-gnu/libexpat.so.1*" --out diff` |
| Write it up for ATT&CK / a graph | `python3 scripts/mitre_map.py trace` · `python3 scripts/export_maltego.py trace` |
| Drive the whole trace from a dashboard with buttons | `python3 dashboard/server.py` ([docs/dashboard.md](dashboard.md)) |

Each has its own doc: [memory](memory.md), [fuzzing](fuzzing.md),
[patch diffing](patch-diffing.md), [integrations](integrations.md).

## If something doesn't work

- **Capture is empty.** The app's TLS library isn't the one that got hooked. Re-check with
  `yara rules/yara/tls_libraries.yar ./app` and pass `--libssl <path>` or the right module
  flag. Dynamically linked apps sometimes reach TLS through another library (for example
  libcurl) — `ldd ./app | grep -E 'ssl|tls|nss'`.
- **`doctor.sh` says a tool is missing or too old.** It prints the exact fix per tool. REA
  in particular must be 7.x to read a capture.
- **`bpf syscall` fails.** You're in a container, sandbox, or a VM with lockdown. Capture on
  a normal host; the analysis half (trace a pcap/HAR, decompile, diff, fuzz) still works
  anywhere.

Full install and a longer troubleshooting table: [docs/setup.md](setup.md).
