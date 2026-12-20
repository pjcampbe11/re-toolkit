# Codex prompt: confirm the call paths

`trace.sh` (or the dashboard) already did the deterministic part: what left, where it
went, which fields, and the most likely `file:line` or `binary@0xOFFSET` for each
request. This prompt has Codex confirm each candidate by following the code, instead of
starting from scratch.

## Start Codex

```bash
cd /path/to/the/app            # the folder you passed to trace.sh as --app
codex -m gpt-6.3-astra
```

For a long run, switch on Persistent mode inside Codex with `/goal` (or `/persistent`
where your Codex version offers it). Non-interactive:

```bash
codex exec -m gpt-6.3-astra -c model_reasoning_effort=persistent "$(cat prompt.txt)"
```

Codex needs REA and graphify registered (`bash scripts/setup.sh --yes`). In Codex,
graphify's skill is `$graphify`, not `/graphify`.

## The prompt

Replace `TRACE_DIR` with the trace folder (it holds `report.md`).

```text
You are confirming network-egress findings for an app I own or am authorised to test.

Inputs, already produced by deterministic tools (treat them as leads, not facts):
- TRACE_DIR/report.md      one section per request that carried data
- TRACE_DIR/matches.json   candidate code locations per request, ranked
- TRACE_DIR/requests.jsonl every request: host, path, field names, SNI
- TRACE_DIR/unpacked/      the app's packages, already extracted (if present)

For each request in report.md:
1. Start at its "Most likely code" location.
   - Source (file:line): run $graphify on this folder once, then use graphify's
     explain/path on the function that contains that line. Walk callers back to an
     entry point (UI handler, timer, startup hook, SDK init).
   - Binary (file@0xOFFSET): open the file with REA (provider ghidra, ida or hopper,
     whichever is configured), map the offset to an address, find the function that
     references the string at that offset, and decompile it. Walk its callers the same way.
2. Confirm that this code builds THIS request: same host or base URL, same path, and the
   same field names as requests.jsonl. If it doesn't, check the next candidate.
3. Note where each sent field's value comes from (device id, account, location, clipboard...).

Report one row per request:
request (method host path) | fields sent and their sources | code location (file:line,
or binary + function + address) | call chain to the trigger | confidence (confirmed /
likely / unconfirmed) | anything the deterministic match missed.

Rules: don't invent locations. If you can't confirm a path, say "unconfirmed" and why.
Don't send network traffic, don't run the app, don't upload anything.
```

## What the original viral version got wrong

| Post said | Actually |
| --- | --- |
| `ecapture tls -m pcapng ... --pcapfile` records TLS "in plaintext" | pcapng mode saves the encrypted packets plus the TLS keys (a Decryption Secrets Block). tshark, Wireshark and REA decrypt it. `-m text` prints plaintext instead. |
| Tell Codex to "run /graphify" | Codex calls skills with `$`: `$graphify`. |
| graphify maps "the binary" | graphify parses source code, docs and media. Compiled binaries go through REA (Ghidra, IDA or Hopper). |
| REA reads `capture.pcapng` | Only REA 7.x (packet capture tools need tshark on Linux). Older installs and forks from before that, such as 6.3, can't. |
| "Exact file:line that built it" | For source, yes, after confirming the call path. For a compiled binary you get a file offset and a function address, not a source line. |
