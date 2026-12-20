# VirusTotal

`vt_enrich.py` looks up what the app talked to and what it's made of:

- every destination **domain** (HTTP Host / `:authority`, and TLS SNI)
- every public destination **IP**
- the **SHA-256** of compiled files in the app (`--binaries-only`: source and text files
  are skipped because VirusTotal rarely knows anything about them, and they'd burn quota)
- any **hash** you pass with `--hash`

## Lookup only. Nothing is uploaded.

The script has no upload code. Uploading a file to VirusTotal shares it with
VirusTotal's paying customers, who can download it; for a private or internal app that's
a leak. A hash lookup reveals only the hash. **"Not found" for a hash is a result**: the
binary is private or new, and that's worth noting. If you decide a sample should be
uploaded, do it yourself in the web UI.

These are never sent at all: reserved and internal names (`.test`, `.example`,
`.invalid`, `.local`, `.localhost`, `.internal`, `.lan`, `.home.arpa`, `.corp`) and
private, loopback, link-local and other non-public IPs. Looking those up would tell a
third party about your internal network and return nothing.

## Key

```bash
export VT_API_KEY=...                   # in the shell you run from
python3 scripts/vt_enrich.py --requests trace/requests.jsonl --files ./app --binaries-only --summary
# or keep it in a file only you can read:
python3 scripts/vt_enrich.py --key-file ~/.config/vt/key --hash <sha256>
```

Never put the key on the command line (it lands in shell history and `ps`). It's never
written to output, logs or the cache. The dashboard never accepts it from the browser:
start the server with `VT_API_KEY` set, or live lookups stay disabled.

## Quota

The free Public API allows 4 requests a minute and 500 a day, and VirusTotal's terms
don't allow it in commercial products or services. The defaults fit that:

| Option | Default | Notes |
| --- | --- | --- |
| `--per-minute` | 4 | one request every 15.5 s; raise for a premium key |
| `--max-requests` | 500 | stop after this many calls in one run |
| `--cache-ttl` | 24 hours | results cached in `.vt-cache/` (gitignored), so re-runs are free |

A 429 (quota) waits a full minute and retries, up to 3 times. A 401/403 stops the run
with a clear message. Always start with `--dry-run`: it lists what would be looked up and
how long it takes, with no key and no network.

## Reading the results

| Field | Meaning |
| --- | --- |
| `verdict` | `malicious` (3+ engines), `suspicious` (1-2, or any "suspicious"), `clean-so-far` |
| `status: not_found` | VirusTotal has no record (common for private binaries) |
| `categories` (domains) | vendor categories, e.g. "analytics", "advertisements" |
| `threat_label` (files) | VirusTotal's suggested family label |
| `link` | the web page for the indicator |

A clean result isn't proof of anything: most tracking SDK endpoints are "clean". The
capture and the code tell you what's being sent; VirusTotal tells you what the rest of
the world already knows about where it's going.
