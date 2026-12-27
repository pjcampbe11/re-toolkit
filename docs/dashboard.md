# Dashboard

A local web UI for the toolkit: pick a capture and an app, press a playbook, watch the
log, read the results in tabs (report, requests, code matches, YARA, hunt rule,
VirusTotal, code graph).

```bash
python3 dashboard/server.py --root ~/cases --root ~/apps
# RE Toolkit dashboard: http://127.0.0.1:8765/?token=...
```

Open the printed URL. On WSL2, open it in a Windows browser. On a remote or cloud box, tunnel
the port over SSH with the same number on both ends (`ssh -L 8765:127.0.0.1:8765 you@host`):
see [Open the dashboard from another machine](../README.md#open-the-dashboard-from-another-machine-ssh-cloud-wsl2).

| Option | Default | |
| --- | --- | --- |
| `--port` | 8765 | |
| `--root DIR` | the current folder and the repo | folders inputs may come from; repeat for more |
| `--runs DIR` | `runs/` in the repo | where each run's output goes (gitignored) |
| `--playbooks FILE` | `dashboard/playbooks.json` | |

Stdlib Python only: nothing to install.

## Capture a website

The **Capture a website** section starts the recording proxy (`scripts/tunnel_proxy.py`, no root) for a new case under `--capture-dir` (default: the first `--root`), and stops it. While it records, it shows the case, the connections so far and whether `keys.log` has arrived, plus the commands for your PC: the `ssh -L` line that forwards both the dashboard and the proxy (type your `you@server` login), and the `capture-web.ps1` line for this case. **Load this case** fills in the capture when it's done.

With `windows\launcher.ps1` running on your PC, **Or launch it from here** opens sites (Chrome or Edge, with a window or headless) and runs programs you allowed with `-AllowApp`, through the proxy, for the current case. The launcher checks the `Host`, the `Origin` (this dashboard only) and its token, and runs nothing but those browsers and the allowed programs. The page reaches it because the dashboard's Content-Security-Policy allows loopback in `connect-src` and nothing else outside itself. Full walkthrough: [web-capture.md](web-capture.md#from-the-dashboard-wsl2-or-a-server-you-ssh-into-aws-included).

| Option | Default | |
| --- | --- | --- |
| `--capture-port` | 8080 | the proxy's port (forward the same port over SSH) |
| `--capture-dir` | the first `--root` | where cases go; must be inside a root |
| `--no-capture` | off | hide the section and refuse `/api/capture*` |

API: `GET /api/capture`, `POST /api/capture/start {"name": ...}`, `POST /api/capture/stop` (token required). Stopping the server stops a running proxy and writes the case's `manifest.json`.

## Browser cases

The **Browser cases** panel (under Inputs) lists the case folders that `scripts/capture_web.sh` and `windows/capture-web.ps1` make ([web-capture.md](web-capture.md)), found under the server's `--root` folders (up to four levels down; hidden folders, `node_modules` and run outputs are skipped). Each entry shows the capture size, the number of TLS secrets in `keys.log` (red when there's no `keys.log` yet), the connections the proxy made, the browser or program, the URLs opened, and whether it's been traced.

Click a case to load its `upstream.pcap` as the capture. A case's `keys.log` is then used by every step that reads the capture, so *Quick triage*, *Full trace*, *Build a hunt rule* and the rest work on a browser case without filling in the key log. The Web playbooks are highlighted. *Web trace* results get the usual tabs (Report, Requests, Code matches, YARA, Hunt rule) plus **Site code** (`assets-index.json`: every script the site served and where it was saved) and **Browser's own** (the browser's background requests, kept apart). The API behind the panel is `GET /api/cases` (token required, like every other endpoint).

Start the server with a root that holds your cases, for example `python3 dashboard/server.py --root ~/cases` (and on WSL2, capture into `~/cases/...`).

![browser case to web trace](demos/dashboard-web.gif)

## Playbooks

| Group | Playbook | Steps |
| --- | --- | --- |
| Core | Full trace | `trace.sh`: unpack, what left, REA cross-check, code matches, hunt rule, YARA, VirusTotal plan, report |
| Core | Quick egress triage | what left + REA cross-check |
| Core | Find the code | what left, unpack, match, report |
| Web | Web trace (browser case) | `trace_web.sh` on a [browser case folder](web-capture.md): give its `upstream.pcap` as the capture; merges `keys.log`, pulls the site's scripts out, traces the page's requests |
| Web | Web trace + browser traffic | the same, also tracing the browser's own background requests (`--include-browser`) |
| Web | What the page sent (quick) | the page's requests only (`--initiator page`) and the site's code saved from the capture, without the full trace |
| Reverse engineering | Before you capture | unpack, YARA `tls_libraries` + `packers`, capture command |
| Reverse engineering | Package deep dive | unpack, every YARA rule set, VirusTotal plan |
| Reverse engineering | Secrets and pinning sweep | unpack, YARA `embedded_secrets` + `cert_pinning` |
| Reverse engineering | Third-party SDK inventory | unpack, YARA `analytics_sdks` |
| Reverse engineering | Code graph (graphify) | graphify on a copy of the source, offline report |
| Threat hunting | Build a hunt rule | what left, generate `hunt.yar`, unpack, test it on the app |
| Threat intel | VirusTotal plan | what would be looked up (no network) |
| Threat intel | VirusTotal lookup | live lookups; needs `VT_API_KEY` in the server's environment |
| Setup | Host check | `doctor.sh` |
| Setup | Capture command | the exact `sudo` ecapture command for a terminal |
| Web | Browser capture commands | the `capture_web.sh` command and the `capture-web.ps1` line for WSL2, SSH/cloud or a container |

### Your own playbooks

Add an entry to `dashboard/playbooks.json`:

```json
{
  "id": "electron-quick",
  "name": "Electron app: SDKs and secrets",
  "group": "Mine",
  "needs": ["app"],
  "description": "Open app.asar and look for SDKs and embedded keys.",
  "steps": [
    {"type": "unpack"},
    {"type": "yara", "label": "SDKs and secrets", "rules": ["analytics_sdks", "embedded_secrets"]}
  ]
}
```

Step types: `doctor`, `requests`, `unpack`, `match`, `hunt`, `yara` (`rules`: names from
`rules/yara/`, `[]` for none, omit for all; `hunt: true` adds the generated rule), `vt`
(`live: true` for real lookups), `rea`, `graphify`, `report`, `trace` (`vt: true`),
`capture_cmd`. `"optional": true` skips a step whose inputs are missing instead of
failing the run. Drop your own `.yar` file in `rules/yara/` and it's available by name.

The server checks the file at start-up and refuses unknown step types and rule names.
There's no "run this command" step on purpose.

## Security

It's a tool for looking at untrusted apps, so the dashboard itself mustn't be the weak
point:

- **Localhost only.** Binds 127.0.0.1; the only other choice is `--host 0.0.0.0` inside a
  container. For a remote box use `ssh -L 8765:127.0.0.1:8765 host`, keeping the same port
  on both ends: the Host check below refuses any other local port.
- **Token.** Random per start, printed in the URL, required on every API call
  (`X-RE-Toolkit-Token` header; POSTs accept it only as a header). Stops other web pages in
  your browser from starting scans (CSRF). The page removes it from the address bar
  after loading.
- **Host header check.** Only `127.0.0.1:PORT` or `localhost:PORT`. Stops DNS rebinding.
- **JSON only** on POST, so a plain HTML form on another site can't submit.
- **No shell, no free-form commands.** Steps build fixed argument lists in Python.
- **Inputs are paths**, absolute, existing, inside `--root`. Everything else is refused.
- **Output is text.** Run files are served as `text/plain`; the UI escapes everything
  from a capture or app before showing it. A strict Content-Security-Policy blocks
  inline and remote scripts.
- **No root.** It never captures; the Capture command playbook prints the command for
  you to run with sudo in a terminal.
- **VirusTotal key** comes only from the server's environment.
- **Private output.** Run folders are mode 700, files 600.

The test suite checks each of these (`tests/test_dashboard.py`).
