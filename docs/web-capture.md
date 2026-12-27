# Websites and Windows programs, however you connect

The rest of RE Toolkit captures with eBPF, which sees programs running **on the Linux box**. Most people do their browsing somewhere else: in Windows next to WSL2, on the laptop they SSH from into a cloud VM, or on the host of a container. Those browsers never send a packet through the Linux side, so there's nothing for eBPF to see.

This page covers that case. You browse a site (or run a program) on Windows, the traffic goes through the Linux box on its way out, and the toolkit decrypts and traces it the same way as everything else. There's one recipe for each way you might be connected, and each is two commands.

![Browse on Windows, capture and trace on Linux](images/web-capture.svg)

## How it works, in one paragraph

`windows/capture-web.ps1` starts Chrome (or Edge, or any Chromium/Electron app, or any program) with a fresh private profile and `SSLKEYLOGFILE` set, so the browser writes its TLS session keys to `keys.log`. It points the browser at `scripts/tunnel_proxy.py` on the Linux box. That's a **pass-through** proxy: for HTTPS the browser asks it to `CONNECT host:443`, and it copies bytes both ways. There's no CA certificate and nothing is decrypted or re-signed, so certificate pinning and HSTS still work and the site sees a normal browser. The proxy holds every byte anyway, so it writes them to `upstream.pcap` as ordinary TCP packets, using the real addresses. Then `keys.log` goes over to Linux and `scripts/trace_web.sh` does the rest.

> **Why the proxy records, and not tcpdump.** A packet sniffer can drop segments during a fast page load. On WSL2 it does, even with a large buffer and the kernel reporting zero drops. A missing segment means a script that can't be rebuilt. The proxy already has the exact byte stream, so its capture is complete by construction, and it needs no root. (`--tcpdump` adds a NIC capture alongside if you want one.)

## Pick your setup

| You are... | On Linux | On Windows (PowerShell) |
|---|---|---|
| **On Windows with WSL2** | `bash scripts/capture_web.sh --case ~/cases/web1` | `.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo wsl:~/cases/web1 -RunTrace` |
| **SSH'd into an Ubuntu server or cloud VM** | `bash scripts/capture_web.sh --case ~/cases/web1` | `.\windows\capture-web.ps1 -SshTunnel you@server -Url https://site -SendTo you@server:cases/web1 -RunTrace` |
| **Running the toolkit in a container** | `docker run --rm -p 127.0.0.1:8080:8080 -v C:\cases:/cases re-toolkit bash scripts/capture_web.sh --case /cases/web1 --listen 0.0.0.0 --allow-remote` | `.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo C:\cases\web1` |
| **Only Windows right now** (analyse later) | (nothing yet) | `.\windows\capture-web.ps1 -Capture local -Url https://site` (needs Python on Windows) |
| **SSH'd into Windows** (no desktop) | any of the above | add `-Headless -Seconds 20`: no window, each URL stays open 20 s |
| **Using the dashboard** | `python3 dashboard/server.py --root ~/cases` | Start the capture in the dashboard, then the command it shows, or its **Open** button with `windows\launcher.ps1` ([below](#from-the-dashboard-wsl2-or-a-server-you-ssh-into-aws-included)) |

Run `capture-web.ps1` from the repo folder on Windows (clone it there too, or copy the `windows` and `scripts` folders). If scripts are blocked, run `Set-ExecutionPolicy -Scope Process Bypass` in that PowerShell window first. Without `-Headless`, a Chrome window opens: browse as you normally would, then **close the window** to finish. Each `-RunTrace` prints the requests the page sent and where in the site's code each one came from.

**WSL2** needs nothing else, because WSL2 forwards `127.0.0.1` from Windows into Linux by itself (`localhostForwarding`, on by default; see [the dashboard section](../README.md#open-the-dashboard-from-another-machine-ssh-cloud-wsl2) if it's been turned off).

**SSH** uses your normal login. `-SshTunnel` runs `ssh -N -L 18080:127.0.0.1:8080 you@server`: port 18080 on your PC becomes the server's `127.0.0.1:8080`, where the proxy listens. Nothing on the server is exposed to the internet. Add `-SshPort 2222` and `-SshKey C:\path\to\key` if you need them. The script checks that the proxy really answers at the far end before it opens the browser, so a proxy you forgot to start shows up as a clear message. `-SendTo you@server:cases/web1` copies `keys.log` with `scp` (the path is relative to your home folder there), and `-RunTrace` runs the trace over the same SSH login.

**Containers** don't need root or any capabilities for this: the proxy is ordinary Python. Publish the port to `127.0.0.1` only (`-p 127.0.0.1:8080:8080`), never to all interfaces, because anyone who can reach that port can use it as a proxy. That's also why `--listen 0.0.0.0` needs `--allow-remote`.

**Windows only:** `-Capture local` runs the same `tunnel_proxy.py` on the Windows PC (Python 3.8 or newer: `winget install Python.Python.3.12`). The case folder then holds `upstream.pcap` and `keys.log` together. Copy it to any Linux box with the toolkit and run `trace_web.sh` on it.

Then, on Linux, if you didn't use `-RunTrace`:

```bash
bash scripts/trace_web.sh ~/cases/web1            # add --vt, --llm, --all like trace.sh
```

## What you get

`trace_web.sh` writes everything into the case folder (or `--out DIR`):

| File | What it is |
|---|---|
| `capture.pcapng` | packets and keys in one file, the same shape ecapture writes; opens in Wireshark with no setup |
| `assets/` | the JavaScript, HTML, `.json` config and source maps the site served, pulled out of the decrypted capture. **For a website, this is the app's code** |
| `assets-index.json` | every response: URL, type, size, sha256, which file it was saved as, whether it was incomplete, and any source map the page referenced but the browser didn't download |
| `browser-traffic.txt` | the browser's own background requests (updates, safe browsing, sign-in), listed separately |
| `trace/` | the full `trace.sh` output: `requests.jsonl`, `matches.md` (request → `file:line`), hunt rule, YARA, ATT&CK layer, Maltego graph, `report.md` |
| `tunnels.jsonl` | one line per connection the proxy made: host, port, bytes each way. You can see which hosts a page talked to before anything is decrypted |

Here's real output from the SSH recipe, a Windows 11 PC browsing `https://httpbin.org/` through a server (WSL Ubuntu 26.04 standing in for it, reached over `ssh -p 2222`):

```text
[capture-web] SSH tunnel up: http://127.0.0.1:18080 -> root@127.0.0.1
[capture-web] headless: https://httpbin.org/ (12 s)
[capture-web] keys.log: 30 TLS secrets -> C:\Users\...\web8
[capture-web] sent to root@127.0.0.1:cases/web8
[capture-web] running trace_web.sh on root@127.0.0.1

== Requests the page sent ==
 frame  proto  method  host                path                          why / fields
    78  http2  POST    accounts.google.com /ListAccounts                 body+query: gpsia,json,laf,source,
    93  http2  GET     httpbin.org         /                             no data: -
   108  http2  GET     httpbin.org         /flasgger_static/swagger-ui-  no data: -
   121  http2  GET     fonts.googleapis.com /css                         query: family
   307  http2  GET     httpbin.org         /spec.json                    no data: -
(the browser's own background requests: 5 requests, 5 carry data -> .../browser-traffic.txt)

== Code the site served ==
5 code files saved to /root/cases/web8/assets
  http2      8632  https://httpbin.org/                          httpbin.org/index.html
  http2   1685697  https://httpbin.org/flasgger_static/swagger-ui-bundle.js
  ...
[3] Which code: matching requests to file:line and binary offsets
   frame 121  GET fonts.googleapis.com/css  ->  httpbin.org/index.html:7
```

The `swagger-ui-bundle.js` that came out of the capture is 1,685,697 bytes, the exact size the server sends. Every byte made it through.

### Tips for reading a web trace

- **Look at "carries data" first.** A `GET` with no query and no body is usually a page asset. The interesting rows have a query, a body, a cookie or an `Authorization` header: that's where the data leaves.
- **Third parties show up by host.** A request to a host that isn't the site you opened (an analytics, ads or font service) was made by something the page loaded. The matched `file:line` tells you which script.
- **Minified code all matches at line 1.** Bundles are one long line. If `assets-index.json` lists an `unfetched_source_maps` entry, download that `.map` yourself (`curl -O` the URL shown) into the same `assets/` folder and re-run: `match_source.py` expands source maps, so the hit comes back as `webpack:///src/analytics.ts:31`.
- **"PARTIAL" on a file** means the download hadn't finished when you closed the browser. Keep the page open a little longer (or raise `-Seconds`).
- **The browser's own traffic is its own finding.** `browser-traffic.txt` shows what Chrome or Edge sent about your browsing on its own (safe-browsing lookups, for example). `--include-browser` traces those too.

## Windows programs, not just browsers

`-App` runs any program the same way, with `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` pointing at the proxy and the key log variables set (`SSLKEYLOGFILE`, plus `NODE_OPTIONS=--tls-keylog=...` and `NODE_USE_ENV_PROXY=1` for Node.js):

```powershell
.\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -App node -AppArgs C:\src\agent\index.js -SendTo wsl:~/cases/agent
```

```bash
bash scripts/trace_web.sh ~/cases/agent --app ~/src/agent      # the program's own source or binaries
```

`-Chromium "C:\path\to\App.exe"` is for other Chromium browsers (Brave, Vivaldi) and Electron apps. They get the same flags as Chrome. Most honour `SSLKEYLOGFILE` and `--proxy-server` because those come from Chromium itself, but an app can strip them; this path wasn't part of the verified set below.

Verified this way: a Node.js script sending `POST https://postman-echo.com/post/v2/events` was traced to `app_test.js:1`.

What doesn't work this way: programs that use Windows' own TLS (Schannel: .NET, WinHTTP, `curl.exe`, most built-in tools) never write a key log, and many ignore proxy variables. For those, hook the TLS function instead and get the plaintext and the call stack directly: [docs/windows.md](windows.md) (Frida, x64dbg, WinDbg). `capture-web.ps1` says so when the key log comes back empty.

## Browsers on the Linux box itself

No proxy needed. Start the browser with the key log variable and capture its interface:

```bash
bash scripts/capture_web.sh --case ~/cases/linux1 &          # the recording proxy, as above
SSLKEYLOGFILE=~/cases/linux1/keys.log google-chrome --user-data-dir="$(mktemp -d)" \
  --proxy-server=http://127.0.0.1:8080 --disable-quic https://site
kill %1                                                       # after closing the browser
bash scripts/trace_web.sh ~/cases/linux1
```

Chromium and Firefox both read `SSLKEYLOGFILE`; a snap-packaged browser may not be allowed to write outside its own folders, so use a key log path under your home folder or a .deb build. (This recipe is the same mechanism as the Windows one, but it isn't in the verified set below.)

## From the dashboard (WSL2 or a server you SSH into, AWS included)

The dashboard can run the whole loop, with the browser on your PC and everything else on the Linux box. One SSH command carries both the dashboard and the capture proxy:

```powershell
# On your PC: log in to the server, forward the dashboard (8765) and the capture proxy (8080)
ssh -L 8765:127.0.0.1:8765 -L 8080:127.0.0.1:8080 you@your-server
```

```bash
# In that SSH session, on the server
cd re-toolkit && python3 dashboard/server.py --root ~/cases
```

Open the printed `http://127.0.0.1:8765/?token=...` in Chrome or Edge on your PC. Then:

1. **Capture a website → Start.** The dashboard starts the recording proxy on the server for a new case in `~/cases/<name>`. No root is needed.
2. Type `you@your-server` in **How you reach this server**. The panel then shows the exact `ssh` line above and the `capture-web.ps1` line for this case (click either to copy).
3. **Browse.** Run that `capture-web.ps1` line in PowerShell, or launch it from the page (below). Close the browser window when you're done; `keys.log` lands in the case on the server.
4. **Stop**, then **Load this case** and press **Web trace**. The report, code matches, the site's scripts and the browser's own requests show up as tabs.

On **WSL2**, skip the `ssh` line: start the dashboard in WSL, leave the login box empty, and the commands use `-SendTo wsl:...`.

### Launching the browser from the page: the Windows launcher

A web page can't start programs on your PC, so the dashboard can't open Chrome by itself. `windows\launcher.ps1` is a small listener you run on your PC that does it for the dashboard:

```powershell
.\windows\launcher.ps1 -SendTo you@your-server              # prints a token
.\windows\launcher.ps1 -SendTo you@your-server -AllowApp node    # also allow a program
```

In the dashboard, open **Or launch it from here**, paste the token and press **Connect**. Then enter URLs and press **Open** (Chrome or Edge, with a window or headless), or pick an allowed program and press **Run program**. Each launch runs `capture-web.ps1` for the current case and reports back: running, done, and the last lines of its output. When it finishes, `keys.log` has already been copied to the server.

What the launcher accepts, and why it's safe to leave running while you work:

- It listens on your PC's `127.0.0.1` only, and checks the `Host` header (no DNS rebinding).
- It answers only the dashboard's own address (`http://127.0.0.1:8765` or `localhost`): another page open in your browser is refused by the `Origin` check, and the browser's CORS rules enforce the same thing.
- Every request needs the token it printed.
- It opens `http(s)` URLs in Chrome or Edge, and starts only programs you listed with `-AllowApp`, without extra arguments. A case path must be a plain path. It can't be asked to run anything else.

`-Proxy` (default `127.0.0.1:8080`), `-SshPort`, `-SshKey` and `-DashboardPort` match your setup if you changed any port.

> The browser pane built into the Claude desktop app blocks pages from calling other local ports, so the launcher doesn't work from there. Open the dashboard in Chrome or Edge.

## The other way in: `ssh -D`

If you can't run anything on the server but can log in, `-SshTunnel you@server -SshSocks` uses `ssh -D` (a SOCKS proxy over your login) instead. The server's `sshd` opens the connections, and `sudo bash scripts/capture_web.sh --no-proxy` there records them with tcpdump. This needs root on the server and has a sniffer's limits: watch for "PARTIAL" files and for tcpdump's dropped-packet warning.

## Privacy, and what the capture holds

- **`keys.log` decrypts everything in the capture.** Treat it like a password file. The script creates the case folder readable only by you (Windows ACL, Linux mode 700), and every case folder is gitignored.
- **A fresh private profile every run.** Your cookies, saved logins and extensions aren't used, and nothing from the run is kept unless you pass `-KeepProfile`. Browse logged-out unless the login is part of what you're testing.
- **Chrome is the default, not Edge.** Edge signs in with your Windows Microsoft account on its own, even in a new InPrivate profile, and its account and profile calls (with tokens) land in the capture. `-Browser edge` still works; the script warns you.
- **`-SendTo` targets are yours.** WSL, a server you log in to, or a folder: nothing is uploaded anywhere else.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `nothing is listening on 127.0.0.1:8080` | Start `capture_web.sh` first. On WSL2 check `localhostForwarding` (see above). |
| `the tunnel is up but the recording proxy isn't answering` | SSH works, but nothing listens on the server's port 8080: start `capture_web.sh` there, or match `-RemotePort` to its `--port`. |
| `can't listen on 127.0.0.1:8080 ... Another capture still running?` | Stop the other `capture_web.sh`, or use `--port 8090` (and `-RemotePort 8090`/`-Proxy 127.0.0.1:8090`). |
| `keys.log has no TLS secrets` | Browsers: very rare with the per-run profile; try `-Browser chrome`. Programs: it uses Schannel, see docs/windows.md. |
| `scp ... failed` | The server has no SFTP subsystem and `scp -O` was refused too; copy `keys.log` by hand. |
| A Python program fails with `CERTIFICATE_VERIFY_FAILED` | Not the proxy (it doesn't touch certificates). That Python's CA bundle is out of date; it fails without the proxy too. |
| Files marked PARTIAL | The browser closed before the download finished: browse longer, or raise `-Seconds`. |
| Requests are missing that you expected | HTTP/3 (QUIC) is UDP and can't go through a proxy, so the script turns it off (`--disable-quic`). A service worker may answer from cache: a fresh profile avoids most of that. |

## How this was verified

On Windows 11 (Chrome 159, Edge 159, Windows PowerShell 5.1, OpenSSH 9.5) with WSL Ubuntu 26.04, Docker Desktop and Python 3.12/Node 24 on Windows, every row of the table above was run against live sites (`example.com`, `httpbin.org`, `postman-echo.com`):

- **WSL2**, headless and with a real browser window (closed from another process, the way a person closing it ends the run): complete assets (`swagger-ui-bundle.js` byte-exact), page requests split from browser requests, `fonts.googleapis.com/css` traced to `index.html:7`.
- **SSH forward** (`-SshTunnel`, OpenSSH server on port 2222 with key auth) including `-SendTo user@host:path` and `-RunTrace` while the capture was still running; and a forgotten proxy, which was caught before the browser opened.
- **SSH SOCKS** (`-SshSocks` + `capture_web.sh --no-proxy`).
- **Container:** `python:3.12-slim` with `--cap-drop ALL`, case on a Windows bind mount.
- **Windows only:** `-Capture local` with Windows' Python, over IPv6 (the PC's default route).
- **Programs:** `-App` with Node.js (key log via `NODE_OPTIONS`, proxy via `NODE_USE_ENV_PROXY`).
- **From the dashboard, over SSH only:** the dashboard ran on a Linux server (a Docker container with nothing published but its SSH port, standing in for an EC2 instance) and was opened in real Chrome on Windows through `ssh -L 8765:... -L 8080:...`. From the page: start the capture, connect `launcher.ps1`, open `https://httpbin.org/` (headless) and run an allowed program (a Node.js agent); each time `keys.log` arrived on the server, Stop, Load this case, and Web trace / Web trace + browser traffic finished with all their tabs (the program's `POST /post/v1/telemetry` with `device_id, uptime`). The launcher refused a missing token (401), a missing or foreign `Origin` (403), a `file:` URL, an unlisted program and a case path with shell characters (400). Not yet run against a real AWS instance; the SSH path is the same.

The first design captured with tcpdump. On WSL2 it lost segments of large downloads with zero reported drops, which is why the proxy records its own capture now. Windows' `pktmon` was tried for the Windows-only case and dropped segments with NIC offload on, so `-Capture local` replaced it. The test suite (`tests/test_web_capture.py`) runs the proxy, recorder, asset extraction and trace against a local HTTPS server on every push, including a 1.3 MB download that has to come out byte-identical.
