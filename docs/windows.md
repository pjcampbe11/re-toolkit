# Windows programs: which code sent it

RE Toolkit runs on Linux, and its live TLS capture uses eBPF, which only exists on Linux.
Plenty of what you need to look at is a Windows program, though. This page is how you get
the same answer for one, **which function sent this request**, by doing the one step that
has to happen on Windows (catching the send inside the running program) and bringing the
result back to Linux for everything else.

The idea is the same as on Linux. A program has to hand its request to a TLS library as
plain text before it's encrypted. Hook that hand-off, and at the moment it happens you can
see what's being sent and, from the call stack, exactly which code sent it. No proxy, no
certificate to install, so certificate pinning doesn't matter.

- [Pick a tool](#pick-a-tool)
- [What gets hooked](#what-gets-hooked)
- [Walkthrough: Windows' own curl.exe, end to end](#walkthrough-windows-own-curlexe-end-to-end)
- [The same step with x64dbg or WinDbg](#the-same-step-with-x64dbg-or-windbg)
- [Doing it on your own program](#doing-it-on-your-own-program)
- [Troubleshooting](#troubleshooting)
- [How this was verified](#how-this-was-verified)

Run this only against software you own or are authorised to test.

> **Browsing a website, or a program that honours proxy settings?** That's simpler:
> [docs/web-capture.md](web-capture.md) routes Chrome, Edge, Electron apps, Node.js and
> similar programs through the Linux box and traces each request to the script line behind it,
> over WSL2, SSH, a cloud VM or a container. This page is for everything that doesn't
> (Schannel, .NET, WinHTTP, `curl.exe`, programs that ignore proxies).

## Pick a tool

Each one runs on Windows, next to the program, and writes the same log format
(`@@HIT` / `@@BT` / `@@END`) that `scripts/tls_stacks.py` reads on Linux.

| Tool | Install on Windows | What the log gives you | Pick it when |
| --- | --- | --- | --- |
| **Frida** ([`frida/tls_hooks.js`](../frida/tls_hooks.js)) | `pip install frida-tools` | what was sent (method + path), the exact call stack, module and file offsets | The default. Quickest setup; the same script works on macOS, Android and iOS. |
| **x64dbg** ([`debuggers/x64dbg_tls_stacks.py`](../debuggers/x64dbg_tls_stacks.py)) | x64dbg + the Automate plugin + `pip install x64dbg_automate` | what was sent, the exact caller, a stack scan, file offsets; x64dbg stays open on the program | You want to keep debugging in x64dbg afterwards. |
| **WinDbg** ([`debuggers/windbg_tls_stacks.js`](../debuggers/windbg_tls_stacks.js)) | `winget install Microsoft.WinDbg` | the call stack with **function names** from Microsoft's public symbols | The program has symbols (Microsoft's own tools do), or you live in WinDbg. |
| Immunity ([`debuggers/immunity_tls_stacks.py`](../debuggers/immunity_tls_stacks.py)) | legacy, 32-bit only | stack + note | Only for old 32-bit targets. Use x64dbg otherwise. |

> **New to this?** A *call stack* is the chain of functions that led to the current one:
> the TLS send was called by function A, which was called by B, and so on. The first one
> that isn't part of Windows or the TLS library is the code you're after. A *file offset* is
> a position inside the `.exe`/`.dll` file on disk; unlike a memory address it's the same on
> every run and every machine, so it's what you hand to a decompiler.

## What gets hooked

| Function | Library | Who uses it |
| --- | --- | --- |
| `EncryptMessage` | SChannel (`sspicli.dll`; `secur32.dll` forwards to it) | Windows' own TLS: most native programs, Windows' `curl.exe`, WinHTTP, WinINet, .NET's `SslStream` |
| `SSL_write`, `SSL_write_ex` | OpenSSL / BoringSSL DLLs (`libssl-3-x64.dll`, ...) | programs that ship their own OpenSSL |
| `PR_Write` | NSS (`nss3.dll`) | Firefox and other Mozilla-based programs |

What isn't covered: programs that compile their TLS library **in** without exporting its
functions. Chrome, Edge and most Electron apps build BoringSSL in that way, so there's no
`SSL_write` export to hook. For those, use the browser's own tools or a HAR export
(`requests_from_pcap.py` reads HAR files).

## Walkthrough: Windows' own curl.exe, end to end

This uses `C:\Windows\System32\curl.exe`, which every current Windows has and which uses
SChannel, sending to a throwaway test server, so you can repeat it exactly. Every output
below is from a real run.

### 0. A test server (optional)

Any HTTPS site you're allowed to test works. To keep it local, run a throwaway server in
your WSL Ubuntu and note its address:

```bash
# in WSL Ubuntu
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout k.pem -out c.pem 2>/dev/null
openssl s_server -accept 9443 -cert c.pem -key k.pem -www -quiet &
hostname -I          # e.g. 172.20.52.199; use this address from Windows
```

> **Tip.** Use the WSL address here, not `localhost`. `openssl s_server` listens on IPv6,
> and WSL's localhost forwarding only carries IPv4.

### 1. Catch the send (on Windows)

```powershell
pip install frida-tools
frida -q -t 8 -l frida\tls_hooks.js -o tls_stacks.txt `
      -f C:\Windows\System32\curl.exe -- -sk --http1.1 -o NUL "https://172.20.52.199:9443/v1/collect?token=SECRET"
```

`-f` starts the program with the hooks already in place; `-q -t 8` means "no prompt, stay
attached 8 seconds" (without `-t`, `-q` detaches straight away and you catch nothing).
`tls_stacks.txt`:

```text
@@HIT fn=EncryptMessage note=http1:GET:/v1/collect tid=24808
@@BT
#  0x7ffc35732db0 SspiCli.dll!SealMessage rva=0x2db0 off=0x2db0
#  0x7ff69b0f595e curl.exe!? rva=0x8595e off=0x84d5e
#  0x7ff69b0ade34 curl.exe!? rva=0x3de34 off=0x3d234
#  ...
@@END
```

What you're looking at: the send was `GET /v1/collect`. The query string, with the token in
it, never reaches the log; Frida reads the start of the buffer to classify it and writes
only the method and path. The first frame is SChannel itself (`SealMessage` is the same
function as `EncryptMessage`, exported under both names). The next one is the code that
called it: `curl.exe` at module offset `rva=0x8595e`, file offset `off=0x84d5e`. Frida
works out the file offset in the process from the `.exe`'s own section table.

### 2. Bring it to Linux

Copy the log and the program's own `.exe`/`.dll` files into your Linux workspace. From
WSL, Windows drives are under `/mnt/c`:

```bash
mkdir -p case/bins
cp /mnt/c/Users/you/tls_stacks.txt case/
cp /mnt/c/Windows/System32/curl.exe case/bins/      # the program's own modules only
```

You don't need copies of Windows' DLLs: they're the plumbing, not the code you're after.

### 3. Turn the stack into functions

```bash
python3 scripts/tls_stacks.py case/tls_stacks.txt --out case/stacks --binaries case/bins --exe curl.exe
```

```text
  1 TLS write(s) -> case/stacks/stacks.jsonl, case/stacks/stacks.md
  GET /v1/collect                          x1   caller: curl.exe@0x84d5e (function at 0x84c10)
```

`--binaries` lets it read the `.exe` from disk. The x64 exception table (`.pdata`, Windows'
equivalent of Linux's `.eh_frame`, present even in stripped release builds) says the call
at `0x84d5e` is inside the function that starts at file offset **`0x84c10`**. That's the
function that sent the request. `stacks.md` has the whole chain.

> **Tip.** A return address points just after the call instruction, so it lands inside the
> *calling* function, near its end. Always decompile the function start, not the return
> address.

### 4. Read the function

Decompile the function, and optionally fetch Microsoft's symbols for this exact build:

```bash
python3 scripts/fetch_pdb.py case/bins/curl.exe
#   curl.pdb  F587431DC23A442E98C934DCC8D5CBAE1  (amd64)  downloaded
rea decompile case/bins/curl.exe --file-offset=0x84c10 --provider ghidra --json
```

```text
"selection": { "file_offset": 543760, "mapped_address": "0x140085810" }

int FUN_140085810(longlong *param_1,longlong param_2,undefined8 *param_3,CERT_EXTENSION *param_4,
                 ulonglong *param_5)
{
  ...
  local_b0 = (longlong)&param_4->pszObjId +
             (ulonglong)*(uint *)(plVar1 + 0xd) + (ulonglong)*(uint *)((longlong)plVar1 + 0x6c);
  if ((ulonglong)plVar1[1] < local_b0) {
    lVar5 = (*(code *)PTR_realloc_1400c6138)(lVar5,local_b0);
  ...
```

REA maps the file offset to the address Ghidra uses: `0x84c10` in the file is
`0x140085810` in memory (image base `0x140000000` + RVA `0x85810`). The function sizes a
buffer for header + data + trailer and grows it before encrypting, which is SChannel's
send pattern. Without symbols Ghidra calls it `FUN_140085810`.

To get the real name, `fetch_pdb.py` downloads the PDB Microsoft published for this exact
build (it checks the GUID and age recorded in the `.exe`, so it can't hand you symbols for
a different build). Open `curl.exe` in Ghidra, then **File → Load PDB File...** and pick
the `curl.pdb` it saved; the function is then `schannel_send`, the name WinDbg showed
below. Most third-party programs don't publish PDBs; then you work from `FUN_...` and the
strings and calls inside it.

## The same step with x64dbg or WinDbg

Only step 1 changes. Steps 2 to 4 are identical.

**x64dbg.** One-time setup: unzip an x64dbg snapshot from <https://x64dbg.com>, copy the
contents of the `Release` folder from the
[x64dbg Automate release](https://github.com/dariushoule/x64dbg-automate/releases) into
`x64dbg\release\x64\plugins` (it needs the Visual C++ runtime), and `pip install x64dbg_automate`.
Then:

```powershell
python debuggers\x64dbg_tls_stacks.py --x64dbg C:\tools\x64dbg\release\x64\x64dbg.exe `
       --exe C:\Windows\System32\curl.exe --args "-sk --http1.1 -o NUL https://172.20.52.199:9443/v1/collect?token=SECRET" `
       --out tls_stacks.txt --timeout 15
```

It found the same caller: `curl.exe!? rva=0x8595e off=0x84d5e`. Frames after that one come
from a stack scan that keeps only values sitting right after a call instruction. They
include the real chain and can include an old return address left on the stack; Frida's
stack is exact. x64dbg stays open on the program when the script finishes, so you can carry
on from there. Use `--pid 1234` for a running program, and `x32dbg.exe` for a 32-bit one.

**WinDbg.** Comes with symbols: WinDbg loads Microsoft's public PDBs on its own, so the
stack is named. In WinDbg (or `cdb`, its console version), with the program started:

```text
.logopen C:\cases\tls_stacks.txt
.scriptload C:\path\to\re-toolkit\debuggers\windbg_tls_stacks.js
!tlshooks
g
```

```text
@@HIT fn=sspicli!EncryptMessage tid=28f4
@@BT
Child-SP          RetAddr               Call Site
0000005c`24b6f478 00007ff6`9b0f595e     SspiCli!EncryptMessage
0000005c`24b6f480 00007ff6`9b0ade34     curl!schannel_send+0x14e
0000005c`24b6f580 00007ff6`9b0bb1ff     curl!ssl_cf_send+0xe4
...
```

`curl!schannel_send+0x14e` is the same instruction Frida and x64dbg reported:
`0x8595e - 0x14e = 0x85810`, the RVA of the function start that `.pdata` gave in step 3
(file offset `0x84c10`). `.logopen` has to come before `g`, or nothing is saved.
Without symbols WinDbg prints `module+0xRVA` instead, and `tls_stacks.py --binaries` turns
that into file offsets. WinDbg logs only the stack, not the note on what was sent.

## Doing it on your own program

```powershell
frida -n YourApp.exe -l frida\tls_hooks.js -o tls_stacks.txt     # attach to the running program
frida -p 1234 -l frida\tls_hooks.js -o tls_stacks.txt            # or by process id
```

Without `-q` you get Frida's prompt: use the program to make it send, then type `exit`.
Copy `YourApp.exe` and its own DLLs (not Windows') into `bins/`, then steps 3 and 4.

- **Attach after it's running** when you can. The TLS DLL is usually loaded by then; if
  it isn't, the script checks again every 2 seconds and hooks it when it loads.
- **Lots of noise?** A program often sends several requests. `stacks.md` groups the sends
  by request (method and path), each with its own caller.
- **32-bit programs** work with Frida as-is; with x64dbg use `x32dbg.exe`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `no TLS send exports loaded yet` and nothing after | The program hasn't loaded its TLS DLL yet (wait, or make it send something), or it compiles its TLS in without exports (Chrome, Edge, Electron); see [what gets hooked](#what-gets-hooked). |
| Frida with `-q` logs nothing | `-q` detaches as soon as the script loads. Add `-t 10` (stay 10 seconds), or drop `-q` and type `exit` when done. |
| x64dbg: `Session did not appear in a reasonable amount of time` | x64dbg's first start can be slow while antivirus scans the new download. The script waits up to 90 seconds for it; run it again if that wasn't enough. |
| x64dbg script: `x64dbg Automate client not found` although it's installed | Python imports from the script's own folder first. A file there named like a standard module (`inspect.py`, `json.py`) breaks the client. Run the script from a clean folder. |
| WinDbg: breakpoints never hit | `.logopen` must come before `g`. Type `bl`: a hook on a DLL that's not loaded yet shows as pending until it loads. WinDbg writes `libssl-3-x64.dll` as `libssl_3_x64`. |
| `tls_stacks.py` shows `curl+0x8595e` with no function | WinDbg without symbols: add `--binaries` with a copy of the module to get the file offset and function start. |

## How this was verified

The commands on this page were run on Windows 11 against `C:\Windows\System32\curl.exe`
(curl 8.23.0, SChannel) with Frida 17.32.1, x64dbg (snapshot 2026-05-27) with x64dbg
Automate 0.8.1, and WinDbg 1.2612. The three logs are in
[`tests/fixtures/windows/`](../tests/fixtures/windows/), and
`tests/test_tls_stacks.py::test_three_windows_tools_agree_on_the_sender` checks that all
three name the same caller. The disassembly confirms it: the instruction before file
offset `0x84d5e` is `call *0x10f82(%rip)`, curl's call through SChannel's function table,
and `0x85810` opens with the function's prologue (`push rbp; push rbx; push rsi; ...`).
