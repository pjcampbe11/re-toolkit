# Frida TLS hooks

`frida/tls_hooks.js` hooks the TLS send path in a running process and prints, for each
write, a sanitized note on what was sent and the call stack that sent it: the in-process,
cross-platform counterpart of the eBPF capture. Frida reaches **Windows, macOS, Android,
iOS and Linux**, so this is how RE Toolkit works on a Windows program, a Mac app, an
Android APK or an iPhone app, which ecapture (Linux eBPF) can't touch. No proxy and no CA,
so certificate pinning doesn't matter.

Install: `pip install frida-tools` (Frida 17 or newer; the script uses Frida 17's API), or
`sudo bash scripts/setup_re.sh --yes --only frida` on Linux. On Android/iOS you also need
frida-server on the device (see frida.re's docs).

## Use

```bash
frida -n App.exe -l frida/tls_hooks.js -o tls_stacks.txt              # attach by name (Windows/macOS/Linux)
frida -p 1234 -l frida/tls_hooks.js -o tls_stacks.txt                 # attach by pid
frida -f C:\path\app.exe -l frida/tls_hooks.js -o tls_stacks.txt      # start the program with hooks in place
frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt   # Android/iOS over USB, spawn the app
```

Without `-q` you get Frida's prompt: use the program, then type `exit`. For a scripted run
use `-q -t 10` (no prompt, stay attached 10 seconds); `-q` alone detaches as soon as the
script has loaded, before anything is sent.

Each send comes out as:

```text
@@HIT fn=EncryptMessage note=http1:GET:/v1/collect tid=24808
@@BT
#  0x7ffc35732db0 SspiCli.dll!SealMessage rva=0x2db0 off=0x2db0
#  0x7ff69b0f595e curl.exe!? rva=0x8595e off=0x84d5e
...
@@END
```

The first frame is the TLS function itself, the next is the code that called it. `rva` is
the offset from the module's base; `off` is the offset in the file on disk, which the script
works out in the process from the module's own headers (PE section table on Windows, ELF
program headers on Linux/Android). `off` is what `rea decompile --file-offset`, Ghidra and
IDA take. On macOS/iOS only `rva` is given. A frame with a name shows how far it is from
that name (`Export+0x2f10`): in a stripped module the nearest named export can be far away,
so trust the offset, not the name. The query string never reaches the log.

Then, on Linux, with copies of the program's own modules in a folder:

```bash
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks --binaries bins/
```

That names the caller as `module@0xOFFSET (function at 0xSTART)`, with the function start
taken from the unwind tables (`.pdata` on Windows x64, `.eh_frame` on Linux/Android).
Windows end to end: [docs/windows.md](../docs/windows.md).

## Hooked functions

- `EncryptMessage`: Windows SChannel (`sspicli.dll`; `secur32.dll`'s export forwards to
  it). Windows' own TLS: most native programs, Windows' `curl.exe`, WinHTTP, WinINet and
  .NET's `SslStream`. The plaintext is inside the `SecBufferDesc` argument; the script
  reads its data buffer.
- `SSL_write` / `SSL_write_ex`: OpenSSL / BoringSSL. **Android**: apps using the default
  stack go through conscrypt, which bundles BoringSSL and exports these, so this covers most
  Android HTTPS. conscrypt loads after start; the script rescans every 2 seconds and hooks
  it when it appears.
- `gnutls_record_send`: GnuTLS.
- `PR_Write`: NSS (Firefox family).

## Platform notes

- **Browsers and Electron apps** (Chrome, Edge, most Electron apps) compile BoringSSL in
  without exporting its functions, so there's nothing for these hooks to find. Use a HAR
  export instead (`requests_from_pcap.py` reads HAR).
- **New macOS / iOS (Network.framework, `nw_connection_send`)**: apps using URLSession on
  current OSes may not call a classic `SSL_write`. Hook `nw_connection_send` or Secure
  Transport (`SSLWrite`) by adding it to the `HOOKS` list; the stack-printing is the same.
- **Android Java TLS (`javax.net.ssl.SSLSocket` / OkHttp)**: when the app does TLS in Java
  rather than native, use Frida's `Java.perform` to hook `SSLSocketImpl.write` or OkHttp's
  interceptor chain. The native hooks here still catch conscrypt's BoringSSL layer
  underneath, which is usually enough to see what left.
- **Buffer contents** are never printed. Set `PREVIEW` at the top of the script to a byte
  count only when you must (it will include tokens); the bytes go into the log as `@@BUF`
  and `tls_stacks.py --preview N` shows them.

Tested: live against curl on Linux in CI (`tests/test_tls_stacks.py::test_live_frida_against_curl`),
and on Windows 11 against Windows' own `curl.exe` (SChannel), with the recorded log in
`tests/fixtures/windows/`. Authorised targets only. Source: <https://frida.re>.
