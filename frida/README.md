# Frida TLS hooks

`frida/tls_hooks.js` hooks the TLS send path in a running process and prints, for each
write, the call stack and a sanitized note on the buffer — the cross-platform, in-process
counterpart of the eBPF capture. Frida reaches **Linux, Windows, macOS, Android and iOS**,
so this is how RE Toolkit works on a Mac app, an Android APK or an iPhone app, which ecapture
(Linux eBPF) can't touch. No proxy and no CA, so certificate pinning is irrelevant.

Install: `sudo bash scripts/setup_re.sh --yes --only frida` (frida-tools), or
`pipx install frida-tools`. On Android/iOS you also need frida-server on the device (see
frida.re docs).

## Use

```bash
frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt   # USB device, spawn the app
frida -U -n Target -l frida/tls_hooks.js                             # attach by name
frida -p 1234 -l frida/tls_hooks.js -o tls_stacks.txt                # local pid -> file
frida -l frida/tls_hooks.js -- ./app                                 # spawn a local program
```

The output uses the same `@@HIT/@@BT/@@END` markers the rest of the toolkit reads, so run it
through the attribution step:

```bash
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
```

Each frame is resolved to `module!symbol` (or `module!0xoffset`); the offset is what
`match_source.py` and REA's Ghidra/IDA providers take.

## Hooked functions

- `SSL_write` / `SSL_write_ex` — OpenSSL / BoringSSL. **Android**: apps using the default
  stack go through conscrypt, which bundles BoringSSL and exports these, so this covers most
  Android HTTPS. conscrypt loads after start — spawn with `-f` or let the 3-second rescan
  pick it up.
- `gnutls_record_send` — GnuTLS.
- `PR_Write` — NSS (Firefox family).

## Platform notes

- **New macOS / iOS (Network.framework, `nw_connection_send`)**: apps using URLSession on
  current OSes may not call a classic `SSL_write`. Hook `nw_connection_send` or Secure
  Transport (`SSLWrite`) by adding it to the `HOOKS` list; the stack-printing is the same.
- **Android Java TLS (`javax.net.ssl.SSLSocket` / OkHttp)**: when the app does TLS in Java
  rather than native, use Frida's `Java.perform` to hook `SSLSocketImpl.write` or OkHttp's
  interceptor chain. The native hooks here still catch conscrypt's BoringSSL layer
  underneath, which is usually enough to see what left.
- **Buffer contents** are never printed. Set `PREVIEW` at the top of the script to a byte
  count only when you must (it will include tokens).

Authorised targets only. Source: <https://frida.re>.
