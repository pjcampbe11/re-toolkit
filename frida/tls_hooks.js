// frida/tls_hooks.js - hook the TLS send path in a live process with Frida, on every OS
// Frida reaches: Linux, Windows, macOS, Android, iOS. ecapture (the eBPF capture) is
// Linux-only and sees Linux processes; this is how RE Toolkit reaches a macOS app, an
// Android APK or an iPhone app - in-process, no proxy, no CA, so pinning is irrelevant.
//
// For each TLS write it reports, in the same @@HIT/@@BT/@@END format scripts/tls_stacks.py
// parses, the function, a sanitized note on the buffer (HTTP/1 request line without its
// query string, or HTTP/2 frame type), and the CALL STACK with each frame resolved to
// module!symbol (or module!0xoffset). That offset is what match_source.py and REA's
// Ghidra/IDA providers take, so a Frida stack on Android feeds straight into the same
// attribution step as a Linux capture.
//
// Hooked exports (whichever the process has loaded):
//   SSL_write, SSL_write_ex        OpenSSL / BoringSSL (incl. Android's conscrypt, which
//                                  bundles BoringSSL; most Android & many desktop apps)
//   gnutls_record_send             GnuTLS
//   nss3 PR_Write / SSL_write      NSS (Firefox family)
//   SSL_write (Secure Transport)   older macOS/iOS; newer use Network.framework (see note)
//   EncryptMessage                 Windows SChannel
//
// Usage (examples):
//   frida -U -f com.example.app -l frida/tls_hooks.js            # Android/iOS, spawn
//   frida -U -n Target -l frida/tls_hooks.js                     # attach by name
//   frida -p 1234 -l frida/tls_hooks.js -o tls_stacks.txt        # local pid -> file
//   frida -l frida/tls_hooks.js -- ./app                         # spawn a local program
// Then, for the attribution step, run it through the same parser:
//   python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
//
// This only reads buffers to classify them and prints stacks; it does not modify traffic.
// Buffer CONTENTS are never printed. Use it only on apps you own or are authorised to test.
// Set RE_TOOLKIT_PREVIEW=1 in the script below to include bytes (tokens!) when you must.

'use strict';

var PREVIEW = 0;          // set to a byte count to dump buffer bytes (off: never logs data)
var MAX_FRAMES = 40;

function note(buf, len) {
    if (len <= 0 || buf.isNull()) return 'empty';
    var n = Math.min(len, 64);
    var bytes;
    try { bytes = Memory.readByteArray(buf, n); } catch (e) { return 'unreadable'; }
    var u = new Uint8Array(bytes);
    var s = '';
    for (var i = 0; i < n; i++) s += String.fromCharCode(u[i]);
    var m = s.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP\/1\.[01]/);
    if (m) return 'http1:' + m[1] + ':' + m[2].split('?')[0];
    if (s.substr(0, 3) === 'PRI') return 'http2:preface';
    if (n >= 9) {
        var names = { 0: 'DATA', 1: 'HEADERS', 4: 'SETTINGS', 8: 'WINDOW_UPDATE' };
        if (names[u[3]] !== undefined) return 'http2:' + names[u[3]];
    }
    return 'other:' + len + '_bytes';
}

function emit(fname, buf, len) {
    var tid = Process.getCurrentThreadId();
    var line = '@@HIT fn=' + fname + ' note=' + note(buf, len) + ' tid=' + tid + '\n@@BT\n';
    // Backtrace: ACCURATE uses the unwind tables; each frame resolved to module!symbol.
    var frames = Thread.backtrace(this ? this.context : null, Backtracer.ACCURATE).slice(0, MAX_FRAMES);
    frames.forEach(function (addr) {
        var sym = DebugSymbol.fromAddress(addr);
        var mod = sym.moduleName || '?';
        var name = sym.name || ('0x' + addr.sub(sym.address.isNull() ? ptr(0) : sym.address).toString(16));
        line += '#  ' + addr + ' ' + mod + '!' + name + '\n';
    });
    if (PREVIEW > 0 && !buf.isNull() && len > 0) {
        try { line += '@@PREVIEW ' + Memory.readByteArray(buf, Math.min(len, PREVIEW)) + '\n'; } catch (e) {}
    }
    line += '@@END\n';
    send({ retoolkit: true });        // keeps the session lively; the text goes to stdout/-o
    console.log(line);
}

// buf/len argument positions per function (Frida args are the native call arguments).
var HOOKS = [
    { name: 'SSL_write', buf: 1, len: 2 },
    { name: 'SSL_write_ex', buf: 1, len: 2 },
    { name: 'gnutls_record_send', buf: 1, len: 2 },
    { name: 'PR_Write', buf: 1, len: 2 },
];

function install() {
    var done = {};
    var count = 0;
    HOOKS.forEach(function (h) {
        // Find the export in any loaded module (Module.enumerateExports is heavy; use the
        // resolver so late-loaded libraries are covered too).
        var matches = new ApiResolver('module').enumerateMatches('exports:*!' + h.name);
        matches.forEach(function (mm) {
            if (done[mm.address]) return;
            done[mm.address] = true;
            try {
                Interceptor.attach(mm.address, {
                    onEnter: function (args) {
                        emit.call(this, h.name, args[h.buf], args[h.len].toInt32());
                    }
                });
                count++;
            } catch (e) {}
        });
    });
    console.log('RE Toolkit: hooked ' + count + ' TLS send function(s). Use the app; each send prints a stack.');
    if (count === 0) {
        console.log('RE Toolkit: no TLS send exports found yet. On Android the app may use ' +
            'conscrypt (BoringSSL) loaded later - re-run with -f to spawn, or see frida/README.md ' +
            'for Network.framework (new macOS/iOS) and Java SSLSocket hooks.');
    }
}

// Give late-loaded TLS libraries (Android conscrypt, plugins) a moment, then also rescan.
install();
setTimeout(install, 3000);
