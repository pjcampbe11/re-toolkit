// frida/tls_hooks.js - hook the TLS send path in a live process with Frida, on every OS
// Frida reaches: Linux, Windows, macOS, Android, iOS. ecapture (the eBPF capture) is
// Linux-only and sees Linux processes; this is how RE Toolkit reaches a Windows program, a
// macOS app, an Android APK or an iPhone app - in-process, no proxy, no CA, so certificate
// pinning is irrelevant.
//
// For each TLS write it prints, in the @@HIT/@@BT/@@END format scripts/tls_stacks.py
// parses: the function, a sanitized note on the buffer (HTTP/1 request line without its
// query string, or HTTP/2 frame type), and the CALL STACK. Each frame is
//     #  <address> <module>!<symbol or ?> rva=0x<offset from module base> off=0x<file offset>
// The file offset is worked out here, in the process, from the module's own headers (PE
// section table on Windows, ELF program headers on Linux/Android), so it is the number you
// pass to `rea decompile --file-offset` or look up in Ghidra/IDA. On macOS/iOS only rva is
// given; resolve it with `tls_stacks.py --binaries`.
//
// Hooked exports (whichever the process has loaded, rescanned so late loads count):
//   SSL_write, SSL_write_ex        OpenSSL / BoringSSL (incl. Android's conscrypt)
//   gnutls_record_send             GnuTLS
//   PR_Write                       NSS (Firefox family)
//   EncryptMessage                 Windows SChannel (sspicli.dll / secur32.dll): the TLS
//                                  most native Windows programs use, incl. Windows' own
//                                  curl.exe, WinHTTP, WinINet and .NET's SslStream
//
// Usage (Frida 17+, frida-tools 14+):
//   frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt   # Android/iOS, spawn
//   frida -n Target.exe -l frida/tls_hooks.js -o tls_stacks.txt           # attach by name
//   frida -p 1234 -l frida/tls_hooks.js -o tls_stacks.txt                 # attach by pid
//   frida -f C:\path\app.exe -l frida/tls_hooks.js -o tls_stacks.txt      # spawn a program
// Then run the log through the same parser as everything else:
//   python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
//
// It only reads buffers to classify them and prints stacks; it never changes traffic.
// Buffer CONTENTS are never printed unless you set PREVIEW below (they will include tokens).
// Use it only on software you own or are authorised to test.

'use strict';

var PREVIEW = 0;          // bytes of each buffer to include as @@BUF (0: never log data)
var MAX_FRAMES = 40;
var SECBUFFER_DATA = 1;   // SChannel buffer type holding the plaintext

// ---- what the buffer was (without logging it) ---------------------------------------
function noteFor(buf, len) {
    if (len <= 0 || buf.isNull()) return 'empty';
    var n = Math.min(len, 64);
    var u;
    try { u = new Uint8Array(buf.readByteArray(n)); } catch (e) { return 'unreadable'; }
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

// SChannel's EncryptMessage(phContext, fQOP, pMessage, seqNo) takes the plaintext inside a
// SecBufferDesc: { ULONG ulVersion; ULONG cBuffers; SecBuffer *pBuffers; }, each SecBuffer
// { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; }. pBuffers and pvBuffer sit at +8 on
// both 32- and 64-bit; a SecBuffer is 8 + pointer size bytes. The data is the DATA buffer.
function secbufferData(desc) {
    try {
        if (desc.isNull()) return null;
        var count = desc.add(4).readU32();
        var arr = desc.add(8).readPointer();
        var size = 8 + Process.pointerSize;
        for (var i = 0; i < Math.min(count, 8); i++) {
            var b = arr.add(i * size);
            if ((b.add(4).readU32() & 0x0FFFFFFF) === SECBUFFER_DATA) {
                return { buf: b.add(8).readPointer(), len: b.readU32() };
            }
        }
    } catch (e) {}
    return null;
}

// ---- module-relative and file offsets, read from the module's own headers --------------
var layouts = {};

function layoutOf(mod) {
    var key = mod.base.toString();
    if (key in layouts) return layouts[key];
    var layout = null;
    try {
        var b = mod.base;
        if (b.readU16() === 0x5A4D) {                                  // 'MZ': PE (Windows)
            var nt = b.add(b.add(0x3C).readU32());
            var nsec = nt.add(6).readU16();
            var optSize = nt.add(20).readU16();
            var sec = nt.add(24 + optSize);
            var sections = [];
            for (var i = 0; i < nsec; i++) {
                var s = sec.add(i * 40);
                sections.push({ va: s.add(12).readU32(), vsize: s.add(8).readU32(),
                                raw: s.add(20).readU32(), rawsize: s.add(16).readU32() });
            }
            layout = { kind: 'pe', sections: sections };
        } else if (b.readU32() === 0x464C457F) {                       // '\x7fELF'
            var is64 = b.add(4).readU8() === 2;
            var phoff = is64 ? b.add(0x20).readU64().toNumber() : b.add(0x1C).readU32();
            var phentsize = b.add(is64 ? 0x36 : 0x2A).readU16();
            var phnum = b.add(is64 ? 0x38 : 0x2C).readU16();
            var loads = [];
            for (var j = 0; j < phnum; j++) {
                var ph = b.add(phoff + j * phentsize);
                if (ph.readU32() !== 1) continue;                      // PT_LOAD only
                if (is64) {
                    loads.push({ off: ph.add(8).readU64().toNumber(), vaddr: ph.add(16).readU64().toNumber(),
                                 filesz: ph.add(32).readU64().toNumber() });
                } else {
                    loads.push({ off: ph.add(4).readU32(), vaddr: ph.add(8).readU32(), filesz: ph.add(16).readU32() });
                }
            }
            var low = Math.min.apply(null, loads.map(function (l) { return l.vaddr; }));
            layout = { kind: 'elf', loads: loads, base: low - (low % 0x1000) };
        }
    } catch (e) { layout = null; }       // headers not mapped/readable: rva only
    layouts[key] = layout;
    return layout;
}

function fileOffset(mod, rva) {
    var l = layoutOf(mod);
    if (!l) return null;
    if (l.kind === 'pe') {
        for (var i = 0; i < l.sections.length; i++) {
            var s = l.sections[i];
            if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rawsize) && rva - s.va < s.rawsize) {
                return rva - s.va + s.raw;
            }
        }
        return null;
    }
    var vaddr = rva + l.base;
    for (var j = 0; j < l.loads.length; j++) {
        var p = l.loads[j];
        if (vaddr >= p.vaddr && vaddr < p.vaddr + p.filesz) return vaddr - p.vaddr + p.off;
    }
    return null;
}

function frameLine(addr) {
    var mod = Process.findModuleByAddress(addr);
    if (mod === null) return '#  ' + addr + ' ?!?';
    var rva = addr.sub(mod.base).toUInt32();
    var sym = DebugSymbol.fromAddress(addr);
    var name = '?';
    // With no symbol at all Frida names the frame after its address ("0x85e19"): not a name.
    if (sym && sym.name && !/^0x[0-9a-f]+$/i.test(sym.name) && sym.address && !sym.address.isNull()) {
        // The nearest symbol can be far away in a stripped module, so keep the distance
        // visible instead of presenting an unrelated export as the function.
        var disp = addr.sub(sym.address).toUInt32();
        name = sym.name + (disp ? '+0x' + disp.toString(16) : '');
    }
    var line = '#  ' + addr + ' ' + mod.name + '!' + name.replace(/\s+/g, '_') + ' rva=0x' + rva.toString(16);
    var off = fileOffset(mod, rva);
    if (off !== null) line += ' off=0x' + off.toString(16);
    return line;
}

function escapeBytes(buf, len) {
    var u = new Uint8Array(buf.readByteArray(len));
    var s = '';
    for (var i = 0; i < u.length; i++) s += '\\x' + ('0' + u[i].toString(16)).slice(-2);
    return s;
}

// ---- one hit ---------------------------------------------------------------------------
function emit(ctx, fname, fnAddr, buf, len) {
    var out = '@@HIT fn=' + fname + ' note=' + noteFor(buf, len) + ' tid=' + Process.getCurrentThreadId() + '\n';
    if (PREVIEW > 0 && !buf.isNull() && len > 0) {
        try { out += '@@BUF ' + escapeBytes(buf, Math.min(len, PREVIEW)) + '\n'; } catch (e) {}
    }
    out += '@@BT\n' + frameLine(fnAddr) + '\n';          // frame 0: the TLS function itself
    // ACCURATE walks the unwind tables (.pdata on Windows x64, .eh_frame elsewhere); the
    // frames are return addresses, the first being the code that called the TLS function.
    Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, MAX_FRAMES - 1).forEach(function (a) {
        out += frameLine(a) + '\n';
    });
    console.log(out + '@@END');
}

// buf/len are argument indexes; EncryptMessage's plaintext is inside its 3rd argument.
var HOOKS = [
    { name: 'SSL_write', buf: 1, len: 2 },
    { name: 'SSL_write_ex', buf: 1, len: 2 },
    { name: 'gnutls_record_send', buf: 1, len: 2 },
    { name: 'PR_Write', buf: 1, len: 2 },
    { name: 'EncryptMessage', secbuffer: 2 },
];

var hooked = {};          // address -> true, kept across rescans so nothing is hooked twice

function install() {
    var added = 0;
    HOOKS.forEach(function (h) {
        var matches;
        try { matches = new ApiResolver('module').enumerateMatches('exports:*!' + h.name); }
        catch (e) { matches = []; }
        matches.forEach(function (m) {
            var key = m.address.toString();
            if (hooked[key]) return;          // secur32's EncryptMessage forwards to sspicli's
            hooked[key] = true;
            try {
                Interceptor.attach(m.address, {
                    onEnter: function (args) {
                        var buf = ptr(0), len = 0;
                        if (h.secbuffer !== undefined) {
                            var d = secbufferData(args[h.secbuffer]);
                            if (d) { buf = d.buf; len = d.len; }
                        } else {
                            buf = args[h.buf];
                            len = args[h.len].toInt32();
                        }
                        emit(this.context, h.name, m.address, buf, len);
                    }
                });
                added++;
            } catch (e) {}
        });
    });
    var total = Object.keys(hooked).length;
    if (added) console.log('RE Toolkit: hooked ' + total + ' TLS send function(s). Use the program; each send prints a stack.');
    return total;
}

if (install() === 0) {
    console.log('RE Toolkit: no TLS send exports loaded yet; rescanning every 2 s. On Android the ' +
                'app may load conscrypt later (spawn with -f); on new macOS/iOS see frida/README.md.');
}
setInterval(install, 2000);           // late-loaded TLS libraries (conscrypt, plugins, sspicli)
