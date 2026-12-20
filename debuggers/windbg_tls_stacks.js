// debuggers/windbg_tls_stacks.js - WinDbg (JavaScript) breakpoints on the Windows TLS
// send path, logging the call stack at each. The current-tooling counterpart of the
// legacy Immunity script, for x86 and x64, user mode.
//
// WinDbg's dbgeng resolves symbols from the Microsoft symbol server, so with
// _NT_SYMBOL_PATH set (scripts/setup_re.sh writes one, or fetch_pdb.py has cached the
// PDBs) the stacks are named - which function in which module sent the request.
//
// Functions hooked (whichever the target imports):
//   schannel!EncryptMessage / sspicli!EncryptMessage   SChannel (native Windows TLS)
//   ncrypt!SslEncryptPacket                             SChannel low level
//   libssl!SSL_write / SSL_write_ex                     bundled OpenSSL/BoringSSL
//   nss3!PR_Write                                       NSS (Firefox family)
//
// Use (in WinDbg, target loaded/attached):
//   .scriptload C:\path\to\windbg_tls_stacks.js
//   !tlshooks                      ; set the breakpoints
//   g                              ; run; each send prints its stack
//   .logopen C:\path\tls_stacks.txt  (before g, to save it)
// The printed blocks use the same @@HIT/@@BT/@@END markers scripts/tls_stacks.py reads.
//
// This only sets breakpoints and reads registers/memory to classify the buffer; it never
// changes the target. Run it only against software you are authorised to analyse.
"use strict";

const TARGETS = [
    "schannel!EncryptMessage", "sspicli!EncryptMessage", "ncrypt!SslEncryptPacket",
    "libssl!SSL_write", "libssl-3!SSL_write", "libssl!SSL_write_ex",
    "nss3!PR_Write",
];

function host() { return host; }                     // placeholder so linters relax
const dbg = () => host.namespace.Debugger;

function log(s) { host.diagnostics.debugLog(s + "\n"); }

function classifyBuffer(addr, len) {
    // Read up to 64 bytes and name the traffic without logging its contents.
    try {
        len = len.compareTo ? len.asNumber() : len;
    } catch (e) { len = 0; }
    if (!addr || len <= 0) return "empty";
    let n = Math.min(len, 64);
    let bytes;
    try {
        bytes = host.memory.readMemoryValues(addr, n, 1);
    } catch (e) { return "unreadable"; }
    let s = "";
    for (let i = 0; i < n; i++) s += String.fromCharCode(bytes[i]);
    let m = s.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP\/1\.[01]/);
    if (m) return "http1 " + m[1] + " " + m[2].split("?")[0];
    if (s.substr(0, 3) === "PRI") return "http2 preface";
    if (n >= 9) {
        let t = bytes[3];
        let names = { 0: "DATA", 1: "HEADERS", 4: "SETTINGS", 8: "WINDOW_UPDATE" };
        if (names[t]) return "http2 " + names[t] + " frame";
    }
    return "other (" + len + " bytes)";
}

// A breakpoint command that prints the marker block, then continues (gc).
function setHooks() {
    let control = dbg().Utility.Control;
    let set = 0;
    for (const sym of TARGETS) {
        try {
            // bp with an anonymous-command: print HIT, dump the stack, gc (continue).
            // We call the stack from the breakpoint via a script-exec command so the
            // output carries the @@ markers scripts/tls_stacks.py parses.
            control.ExecuteCommand(
                'bu ' + sym + ' ".printf \\"@@HIT fn=' + sym + ' tid=%x\\\\n\\", @$tid; ' +
                '.echo @@BT; k 40; .echo @@END; gc"');
            set++;
            log("hooked " + sym);
        } catch (e) {
            // symbol not present in this target; skip quietly
        }
    }
    if (set === 0) {
        log("RE Toolkit: none of the TLS send functions resolved. Load symbols (.reload /f) " +
            "and make sure the target has started, then run !tlshooks again.");
    } else {
        log("RE Toolkit: " + set + " breakpoint(s) set. Run the target (g); each send prints a stack.");
        log("Tip: .logopen a file first, then: python3 scripts/tls_stacks.py <file> --out stacks");
    }
    return set;
}

function invokeScript() { return setHooks(); }

function initializeScript() {
    return [
        new host.apiVersionSupport(1, 7),
        new host.functionAlias(setHooks, "tlshooks"),
    ];
}
