// debuggers/windbg_tls_stacks.js - WinDbg (JavaScript) breakpoints on the Windows TLS
// send path, logging the call stack at each. The current-tooling counterpart of the
// legacy Immunity script, for x86 and x64, user mode.
//
// WinDbg's dbgeng resolves symbols from the Microsoft symbol server, so with
// _NT_SYMBOL_PATH set (scripts/setup_re.sh writes one, or fetch_pdb.py has cached the
// PDBs) the stacks are named - which function in which module sent the request.
//
// Functions hooked (whichever the target loads):
//   sspicli!EncryptMessage      SChannel, Windows' own TLS: Windows' curl.exe, WinHTTP,
//                               WinINet, .NET SslStream (secur32's export forwards here)
//   libssl*!SSL_write / _ex     OpenSSL/BoringSSL bundled with the program. WinDbg turns
//                               '-' in module names into '_': libssl-3-x64.dll = libssl_3_x64
//   nss3!PR_Write               NSS (Firefox family)
//
// Use (in WinDbg, with the target started or attached):
//   .logopen C:\path\tls_stacks.txt       ; FIRST, or nothing is saved
//   .scriptload C:\path\to\windbg_tls_stacks.js
//   !tlshooks                             ; request the breakpoints
//   g                                     ; run; each TLS send prints its stack and continues
//   .logclose                             ; when done
// Each send is printed as @@HIT / @@BT / the "k" stack / @@END, the markers
// scripts/tls_stacks.py reads. Frames without symbols come out as module+0xRVA; give
// tls_stacks.py --binaries (a folder with the .exe/.dll) to turn those into file offsets.
// WinDbg logs the stack only; for a note on what each send was (HTTP method and path),
// use debuggers/x64dbg_tls_stacks.py or frida/tls_hooks.js.
//
// This only sets breakpoints and prints stacks; it never changes the target or its traffic.
// Run it only against software you are authorised to analyse.
"use strict";
/* global host */   // provided by WinDbg's JavaScript provider; never redefine it

const TARGETS = [
    "sspicli!EncryptMessage",
    "libssl_3_x64!SSL_write", "libssl_3_x64!SSL_write_ex", "libssl_3!SSL_write", "libssl_3!SSL_write_ex",
    "libssl_1_1_x64!SSL_write", "libssl_1_1!SSL_write", "libssl!SSL_write", "libssl!SSL_write_ex",
    "nss3!PR_Write",
];

const dbg = () => host.namespace.Debugger;

function log(s) { host.diagnostics.debugLog(s + "\n"); }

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
        } catch (e) {
            log("RE Toolkit: could not set a breakpoint on " + sym + ": " + e);
        }
    }
    // bu ("unresolved") accepts a function whose DLL isn't loaded yet and arms it when the
    // DLL loads, so these are requests, not proof of a hook. "bl" shows which resolved.
    log("RE Toolkit: " + set + " breakpoint(s) requested on the TLS send functions; the ones in " +
        "DLLs the program loads later arm themselves when they load. Type bl to see which resolved.");
    log("Run the target (g); each TLS send prints @@HIT, the stack (k) and @@END, then continues.");
    log("Save the output with .logopen <file> BEFORE g, then on Linux: " +
        "python3 scripts/tls_stacks.py <file> --out stacks --binaries <folder with the .exe/.dll>");
    return set;
}

function invokeScript() { return setHooks(); }

function initializeScript() {
    return [
        new host.apiVersionSupport(1, 7),
        new host.functionAlias(setHooks, "tlshooks"),
    ];
}
