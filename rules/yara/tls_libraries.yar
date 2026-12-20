/*
  tls_libraries.yar - which TLS library a binary carries, and so which ecapture module
  can (or can't) hook it.

  Run this BEFORE you capture. ecapture works by attaching eBPF uprobes to the TLS
  library's read/write functions. If the app ships a library ecapture has no module
  for, the capture comes back empty and it's easy to wrongly conclude "the app sends
  nothing".

  Module names in meta.ecapture_module are ecapture subcommands
  (`ecapture tls`, `ecapture gnutls`, `ecapture nss`, `ecapture gotls`). "none" means
  no ecapture module covered that library as of ecapture v2.0.x; run `ecapture -h`
  on your version to check.

  These are presence checks on strings and symbol names. A match says the library is
  in the file, not that every connection uses it.
*/

rule TLS_Lib_OpenSSL
{
    meta:
        description = "OpenSSL linked in or bundled"
        ecapture_module = "tls"
        note = "Dynamically linked: ecapture finds libssl.so on its own. Bundled: pass --libssl=<path to the app's copy>"
    strings:
        $ver = /OpenSSL [13]\.[0-9]+\.[0-9]+/ ascii
        $sym1 = "SSL_write" ascii fullword
        $sym2 = "SSL_read" ascii fullword
        // Dynamic dependency (ELF DT_NEEDED): the common case, where the app calls
        // into the system's libssl and ecapture hooks that library.
        $needed = /libssl\.so(\.[0-9]+)*\x00/ ascii
    condition:
        $ver or all of ($sym*) or ($needed and any of ($sym*))
}

rule TLS_Lib_BoringSSL
{
    meta:
        description = "BoringSSL (Chrome, Android Conscrypt, many Google and Flutter builds)"
        ecapture_module = "tls"
        note = "Statically linked BoringSSL often has no symbols; ecapture may need --libssl and a supported build. Check ecapture's docs for BoringSSL offsets"
    strings:
        $a = "BoringSSL" ascii
        $b = "boringssl" ascii
    condition:
        any of them
}

rule TLS_Lib_GnuTLS
{
    meta:
        description = "GnuTLS"
        ecapture_module = "gnutls"
    strings:
        $a = "gnutls_record_send" ascii fullword
        $b = "gnutls_record_recv" ascii fullword
    condition:
        any of them
}

rule TLS_Lib_NSS
{
    meta:
        description = "Mozilla NSS / NSPR (Firefox, Thunderbird, some Linux desktop apps)"
        ecapture_module = "nss"
    strings:
        $a = "PR_Write" ascii fullword
        $b = "PR_Read" ascii fullword
        $c = "NSS_Init" ascii fullword
    condition:
        2 of them
}

rule TLS_Lib_Go_crypto_tls
{
    meta:
        description = "Go binary using crypto/tls"
        ecapture_module = "gotls"
        note = "Run: ecapture gotls --elfpath=<binary>. Stripped Go binaries still keep pclntab names, which is what this matches"
    strings:
        $a = "crypto/tls.(*Conn).Write" ascii
        $b = "crypto/tls.(*Conn).Read" ascii
    condition:
        any of them
}

rule TLS_Lib_No_eCapture_Module
{
    meta:
        description = "TLS library with no ecapture module (as of v2.0.x): rustls, mbedTLS or wolfSSL"
        ecapture_module = "none"
        note = "Plan B: the library's own keylog hook (rustls KeyLogFile, SSLKEYLOGFILE support), or Frida via REA. An empty capture from this app proves nothing"
    strings:
        $rustls = "rustls" ascii
        $mbed1 = "mbedtls_ssl_write" ascii fullword
        $mbed2 = "mbedtls_ssl_read" ascii fullword
        $wolf1 = "wolfSSL_write" ascii fullword
        $wolf2 = "wolfSSL_read" ascii fullword
    condition:
        any of them
}
