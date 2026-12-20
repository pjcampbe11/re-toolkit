/*
  cert_pinning.yar - signs the app pins its TLS certificates.

  Pinning is why a proxy like mitmproxy or Burp fails on many apps: the app refuses
  any certificate except the ones it expects. ecapture doesn't care, because it reads
  the data inside the process before encryption. A hit here explains why you need
  ecapture for this app, and it's worth noting in a report: pinning is a control the
  developer chose.
*/

rule Pinning_OkHttp_CertificatePinner
{
    meta:
        description = "OkHttp CertificatePinner (Android / JVM)"
    strings:
        $cls = "okhttp3/CertificatePinner" ascii wide
        $cls2 = "okhttp3.CertificatePinner" ascii wide
        $pin = /sha256\/[A-Za-z0-9+\/]{43}=/ ascii wide
    condition:
        ($cls or $cls2) and $pin
}

rule Pinning_Android_Network_Security_Config
{
    meta:
        description = "Android network_security_config.xml with a pin-set (decoded XML)"
    strings:
        $set = "<pin-set" ascii wide
        $pin = "<pin digest=" ascii wide
    condition:
        all of them
}

rule Pinning_iOS_TrustKit_or_AFNetworking
{
    meta:
        description = "TrustKit or AFNetworking pinning (iOS / macOS)"
    strings:
        $tk1 = "TSKPinnedDomains" ascii wide
        $tk2 = "TSKPublicKeyHashes" ascii wide
        $af = "AFSSLPinningMode" ascii wide
    condition:
        any of them
}

rule Pinning_SPKI_Hash_List
{
    meta:
        description = "Three or more SPKI SHA-256 pins (sha256/<base64>) in one file: a hand-rolled pin list"
    strings:
        $pin = /sha256\/[A-Za-z0-9+\/]{43}=/ ascii wide
    condition:
        #pin >= 3
}
