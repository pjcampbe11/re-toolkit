# File formats

Everything the toolkit reads, and with what. Formats are detected by content (magic
bytes), not by file name: a renamed APK is still opened, and a `.zip` that isn't one is
left alone.

## Captures (what left)

| Format | Read by | Notes |
| --- | --- | --- |
| pcapng from ecapture `-m pcapng` | `requests_from_pcap.py` (tshark), REA | Keys embedded as a Decryption Secrets Block; nothing extra needed |
| pcap/pcapng + NSS keylog | same, with `--keylog FILE` | ecapture `-m keylog`, `SSLKEYLOGFILE` from browsers, curl, Node `--tls-keylog` |
| `.pcap.gz`, `.pcapng.gz`, snoop, ERF, and the rest tshark opens | same | tshark decompresses gzip itself |
| Plain-HTTP captures | same | nothing to decrypt |
| HAR 1.2 (`.har`, or any file containing HAR JSON) | `requests_from_pcap.py`, REA | Browser DevTools, mitmproxy, Burp, Charles, Proxyman, Fiddler exports |

Protocols inside: HTTP/1.x and HTTP/2 (gRPC is HTTP/2, so it's covered). HTTP/3/QUIC and
non-HTTP protocols inside TLS aren't parsed by `requests_from_pcap.py`; use tshark fields
or REA's `inspect_packet_capture` for those.

## App inputs (where it came from)

### Opened by `unpack.py` (to disk) and `match_source.py` (in memory)

| Container | Extensions you'll see | Built in |
| --- | --- | --- |
| ZIP family | zip apk aab apks xapk apkm jar aar war ear ipa whl egg nupkg vsix xpi appx msix appxbundle msixbundle epub docx xlsx pptx jmod | yes |
| Chrome extension | crx (CRX2 and CRX3 headers) | yes |
| tar | tar, tar.gz/tgz, tar.bz2/tbz2, tar.xz/txz | yes |
| single-file compression | gz, bz2, xz, lzma | yes |
| ar | deb (and the data.tar.* inside), .a static libraries | yes |
| Electron | app.asar | yes |
| Source maps | .map files and inline `sourceMappingURL=data:` maps | `match_source.py` (hits land on the original source line) |

### Opened by `unpack.py` only

| Container | Needs |
| --- | --- |
| tar.zst, .zst | Python 3.14+, or `zstd` |
| cpio (newc, crc, odc) | built in |
| rpm | `rpm2cpio` |
| squashfs, snap | `unsquashfs` |
| AppImage (type 2) | `unsquashfs`; the squashfs is read at its offset and the AppImage is never executed |
| Mach-O universal (fat) | built in: split into one file per architecture |
| 7z, rar, cab, msi, iso, dmg, wim, chm, lzh, arj | `7z` (Ubuntu package `7zip`) |

`trace.sh` and the dashboard run `unpack.py` first, then `match_source.py --no-expand` on
the result, so every format in both tables is covered.

### Searched as they are

Anything else is searched directly: text files line by line (`file:line`), binaries by
their printable ASCII and UTF-16LE strings (`file@0xOFFSET`). That covers ELF, PE,
Mach-O, DEX, Java `.class`, .NET assemblies, `.so/.dll/.dylib`, `resources.arsc`, Hermes
and V8 bytecode, SQLite databases, and minified JavaScript.

## Safety

- Nothing is executed. Ever.
- Paths that would escape the output folder (`../`, absolute paths) are refused, and
  links inside archives are not recreated.
- Bomb limits: 4 GiB written in total, 200,000 files, 200x expansion per entry, 8 levels
  of nesting (`unpack.py`); 64 MiB per member and 1 GiB per run in memory
  (`match_source.py`). Hitting a limit is listed in the output, never silent.
- Encrypted archives are listed, not cracked (7z is run with `-p-`, so it never stops
  to ask for a password).
- Extracted files never get the execute bit.

The test suite has one real sample of every format above, plus a path-traversal zip,
a symlink tar and a zip bomb.
