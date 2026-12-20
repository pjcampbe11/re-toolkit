#!/usr/bin/env bash
# tests/fixtures/make_archives.sh
#
# Rebuilds tests/fixtures/archives/: one small sample per container format that
# scripts/unpack.py supports, each holding the same marker file (payload.js, which
# contains the host "beacon.archive.test"). The tests unpack each sample and check
# the marker comes out, then check match_source.py finds it inside the archive path.
#
# Also builds hostile samples: path traversal, an absolute path, a symlink escape and
# a zip bomb. unpack.py has to refuse all of them.
#
# Requires: python3, zip-capable python, tar, gzip, bzip2, xz, zstd, 7z, cpio,
# mksquashfs, ar, rpmbuild, and @electron/asar (npm i -g @electron/asar).
#
# Run from the repo root:  bash tests/fixtures/make_archives.sh

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/archives"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
rm -rf "$OUT"; mkdir -p "$OUT"

for t in python3 tar gzip bzip2 xz zstd 7z cpio mksquashfs ar rpmbuild asar; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }
done

# The marker every sample carries.
mkdir -p "$WORK/app/lib"
cat > "$WORK/app/lib/payload.js" <<'JS'
const BEACON = 'https://beacon.archive.test/v2/ping';
module.exports = { BEACON };
JS

cd "$WORK"

# --- ZIP family -------------------------------------------------------------------------
python3 - <<'PY'
import zipfile
with zipfile.ZipFile("plain.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.write("app/lib/payload.js", "app/lib/payload.js")
# An APK is a ZIP; this one nests a JAR (also a ZIP) to test recursion.
with zipfile.ZipFile("inner.jar", "w", zipfile.ZIP_DEFLATED) as z:
    z.write("app/lib/payload.js", "com/example/payload.js")
with zipfile.ZipFile("sample.apk", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("AndroidManifest.xml", "<manifest/>")
    z.write("inner.jar", "lib/inner.jar")
PY
mv plain.zip sample.apk "$OUT/"
# A ZIP renamed to something misleading: detection is by magic bytes, not extension.
cp "$OUT/plain.zip" "$OUT/renamed.bin"

# --- CRX3 (Chrome extension): "Cr24", version 3, header length, header, ZIP ----------
python3 - "$OUT/plain.zip" "$OUT/sample.crx" <<'PY'
import struct, sys
zip_bytes = open(sys.argv[1], "rb").read()
header = b"\x0a\x00"   # tiny fake protobuf header; unpack.py only needs its length
open(sys.argv[2], "wb").write(b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes)
PY

# --- tar and compressed tars ------------------------------------------------------------
tar -cf "$OUT/sample.tar" app
tar -czf "$OUT/sample.tar.gz" app
tar -cjf "$OUT/sample.tar.bz2" app
tar -cJf "$OUT/sample.tar.xz" app
tar -cf - app | zstd -q -o "$OUT/sample.tar.zst"

# --- single compressed files ------------------------------------------------------------
gzip -c app/lib/payload.js > "$OUT/payload.js.gz"
xz -c app/lib/payload.js > "$OUT/payload.js.xz"
bzip2 -c app/lib/payload.js > "$OUT/payload.js.bz2"

# --- deb: ar archive with debian-binary, control.tar.xz, data.tar.xz -------------------
mkdir -p deb/control deb/data/opt/sample
cp app/lib/payload.js deb/data/opt/sample/
printf 'Package: sample\nVersion: 1.0\nArchitecture: all\nMaintainer: test <t@example.test>\nDescription: test\n' > deb/control/control
printf '2.0\n' > deb/debian-binary
tar -C deb/control -cJf deb/control.tar.xz .
tar -C deb/data -cJf deb/data.tar.xz .
(cd deb && ar rc "$OUT/sample.deb" debian-binary control.tar.xz data.tar.xz)

# --- cpio (newc) ------------------------------------------------------------------------
find app -type f | cpio --quiet -o -H newc > "$OUT/sample.cpio"

# --- rpm --------------------------------------------------------------------------------
mkdir -p rpm/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
cat > rpm/SPECS/sample.spec <<SPEC
Name: sample
Version: 1.0
Release: 1
Summary: test
License: MIT
BuildArch: noarch
%description
test
%install
mkdir -p %{buildroot}/opt/sample
cp $WORK/app/lib/payload.js %{buildroot}/opt/sample/
%files
/opt/sample/payload.js
SPEC
rpmbuild --quiet --define "_topdir $WORK/rpm" -bb rpm/SPECS/sample.spec >/dev/null 2>&1
cp rpm/RPMS/noarch/sample-1.0-1.noarch.rpm "$OUT/sample.rpm"

# --- Electron asar ----------------------------------------------------------------------
asar pack app "$OUT/sample.asar"

# --- squashfs, and an AppImage-shaped file (ELF runtime + squashfs) ---------------------
mksquashfs app "$OUT/sample.squashfs" -quiet -noappend -no-progress >/dev/null
python3 - "$OUT/sample.squashfs" "$OUT/sample.AppImage" <<'PY'
import sys
# A minimal ELF header marked as AppImage type 2 ('AI', 0x02 at offset 8), padded to
# 4 KiB, then the squashfs image. Nothing here is executable: it only has the shape
# unpack.py recognises, which is all the test needs.
elf = bytearray(4096)
elf[0:4] = b"\x7fELF"; elf[4] = 2; elf[5] = 1; elf[6] = 1
elf[8:11] = b"AI\x02"
open(sys.argv[2], "wb").write(bytes(elf) + open(sys.argv[1], "rb").read())
PY

# --- 7z ---------------------------------------------------------------------------------
7z a -bd -y "$OUT/sample.7z" app >/dev/null

# --- Mach-O universal (fat) wrapper around two fake slices ------------------------------
python3 - "$OUT/sample.fat" <<'PY'
import struct, sys
payload = open("app/lib/payload.js", "rb").read()
slice1 = b"\xcf\xfa\xed\xfe" + payload   # MH_MAGIC_64 + marker
slice2 = b"\xcf\xfa\xed\xfe" + payload
off1, off2 = 4096, 8192
hdr = struct.pack(">II", 0xCAFEBABE, 2)
hdr += struct.pack(">IIIII", 0x0100000C, 0, off1, len(slice1), 12)   # arm64
hdr += struct.pack(">IIIII", 0x01000007, 3, off2, len(slice2), 12)   # x86_64
blob = bytearray(off2 + len(slice2))
blob[:len(hdr)] = hdr
blob[off1:off1 + len(slice1)] = slice1
blob[off2:off2 + len(slice2)] = slice2
open(sys.argv[1], "wb").write(bytes(blob))
PY

# --- hostile samples --------------------------------------------------------------------
mkdir -p "$OUT/hostile"
python3 - "$OUT/hostile" <<'PY'
import io, sys, tarfile, zipfile
out = sys.argv[1]
with zipfile.ZipFile(f"{out}/traversal.zip", "w") as z:
    z.writestr("../../escaped.txt", "should never be written")
    z.writestr("/abs/escaped.txt", "should never be written")
    z.writestr("ok/inside.txt", "fine")
with tarfile.open(f"{out}/symlink.tar", "w") as t:
    link = tarfile.TarInfo("evil-link"); link.type = tarfile.SYMTYPE; link.linkname = "/etc/passwd"
    t.addfile(link)
    data = b"fine"
    ok = tarfile.TarInfo("ok.txt"); ok.size = len(data)
    t.addfile(ok, io.BytesIO(data))
# 128 MiB of zeros compresses to ~130 KiB: about 1000x, over the 200x limit.
with zipfile.ZipFile(f"{out}/bomb.zip", "w", zipfile.ZIP_DEFLATED) as z:
    with z.open("zeros.bin", "w", force_zip64=True) as fh:
        chunk = b"\0" * (1 << 20)
        for _ in range(128):
            fh.write(chunk)
PY

ls -la "$OUT" "$OUT/hostile"
