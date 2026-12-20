#!/usr/bin/env bash
# demos/prepare.sh - build the demo workspace the README GIFs are recorded in.
#
# Creates /tmp/re-toolkit-demo (or $DEMO_DIR) with:
#   scripts/ rules/ dashboard/ prompts/   links to this repo, so commands read naturally
#   cases/capture.pcapng       the test capture (TLS, keys embedded, like ecapture pcapng)
#   cases/session.har          the same traffic exported by mitmproxy as HAR
#   cases/demo-app/            the source that made the traffic
#   cases/android/demo.apk     APK: manifest, classes stand-in, native lib/x86_64/libnet.so
#   cases/electron/            app.asar + a minified bundle with its source map
#   cases/linux/               the demo app packaged as .deb, .rpm and AppImage
#   cases/native/              beacon (C + OpenSSL) and beacon-go (Go, static)
#   cases/sweep/               a bundle with SDK endpoints, a pin list and FAKE secrets
#                              (assembled here at build time; nothing secret is committed)
#
# Needs: gcc, go, rpmbuild, mksquashfs, ar, xz (the same tools the tests use).
# Usage: bash demos/prepare.sh

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO="${DEMO_DIR:-/tmp/re-toolkit-demo}"
FIX="$REPO/tests/fixtures"

rm -rf "$DEMO"
mkdir -p "$DEMO/cases"/{android,electron,linux,native,sweep}
for d in scripts rules dashboard prompts; do ln -s "$REPO/$d" "$DEMO/$d"; done

cp "$FIX/demo_tls_dsb.pcapng" "$DEMO/cases/capture.pcapng"
cp "$FIX/demo.har" "$DEMO/cases/session.har"
cp -r "$FIX/demo-app" "$DEMO/cases/demo-app"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- native binaries ----------------------------------------------------------------------
cc -O2 -o "$DEMO/cases/native/beacon" "$FIX/native/beacon.c" -lssl -lcrypto
cp "$FIX/native/beacon.go" "$WORK/"
printf 'module beacon\n\ngo 1.21\n' > "$WORK/go.mod"
(cd "$WORK" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DEMO/cases/native/beacon-go" beacon.go)
gcc -O2 -shared -fPIC -o "$WORK/libnet.so" "$FIX/formats/libnet.c"

# --- Android APK (a zip): manifest, a dex stand-in, the native library -------------------
python3 - "$WORK/libnet.so" "$DEMO/cases/android/demo.apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00(binary xml stand-in)")
    z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64 + b"com/demo/MainActivity\x00")
    z.write(sys.argv[1], "lib/x86_64/libnet.so")
PY

# --- Electron: app.asar and a minified bundle + source map ---------------------------------
cp "$FIX/formats/app.asar" "$DEMO/cases/electron/app.asar"
cp "$FIX/formats/bundle.js" "$FIX/formats/bundle.js.map" "$DEMO/cases/electron/"

# --- Linux packages: deb, rpm, AppImage of the demo app + native binary --------------------
mkdir -p "$WORK/root/opt/demo-app" "$WORK/root/usr/bin"
cp -r "$FIX/demo-app/src" "$WORK/root/opt/demo-app/"
cp "$DEMO/cases/native/beacon" "$WORK/root/usr/bin/demo-beacon"

mkdir -p "$WORK/deb/control"
printf 'Package: demo-app\nVersion: 1.0\nArchitecture: amd64\nMaintainer: demo <demo@example.test>\nDescription: demo\n' \
  > "$WORK/deb/control/control"
printf '2.0\n' > "$WORK/deb/debian-binary"
tar -C "$WORK/deb/control" -cJf "$WORK/deb/control.tar.xz" .
tar -C "$WORK/root" -cJf "$WORK/deb/data.tar.xz" .
(cd "$WORK/deb" && ar rc "$DEMO/cases/linux/demo-app_1.0_amd64.deb" debian-binary control.tar.xz data.tar.xz)

mkdir -p "$WORK/rpm"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
cat > "$WORK/rpm/SPECS/demo.spec" <<SPEC
Name: demo-app
Version: 1.0
Release: 1
Summary: demo
License: MIT
BuildArch: x86_64
%global debug_package %{nil}
%global __strip /bin/true
%description
demo
%install
mkdir -p %{buildroot}
cp -r $WORK/root/* %{buildroot}/
%files
/opt/demo-app
/usr/bin/demo-beacon
SPEC
rpmbuild --quiet --define "_topdir $WORK/rpm" -bb "$WORK/rpm/SPECS/demo.spec" >/dev/null 2>&1
cp "$WORK"/rpm/RPMS/x86_64/demo-app-1.0-1.x86_64.rpm "$DEMO/cases/linux/demo-app-1.0-1.x86_64.rpm"

mksquashfs "$WORK/root" "$WORK/app.squashfs" -quiet -noappend -no-progress >/dev/null
python3 - "$WORK/app.squashfs" "$DEMO/cases/linux/DemoApp-x86_64.AppImage" <<'PY'
import sys
# AppImage type 2 shape: an ELF runtime marked 'AI\x02' at offset 8, then a squashfs.
# This runtime is a stand-in (never executed: unpack.py reads the squashfs at its offset).
elf = bytearray(8192)
elf[0:4] = b"\x7fELF"; elf[4] = 2; elf[5] = 1; elf[6] = 1; elf[8:11] = b"AI\x02"
open(sys.argv[2], "wb").write(bytes(elf) + open(sys.argv[1], "rb").read())
PY

# --- sweep sample: SDK endpoints, pins, FAKE secrets built here ---------------------------
python3 - "$DEMO/cases/sweep/vendor.bundle.js" <<'PY'
import sys
fake_aws = "AK" + "IA" + "DEMO" + "X" * 12          # fake, assembled at build time
fake_gh = "gh" + "p_" + "D" * 36
pin = "sha256/" + "Q" * 43 + "="
open(sys.argv[1], "w").write(
    "/* vendor bundle (demo) */\n"
    "const A='https://api.mixpanel.com/track';\n"
    "const F='https://app-measurement.com/a';\n"
    "const S='https://ingest.sentry.io/api/1/envelope/';\n"
    f"const K='{fake_aws}';\nconst T='{fake_gh}';\n"
    f"const P=['{pin}','{pin}','{pin}'];\n"
    "const C='okhttp3/CertificatePinner';\n")
PY

echo "demo workspace ready: $DEMO"
find "$DEMO/cases" -maxdepth 2 -type f | sed "s|$DEMO/||" | sort
