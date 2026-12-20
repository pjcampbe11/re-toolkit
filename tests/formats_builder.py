"""
tests/formats_builder.py - build one sample of every container format match_source.py
opens, around the same demo code, so the tests (and the formats demo) can check that a
URL inside each one is found and reported at the right inner path.

Called by tests/test_match_source.py and demos/scenes.sh. Writes only into the folder
it's given. Needs gcc to compile tests/fixtures/formats/libnet.c into a real ELF.

Formats built here: apk (zip with a native lib), crx (Chrome header + zip), jar, ipa,
whl, nupkg, vsix, tar.gz, tgz, tar.bz2, tar.xz, deb (ar + tar.xz), standalone .gz,
.bz2 and .xz, a zip nested three levels deep, a .7z stand-in (not opened, still listed).
Committed alongside (made with the real tools): app.asar (@electron/asar),
bundle.js + bundle.js.map and inline.js (esbuild --sourcemap / --sourcemap=inline).
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import shutil
import struct
import subprocess
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FORMATS = HERE / "fixtures" / "formats"
DEMO_APP = HERE / "fixtures" / "demo-app"


def compile_libnet(out_dir: Path) -> Path:
    """Compile the fixture native library with the system C compiler."""
    so = out_dir / "libnet.so"
    subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", str(so), str(FORMATS / "libnet.c")],
                   check=True)
    return so


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def tar_bytes(files: dict[str, bytes], mode: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def ar_bytes(members: dict[str, bytes]) -> bytes:
    """Minimal Unix ar archive, the container format of .deb packages."""
    out = [b"!<arch>\n"]
    for name, data in members.items():
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        out.append(header + data + (b"\n" if len(data) % 2 else b""))
    return b"".join(out)


def build(out_dir: Path) -> dict[str, str]:
    """Build every sample. Returns {file name: inner path where the URL code lives}."""
    out_dir.mkdir(parents=True, exist_ok=True)
    so = compile_libnet(out_dir).read_bytes()
    js = (DEMO_APP / "src" / "telemetry.js").read_bytes()
    expected: dict[str, str] = {}

    # Android: native library inside an APK, the usual place for an SDK's network code.
    (out_dir / "app.apk").write_bytes(zip_bytes({
        "AndroidManifest.xml": b"\x03\x00\x08\x00binary-xml-stand-in",
        "lib/x86_64/libnet.so": so,
    }))
    expected["app.apk"] = "app.apk.unpacked/lib/x86_64/libnet.so"

    # Chrome extension: CRX3 = "Cr24" + version + header length + header + zip.
    header = b"\x00" * 32
    crx = b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes({"background.js": js})
    (out_dir / "extension.crx").write_bytes(crx)
    expected["extension.crx"] = "extension.crx.unpacked/background.js"

    # Other zip-family packages: same payload, different names.
    for name, inner in (("sdk.jar", "com/demo/Telemetry.js"), ("App.ipa", "Payload/App.app/main.jsbundle"),
                        ("demo-1.0-py3-none-any.whl", "demo/telemetry.js"),
                        ("Demo.1.0.nupkg", "content/telemetry.js"), ("demo.vsix", "extension/out/telemetry.js")):
        (out_dir / name).write_bytes(zip_bytes({inner: js}))
        expected[name] = f"{name}.unpacked/{inner}"

    # Tarballs in every compression tarfile supports.
    for name, mode in (("src.tar.gz", "w:gz"), ("src.tgz", "w:gz"), ("src.tar.bz2", "w:bz2"),
                       ("src.tar.xz", "w:xz")):
        (out_dir / name).write_bytes(tar_bytes({"pkg/telemetry.js": js}, mode))
        expected[name] = f"{name}.unpacked/pkg/telemetry.js"

    # Debian package: ar archive holding debian-binary, control and data tarballs.
    data_tar = tar_bytes({"./usr/lib/demo/libnet.so": so}, "w:xz")
    (out_dir / "demo_1.0_amd64.deb").write_bytes(ar_bytes({
        "debian-binary": b"2.0\n",
        "control.tar.xz": tar_bytes({"./control": b"Package: demo\n"}, "w:xz"),
        "data.tar.xz": data_tar,
    }))
    expected["demo_1.0_amd64.deb"] = "demo_1.0_amd64.deb.unpacked/data.tar.xz.unpacked/usr/lib/demo/libnet.so"

    # Single-file compression.
    (out_dir / "telemetry.js.gz").write_bytes(gzip.compress(js))
    expected["telemetry.js.gz"] = "telemetry.js.gz.unpacked/telemetry.js"
    (out_dir / "libnet.so.bz2").write_bytes(bz2.compress(so))
    expected["libnet.so.bz2"] = "libnet.so.bz2.unpacked/libnet.so"
    (out_dir / "libnet.so.xz").write_bytes(lzma.compress(so))
    expected["libnet.so.xz"] = "libnet.so.xz.unpacked/libnet.so"

    # Three levels of nesting: zip in tar.gz in zip.
    inner_zip = zip_bytes({"deep/telemetry.js": js})
    middle = tar_bytes({"inner.zip": inner_zip}, "w:gz")
    (out_dir / "nested.zip").write_bytes(zip_bytes({"middle.tar.gz": middle}))
    expected["nested.zip"] = "nested.zip.unpacked/middle.tar.gz.unpacked/inner.zip.unpacked/deep/telemetry.js"

    # A format the standard library can't open: listed as "not opened", searched raw.
    (out_dir / "bundle.7z").write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 26)

    # Committed samples made by the real tools.
    for name in ("app.asar", "bundle.js", "bundle.js.map", "inline.js"):
        shutil.copy(FORMATS / name, out_dir / name)
    expected["app.asar"] = "app.asar.unpacked/src/telemetry.js"
    expected["bundle.js.map"] = "bundle.js.map.unpacked/../app/src/telemetry.js"
    expected["inline.js"] = "inline.js.unpacked/(inline map).unpacked/../app/src/telemetry.js"
    return expected


if __name__ == "__main__":
    import sys
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "formats-out")
    for k, v in build(target).items():
        print(f"{k:32} -> {v}")
