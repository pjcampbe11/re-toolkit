#!/usr/bin/env python3
"""
unpack.py - open up app packages so the code inside can be searched, scanned and hashed.

Apps rarely arrive as a folder of source. They arrive as an APK, an IPA, a .deb, an
AppImage, an Electron app.asar, a JAR inside a ZIP inside a tarball. match_source.py,
YARA and vt_enrich.py only see what's on disk, so this script extracts every container
it recognises, recursively, into one output folder. Each extracted file keeps a path
that says where it came from:

    out/app.apk.unpacked/classes.dex
    out/bundle.tar.gz.unpacked/opt/app/resources/app.asar.unpacked/dist/main.js

`.unpacked/` marks "inside this archive". A match_source.py hit on that path tells you exactly
which file in which package to open in Ghidra, IDA, Hopper or an editor.

Formats are detected by their magic bytes, not the file name, so a renamed archive is
still opened and a file that only looks like an archive by name isn't.

  Built in (Python stdlib, always available)
    ZIP family   zip apk aab xapk apks ipa jar aar war ear whl nupkg vsix crx xpi
                 epub docx xlsx pptx odt ...  (anything that is a ZIP inside)
                 crx3 (Chrome extension): the ZIP after the CRX header
    tar          tar, plus tar.gz / tgz, tar.bz2, tar.xz, tar.zst
    single-file  gzip, bzip2, xz/lzma
    deb          ar archive with control.tar.* and data.tar.*
    ar           static libraries (.a) and other ar archives
    cpio         newc / crc / odc formats
    asar         Electron app archives (header JSON + concatenated files)
    Mach-O fat   universal binaries split into one file per architecture

  With an external tool, used only if it's installed (skipped with a note if not)
    zstd         .zst, .tar.zst            (`zstd`; Python 3.14+ has it built in)
    rpm          .rpm payload              (`rpm2cpio`)
    squashfs     .squashfs, .snap, AppImage (`unsquashfs`; the AppImage's runtime is
                                            never executed, the filesystem is read at its
                                            offset)
    7z           7z rar cab msi iso dmg wim chm lzh arj and other formats 7-Zip opens
                                           (`7z`)

Safety
  - Nothing is ever executed. AppImages, installers and scripts are read, not run.
  - Path traversal is refused: an entry whose path is absolute, contains `..`, or
    is a link pointing outside the output folder is skipped and listed.
  - Bomb limits: --max-total (default 4 GiB written), --max-files (200,000),
    --max-ratio (expansion over 200x for one entry stops that entry), --max-depth
    (8 levels of nesting). Hitting a limit is reported, never silent.
  - Links inside archives are not recreated.

Output
  The extracted tree under --out, plus out/unpack-manifest.json listing every
  container opened (format, size, sha256), every file written, and everything
  skipped and why. Unknown formats are left as they are: binary_strings matching in
  match_source.py and YARA still work on them.

Usage
  python3 scripts/unpack.py app.apk --out unpacked
  python3 scripts/unpack.py ./downloads --out unpacked     # every container in a folder
  python3 scripts/unpack.py app.AppImage bundle.deb --out unpacked --max-depth 4

Stdlib only for the built-in formats.
"""
from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

SEP = ".unpacked"   # path marker: archive.zip.unpacked/inner/file
# Not "!/" (Java's convention): bash history expansion breaks "!" in pasted paths.


class Limits:
    def __init__(self, max_total: int, max_files: int, max_ratio: float, max_depth: int):
        self.max_total, self.max_files = max_total, max_files
        self.max_ratio, self.max_depth = max_ratio, max_depth
        self.written = 0
        self.files = 0


class Unpacker:
    def __init__(self, out: Path, limits: Limits):
        self.out = out
        self.limits = limits
        self.opened: list[dict] = []    # containers we opened
        self.skipped: list[dict] = []   # things we refused or couldn't open
        self.written: list[str] = []    # files written (relative to out)
        self.tools = {t: shutil.which(t) for t in ("zstd", "rpm2cpio", "unsquashfs", "7z")}

    # ------------------------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------------------------
    @staticmethod
    def detect(path: Path) -> str | None:
        """Return a format name from the file's first bytes, or None if not a container."""
        try:
            with path.open("rb") as fh:
                head = fh.read(4096)
                size = path.stat().st_size
        except OSError:
            return None
        if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
            return "zip"
        if head.startswith(b"Cr24"):
            return "crx"
        if head.startswith(b"\x1f\x8b"):
            return "gzip"
        if head.startswith(b"BZh"):
            return "bzip2"
        if head.startswith(b"\xfd7zXZ\x00"):
            return "xz"
        if head.startswith(b"\x5d\x00\x00") and path.suffix.lower() == ".lzma":
            return "xz"   # legacy .lzma: magic is weak, so trust it only with the extension
        if head.startswith(b"\x28\xb5\x2f\xfd"):
            return "zstd"
        if head.startswith(b"!<arch>\n"):
            return "ar"   # .deb is an ar archive; handled inside
        if head[:6] in (b"070701", b"070702", b"070707"):
            return "cpio"
        if head.startswith(b"\xed\xab\xee\xdb"):
            return "rpm"
        if head.startswith(b"hsqs"):
            return "squashfs"
        if head.startswith(b"7z\xbc\xaf\x27\x1c"):
            return "7z"
        if head.startswith(b"Rar!\x1a\x07"):
            return "7z"   # RAR: 7-Zip reads it
        if head.startswith(b"MSCF"):
            return "7z"   # CAB
        if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return "7z"   # OLE compound file: MSI (and old Office docs)
        if head.startswith(b"\xca\xfe\xba\xbe") and len(head) >= 8:
            # 0xCAFEBABE is both a Mach-O fat header and a Java class file. Fat headers
            # have a small architecture count; class files have a version number there.
            nfat = struct.unpack(">I", head[4:8])[0]
            if 0 < nfat < 20:
                return "macho-fat"
            return None
        if head.startswith(b"\x04\x00\x00\x00") and len(head) >= 16 and Unpacker._looks_asar(head):
            return "asar"
        if head.startswith(b"\x7fELF") and b"AI\x02" == head[8:11]:
            return "appimage"   # AppImage type 2 marks its ELF header with 'AI' + 2
        if size > 0x8001 + 5:
            with path.open("rb") as fh:
                fh.seek(0x8001)
                if fh.read(5) == b"CD001":
                    return "7z"   # ISO 9660
        if path.suffix.lower() == ".dmg":
            return "7z"   # DMGs have their signature at the end; 7-Zip handles them
        if Unpacker._is_tar(path):
            return "tar"
        return None

    @staticmethod
    def _looks_asar(head: bytes) -> bool:
        """asar starts with a Chromium Pickle: uint32 4, uint32 header_size, then a
        pickled string holding JSON that begins with {"files":"""
        return b'{"files":' in head[:64]

    @staticmethod
    def _is_tar(path: Path) -> bool:
        try:
            with path.open("rb") as fh:
                fh.seek(257)
                return fh.read(5) == b"ustar"
        except OSError:
            return False

    # ------------------------------------------------------------------------------------
    # Writing files safely
    # ------------------------------------------------------------------------------------
    def safe_target(self, base: Path, name: str) -> Path | None:
        """Where an entry called `name` goes under `base`, or None if it would escape."""
        name = name.replace("\\", "/")
        p = PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or not p.parts:
            return None
        target = (base / Path(*p.parts)).resolve()
        if not str(target).startswith(str(base.resolve()) + os.sep) and target != base.resolve():
            return None
        return target

    def write_stream(self, target: Path, src, declared: int | None, compressed: int | None,
                     origin: str) -> bool:
        """Copy `src` to `target` with the total/ratio limits applied while copying."""
        if self.limits.files >= self.limits.max_files:
            self.skipped.append({"entry": origin, "reason": f"file limit ({self.limits.max_files}) reached"})
            return False
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with target.open("wb") as fh:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if self.limits.written + written > self.limits.max_total:
                    fh.close()
                    target.unlink(missing_ok=True)
                    self.skipped.append({"entry": origin, "reason": "total size limit reached"})
                    return False
                if compressed and compressed > 0 and written / compressed > self.limits.max_ratio \
                        and written > 64 * 1024 * 1024:
                    fh.close()
                    target.unlink(missing_ok=True)
                    self.skipped.append({"entry": origin, "reason": f"expansion over {self.limits.max_ratio:.0f}x (possible bomb)"})
                    return False
                fh.write(chunk)
        self.limits.written += written
        self.limits.files += 1
        self.written.append(str(target.relative_to(self.out)))
        return True

    # ------------------------------------------------------------------------------------
    # Format handlers. Each extracts one container into `dest` and returns True on success.
    # ------------------------------------------------------------------------------------
    def x_zip(self, path: Path, dest: Path, label: str, data_offset: int = 0) -> bool:
        with path.open("rb") as raw:
            if data_offset:
                raw = io.BytesIO(raw.read()[data_offset:])
            with zipfile.ZipFile(raw) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    # Unix symlinks are stored with mode 0o120000 in the high bits.
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        self.skipped.append({"entry": f"{label}{SEP}/{info.filename}", "reason": "symlink not recreated"})
                        continue
                    target = self.safe_target(dest, info.filename)
                    if target is None:
                        self.skipped.append({"entry": f"{label}{SEP}/{info.filename}", "reason": "path traversal refused"})
                        continue
                    if info.flag_bits & 0x1:
                        self.skipped.append({"entry": f"{label}{SEP}/{info.filename}", "reason": "encrypted entry"})
                        continue
                    with zf.open(info) as src:
                        self.write_stream(target, src, info.file_size, info.compress_size,
                                          f"{label}{SEP}/{info.filename}")
        return True

    def x_crx(self, path: Path, dest: Path, label: str) -> bool:
        """CRX2/CRX3: magic, version, header length(s), then a plain ZIP."""
        with path.open("rb") as fh:
            head = fh.read(16)
        version = struct.unpack("<I", head[4:8])[0]
        if version == 3:
            offset = 12 + struct.unpack("<I", head[8:12])[0]
        else:
            pub, sig = struct.unpack("<II", head[8:16])
            offset = 16 + pub + sig
        return self.x_zip(path, dest, label, data_offset=offset)

    def x_tar(self, path: Path, dest: Path, label: str, fileobj=None) -> bool:
        with tarfile.open(path if fileobj is None else None, fileobj=fileobj, mode="r:*") as tf:
            for member in tf:
                name = f"{label}{SEP}/{member.name}"
                if member.issym() or member.islnk():
                    self.skipped.append({"entry": name, "reason": "link not recreated"})
                    continue
                if not member.isfile():
                    continue   # directories, devices, fifos
                target = self.safe_target(dest, member.name)
                if target is None:
                    self.skipped.append({"entry": name, "reason": "path traversal refused"})
                    continue
                src = tf.extractfile(member)
                if src is not None:
                    self.write_stream(target, src, member.size, None, name)
        return True

    def x_single(self, path: Path, dest: Path, label: str, fmt: str) -> bool:
        """gzip / bzip2 / xz / zstd around one file. If the inside is a tar, open that."""
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}.get(fmt)
        if fmt == "zstd":
            return self.x_zstd(path, dest, label)
        # Peek: is the decompressed stream a tar?
        with opener(path, "rb") as fh:
            head = fh.read(512)
        if len(head) >= 262 and head[257:262] == b"ustar":
            with opener(path, "rb") as fh:
                return self.x_tar(path, dest, label, fileobj=fh)
        inner = path.name
        for ext in (".gz", ".tgz", ".bz2", ".xz", ".lzma", ".z"):
            if inner.lower().endswith(ext):
                inner = inner[: -len(ext)] or "data"
                break
        else:
            inner = inner + ".out"
        with opener(path, "rb") as fh:
            return self.write_stream(dest / inner, fh, None, path.stat().st_size, f"{label}{SEP}/{inner}")

    def x_zstd(self, path: Path, dest: Path, label: str) -> bool:
        try:
            from compression import zstd  # Python 3.14+
            with zstd.open(path, "rb") as fh:
                head = fh.read(512)
            if head[257:262] == b"ustar":
                with zstd.open(path, "rb") as fh:
                    return self.x_tar(path, dest, label, fileobj=fh)
            with zstd.open(path, "rb") as fh:
                return self.write_stream(dest / (path.stem or "data"), fh, None, path.stat().st_size,
                                         f"{label}{SEP}/{path.stem}")
        except ImportError:
            pass
        if not self.tools["zstd"]:
            self.skipped.append({"entry": label, "reason": "zstd: needs Python 3.14+ or the zstd tool"})
            return False
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "data"
            subprocess.run([self.tools["zstd"], "-q", "-d", str(path), "-o", str(out)], check=True)
            if self._is_tar(out):
                return self.x_tar(out, dest, label)
            with out.open("rb") as fh:
                return self.write_stream(dest / (path.stem or "data"), fh, None, path.stat().st_size,
                                         f"{label}{SEP}/{path.stem}")

    def x_ar(self, path: Path, dest: Path, label: str) -> bool:
        """ar archives (.deb, .a). GNU long names (//) and BSD #1/ names handled."""
        with path.open("rb") as fh:
            if fh.read(8) != b"!<arch>\n":
                return False
            long_names = b""
            while True:
                header = fh.read(60)
                if len(header) < 60:
                    break
                name = header[:16].decode("ascii", "replace").strip()
                size = int(header[48:58].decode().strip() or 0)
                data = fh.read(size)
                if size % 2:
                    fh.read(1)   # entries are 2-byte aligned
                if name == "//":
                    long_names = data
                    continue
                if name in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
                    continue   # symbol tables
                if name.startswith("#1/"):          # BSD: name length, name prefixes data
                    n = int(name[3:])
                    name, data = data[:n].decode("utf-8", "replace").rstrip("\0"), data[n:]
                elif name.startswith("/") and name[1:].isdigit():   # GNU long name
                    off = int(name[1:])
                    name = long_names[off:long_names.index(b"/\n", off)].decode("utf-8", "replace")
                name = name.rstrip("/")
                target = self.safe_target(dest, name)
                if target is None:
                    self.skipped.append({"entry": f"{label}{SEP}/{name}", "reason": "path traversal refused"})
                    continue
                self.write_stream(target, io.BytesIO(data), size, size, f"{label}{SEP}/{name}")
        return True

    def x_cpio(self, path: Path, dest: Path, label: str, fileobj=None) -> bool:
        """cpio newc/crc ("070701"/"070702") and portable odc ("070707")."""
        fh = fileobj or path.open("rb")
        try:
            while True:
                magic = fh.read(6)
                if len(magic) < 6:
                    break
                if magic in (b"070701", b"070702"):
                    hdr = fh.read(104)
                    fields = [int(hdr[i:i + 8], 16) for i in range(0, 104, 8)]
                    mode, filesize, namesize = fields[1], fields[6], fields[11]
                    name = fh.read(namesize)[:-1].decode("utf-8", "replace")
                    fh.read((4 - (110 + namesize) % 4) % 4)
                    data = fh.read(filesize)
                    fh.read((4 - filesize % 4) % 4)
                elif magic == b"070707":
                    hdr = fh.read(70)
                    mode = int(hdr[12:18], 8)
                    namesize, filesize = int(hdr[53:59], 8), int(hdr[59:70], 8)
                    name = fh.read(namesize)[:-1].decode("utf-8", "replace")
                    data = fh.read(filesize)
                else:
                    break
                if name == "TRAILER!!!":
                    break
                if (mode & 0o170000) != 0o100000:
                    continue   # not a regular file
                target = self.safe_target(dest, name.lstrip("./") or name)
                if target is None:
                    self.skipped.append({"entry": f"{label}{SEP}/{name}", "reason": "path traversal refused"})
                    continue
                self.write_stream(target, io.BytesIO(data), filesize, filesize, f"{label}{SEP}/{name}")
        finally:
            if fileobj is None:
                fh.close()
        return True

    def x_rpm(self, path: Path, dest: Path, label: str) -> bool:
        if not self.tools["rpm2cpio"]:
            self.skipped.append({"entry": label, "reason": "rpm: needs rpm2cpio (apt install rpm2cpio)"})
            return False
        proc = subprocess.run([self.tools["rpm2cpio"], str(path)], capture_output=True, check=True)
        return self.x_cpio(path, dest, label, fileobj=io.BytesIO(proc.stdout))

    def x_asar(self, path: Path, dest: Path, label: str) -> bool:
        """Electron asar: Pickle(uint32 header_size) + Pickle(string header JSON) + files.

        File offsets in the JSON are relative to the end of the header block. Entries
        marked "unpacked" live next to the asar in app.asar.unpacked/ and aren't in it.
        """
        with path.open("rb") as fh:
            _, header_size = struct.unpack("<II", fh.read(8))
            header_blob = fh.read(header_size)
            json_len = struct.unpack("<I", header_blob[4:8])[0]
            header = json.loads(header_blob[8:8 + json_len])
            base = 8 + header_size

            def walk(node: dict, prefix: str):
                for name, entry in (node.get("files") or {}).items():
                    rel = f"{prefix}/{name}" if prefix else name
                    if "files" in entry:
                        walk(entry, rel)
                    elif entry.get("unpacked"):
                        self.skipped.append({"entry": f"{label}{SEP}/{rel}", "reason": "stored in app.asar.unpacked"})
                    elif "link" in entry:
                        self.skipped.append({"entry": f"{label}{SEP}/{rel}", "reason": "link not recreated"})
                    else:
                        target = self.safe_target(dest, rel)
                        if target is None:
                            self.skipped.append({"entry": f"{label}{SEP}/{rel}", "reason": "path traversal refused"})
                            continue
                        size = int(entry.get("size", 0))
                        fh.seek(base + int(entry.get("offset", 0)))
                        self.write_stream(target, io.BytesIO(fh.read(size)), size, size, f"{label}{SEP}/{rel}")
            walk(header, "")
        return True

    def x_macho_fat(self, path: Path, dest: Path, label: str) -> bool:
        """Split a universal binary into one Mach-O per architecture (arm64, x86_64...)."""
        cpu = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 18: "ppc"}
        with path.open("rb") as fh:
            _, nfat = struct.unpack(">II", fh.read(8))
            archs = [struct.unpack(">IIIII", fh.read(20)) for _ in range(nfat)]
            for cputype, _sub, offset, size, _align in archs:
                name = f"{path.name}.{cpu.get(cputype, hex(cputype))}"
                fh.seek(offset)
                self.write_stream(dest / name, io.BytesIO(fh.read(size)), size, size, f"{label}{SEP}/{name}")
        return True

    def x_squashfs(self, path: Path, dest: Path, label: str, offset: int = 0) -> bool:
        if not self.tools["unsquashfs"]:
            self.skipped.append({"entry": label, "reason": "squashfs/AppImage/snap: needs unsquashfs (apt install squashfs-tools)"})
            return False
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fs"
            cmd = [self.tools["unsquashfs"], "-no-progress", "-quiet", "-no-xattrs", "-d", str(out)]
            if offset:
                cmd += ["-o", str(offset)]
            subprocess.run(cmd + [str(path)], capture_output=True, check=True)
            self._import_tree(out, dest, label)
        return True

    def x_appimage(self, path: Path, dest: Path, label: str) -> bool:
        """Find the squashfs filesystem after the ELF runtime and read it at that offset.
        The AppImage is never executed (no --appimage-extract)."""
        data = path.read_bytes()
        offset = data.find(b"hsqs", 1024)
        if offset < 0:
            self.skipped.append({"entry": label, "reason": "AppImage: no squashfs found (type 1 or unusual build)"})
            return False
        return self.x_squashfs(path, dest, label, offset=offset)

    def x_7z(self, path: Path, dest: Path, label: str) -> bool:
        if not self.tools["7z"]:
            self.skipped.append({"entry": label, "reason": "needs 7-Zip (apt install p7zip-full) for this format"})
            return False
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "x"
            # -snl: store links as links (we then refuse them); -y: no prompts;
            # -p-: never prompt for a password (encrypted archives fail instead of hang).
            proc = subprocess.run([self.tools["7z"], "x", "-y", "-p-", "-snl", f"-o{out}", str(path)],
                                  capture_output=True, text=True)
            if proc.returncode not in (0, 1):   # 1 = warnings (some files skipped)
                self.skipped.append({"entry": label, "reason": f"7z failed: {proc.stderr.strip()[:200]}"})
                return False
            self._import_tree(out, dest, label)
        return True

    def _import_tree(self, src_root: Path, dest: Path, label: str) -> None:
        """Copy an externally extracted tree into dest with the same checks as built-ins."""
        for p in sorted(src_root.rglob("*")):
            rel = p.relative_to(src_root).as_posix()
            if p.is_symlink():
                self.skipped.append({"entry": f"{label}{SEP}/{rel}", "reason": "link not recreated"})
                continue
            if not p.is_file():
                continue
            target = self.safe_target(dest, rel)
            if target is None:
                self.skipped.append({"entry": f"{label}{SEP}/{rel}", "reason": "path traversal refused"})
                continue
            with p.open("rb") as fh:
                size = p.stat().st_size
                self.write_stream(target, fh, size, size, f"{label}{SEP}/{rel}")

    # ------------------------------------------------------------------------------------
    # Recursion
    # ------------------------------------------------------------------------------------
    def unpack_file(self, path: Path, dest_parent: Path, label: str, depth: int) -> None:
        """If `path` is a container, extract it into dest_parent/<name>!/ and recurse."""
        fmt = self.detect(path)
        if fmt is None:
            return
        if depth >= self.limits.max_depth:
            self.skipped.append({"entry": label, "reason": f"nesting deeper than {self.limits.max_depth}"})
            return
        dest = dest_parent / f"{path.name}{SEP}"
        handler = {
            "zip": self.x_zip, "crx": self.x_crx, "tar": self.x_tar, "ar": self.x_ar,
            "cpio": self.x_cpio, "rpm": self.x_rpm, "asar": self.x_asar,
            "macho-fat": self.x_macho_fat, "squashfs": self.x_squashfs,
            "appimage": self.x_appimage, "7z": self.x_7z,
        }.get(fmt)
        try:
            if handler:
                ok = handler(path, dest, label)
            else:
                ok = self.x_single(path, dest, label, fmt)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile, tarfile.TarError,
                lzma.LZMAError, subprocess.CalledProcessError, struct.error, KeyError,
                json.JSONDecodeError) as err:
            self.skipped.append({"entry": label, "reason": f"{fmt}: could not open ({type(err).__name__}: {err})"[:300]})
            shutil.rmtree(dest, ignore_errors=True)
            return
        if not ok:
            return
        self.opened.append({"container": label, "format": fmt, "bytes": path.stat().st_size,
                            "sha256": sha256(path)})
        # Recurse into what we just wrote: a .deb holds data.tar.xz, an APK holds JARs...
        for child in sorted(p for p in dest.rglob("*") if p.is_file()):
            rel = child.relative_to(dest).as_posix()
            self.unpack_file(child, child.parent, f"{label}{SEP}/{rel}", depth + 1)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("inputs", nargs="+", help="files or folders to unpack")
    ap.add_argument("--out", required=True, help="output folder (created; must be empty or new)")
    ap.add_argument("--max-total", type=float, default=4, help="GiB to write in total (default 4)")
    ap.add_argument("--max-files", type=int, default=200_000, help="files to write in total (default 200000)")
    ap.add_argument("--max-ratio", type=float, default=200, help="per-entry expansion ratio limit (default 200)")
    ap.add_argument("--max-depth", type=int, default=8, help="archive nesting depth (default 8)")
    ap.add_argument("--quiet", action="store_true", help="only print the one-line summary")
    args = ap.parse_args()

    out = Path(args.out).resolve()   # absolute: entries are checked against it after resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty; pick a new folder so old results don't mix in")
    out.mkdir(parents=True, exist_ok=True)
    u = Unpacker(out, Limits(int(args.max_total * (1 << 30)), args.max_files, args.max_ratio, args.max_depth))

    for item in args.inputs:
        src = Path(item)
        files = [src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file() and not p.is_symlink())
        for f in files:
            rel = f.name if src.is_file() else f.relative_to(src).as_posix()
            # Copy the input itself in too, so the output folder is complete on its own
            # (hashes, YARA and string matching run on the outer file as well).
            target = u.safe_target(out, rel)
            if target is None:
                continue
            with f.open("rb") as fh:
                u.write_stream(target, fh, None, None, rel)
            u.unpack_file(target, target.parent, rel, 0)

    manifest = {"opened": u.opened, "skipped": u.skipped, "files_written": len(u.written),
                "bytes_written": u.limits.written, "external_tools": {k: bool(v) for k, v in u.tools.items()}}
    (out / "unpack-manifest.json").write_text(json.dumps(manifest, indent=2))
    if not args.quiet:
        for o in u.opened:
            print(f"  opened  {o['format']:10} {o['container']}")
        for s in u.skipped:
            print(f"  skipped {s['entry']}: {s['reason']}")
    print(f"{len(u.opened)} containers opened, {len(u.written)} files, "
          f"{u.limits.written / (1 << 20):.1f} MiB, {len(u.skipped)} skipped -> {out}")


if __name__ == "__main__":
    main()
