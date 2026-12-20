"""Byte-exact builders for a minimal PE image (with a CodeView RSDS record) and a minimal
MSF 7.0 PDB, following the published layouts (PE/COFF spec; llvm.org/docs/PDB/). Used by
test_fetch_pdb.py and tests/fixtures/make_pe.py."""
from __future__ import annotations

import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import fetch_pdb  # noqa: E402

GUID = uuid.UUID("3844dbb9-2017-4967-be5a-00d4b5a5e6a1")


def build_pe(pdb_path: str, guid: uuid.UUID = GUID, age: int = 1, pe32plus: bool = True) -> bytes:
    """A minimal PE image with one section holding a debug directory + RSDS record."""
    rec = b"RSDS" + guid.bytes_le + struct.pack("<I", age) + pdb_path.encode() + b"\x00"
    opt_size = 240 if pe32plus else 224
    dd_off = 112 if pe32plus else 96
    img = bytearray(0x400)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", img, 0x44, 0x8664 if pe32plus else 0x14C, 1, 0, 0, 0, opt_size, 0x22)
    opt = 0x58
    struct.pack_into("<H", img, opt, 0x20B if pe32plus else 0x10B)
    struct.pack_into("<I", img, opt + dd_off - 4, 16)                      # NumberOfRvaAndSizes
    struct.pack_into("<II", img, opt + dd_off + 6 * 8, 0x1000, 28)        # debug directory
    sec = opt + opt_size
    img[sec:sec + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", img, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<IIHHIIII", img, 0x200, 0, 0, 0, 0, 2, len(rec), 0x101C, 0x21C)
    img[0x21C:0x21C + len(rec)] = rec
    return bytes(img)


def build_pdb(guid: uuid.UUID = GUID, age: int = 1, dbi_age: int | None = None) -> bytes:
    """A minimal MSF 7.0 PDB: superblock, block map, directory, PDB info stream (1),
    an empty TPI stream (2) and, if dbi_age is given, a DBI stream header (3)."""
    bs = 512
    blocks = [bytearray(bs) for _ in range(7)]
    info = struct.pack("<III", 20000404, 0x5E9A3C1D, age) + guid.bytes_le
    if dbi_age is None:
        directory = struct.pack("<I", 2) + struct.pack("<II", 0, len(info)) + struct.pack("<I", 5)
    else:
        dbi = struct.pack("<iII", -1, 19990903, dbi_age)
        directory = (struct.pack("<I", 4) + struct.pack("<IIII", 0, len(info), 0, len(dbi))
                     + struct.pack("<II", 5, 6))
        blocks[6][: len(dbi)] = dbi
    blocks[0][: len(fetch_pdb.MSF7_MAGIC)] = fetch_pdb.MSF7_MAGIC
    struct.pack_into("<IIIIII", blocks[0], 32, bs, 1, 7, len(directory), 0, 3)
    struct.pack_into("<I", blocks[3], 0, 4)              # directory lives in block 4
    blocks[4][: len(directory)] = directory
    blocks[5][: len(info)] = info
    return b"".join(blocks)




def build_pe_with_pdata(functions=((0x1000, 0x1040), (0x1040, 0x10A0))) -> bytes:
    """A minimal x64 PE with a .text section (RVA 0x1000, file offset 0x400) and a .pdata
    section (RVA 0x2000, file offset 0x600) holding one RUNTIME_FUNCTION per function, wired
    up as data directory 3 (exception). File offset = RVA - 0x1000 + 0x400 inside .text."""
    img = bytearray(0x800)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", img, 0x44, 0x8664, 2, 0, 0, 0, 240, 0x22)
    opt = 0x58
    struct.pack_into("<H", img, opt, 0x20B)                                 # PE32+
    struct.pack_into("<I", img, opt + 112 - 4, 16)                          # NumberOfRvaAndSizes
    struct.pack_into("<II", img, opt + 112 + 3 * 8, 0x2000, 12 * len(functions))   # exception dir
    sec = opt + 240
    img[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", img, sec + 8, 0x200, 0x1000, 0x200, 0x400)    # vsize, rva, rawsize, rawptr
    img[sec + 40:sec + 48] = b".pdata\x00\x00"
    struct.pack_into("<IIII", img, sec + 48, 0x200, 0x2000, 0x200, 0x600)
    for i, (begin, end) in enumerate(functions):
        struct.pack_into("<III", img, 0x600 + i * 12, begin, end, 0x3000)
    return bytes(img)
