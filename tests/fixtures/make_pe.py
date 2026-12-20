#!/usr/bin/env python3
"""Write tests/fixtures/pe/: a tiny PE (demo.dll, CodeView record naming demo.pdb) and the
matching PDB already in a one-tier symbol store (symbols/demo.pdb/<GUID><age>/demo.pdb),
so the dashboard's Windows-symbols playbook is tested without touching the network."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from pe_builder import GUID, build_pdb, build_pe  # noqa: E402

out = HERE / "pe"
key = GUID.hex.upper() + "1"
(out / "symbols" / "demo.pdb" / key).mkdir(parents=True, exist_ok=True)
(out / "demo.dll").write_bytes(build_pe(r"C:\build\demo\demo.pdb"))
(out / "symbols" / "demo.pdb" / key / "demo.pdb").write_bytes(build_pdb(age=2, dbi_age=1))
print(f"wrote {out}")
