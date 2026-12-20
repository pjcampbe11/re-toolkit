"""patchdiff_signature.py: ranking fix sites from a ghidriff diff, and the YARA signature.

The diff JSONs here are in ghidriff's real shape (pdiff['functions'] = {added, deleted,
modified}; each modified entry has old/new enhanced-symbol dicts, a unified `diff`, and
diff_type). A real end-to-end ghidriff run (needs Ghidra) is in docs/patch-diffing.md's
"What was tested".
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIG = ROOT / "scripts" / "patchdiff_signature.py"


def esym(name, addr, **kw):
    return {"name": name, "fullname": name, "address": addr, "length": kw.get("length", 500),
            "paramcount": kw.get("paramcount", 3), "calling": kw.get("calling", []),
            "called": kw.get("called", []), "code": kw.get("code", ""), "strings": kw.get("strings", [])}


def write_diff(tmp, modified, added=None, deleted=None):
    doc = {"old_meta": {"Program Name": "libx.so.old"}, "new_meta": {"Program Name": "libx.so.new"},
           "functions": {"added": added or [], "deleted": deleted or [], "modified": modified}}
    p = tmp / "diff.json"
    p.write_text(json.dumps(doc))
    return p


def run(diff, tmp, fmt="ghidriff"):
    r = subprocess.run([sys.executable, str(SIG), str(diff), "--old", str(tmp / "a"), "--new", str(tmp / "b"),
                        "--out", str(tmp), "--format", fmt], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return (tmp / "patchdiff.md").read_text(), (tmp / "signature.yar").read_text()


def test_ranks_the_real_fix_above_cosmetic_churn(tmp_path):
    fix = {"diff_type": ["code"], "ratio": 0.8,
           "diff": "@@\n   n = end - start;\n+  if (n > INT_MAX - len) return XML_ERROR_NO_MEMORY;\n"
                   "   memcpy(buf, start, n);\n-  strcpy(dst, tmp);\n+  strlcpy(dst, tmp, cap);\n",
           "old": esym("doProlog", "0x1000", paramcount=11, calling=["XML_Parse"]),
           "new": esym("doProlog", "0x1000", paramcount=12, strings=["XML_ERROR_NO_MEMORY"])}
    cosmetic = {"diff_type": ["code"], "ratio": 0.99, "diff": "@@\n-  i = i + 1;\n+  i += 1;\n",
                "old": esym("tidy", "0x9000"), "new": esym("tidy", "0x9000")}
    md, yar = run(write_diff(tmp_path, [cosmetic, fix], added=[esym("new_guard", "0x5000", length=80)]), tmp_path)
    # The fix function appears before the cosmetic one in the shortlist.
    assert md.index("doProlog") < md.index("tidy")
    assert "new length/size comparison" in md or "integer-overflow guard" in md
    assert "removed unsafe call" in md and "extra parameter" in md
    assert "new_guard" in md                                  # added functions listed
    # The signature targets the patched function and uses its new string.
    assert "Patched_doProlog" in yar and "XML_ERROR_NO_MEMORY" in yar


def test_signature_compiles_with_yara(tmp_path):
    if not shutil.which("yara"):
        import pytest
        pytest.skip("yara not installed")
    fix = {"diff_type": ["code"], "ratio": 0.7,
           "diff": "@@\n+  if (len > 0x41414141) return -1;\n",
           "old": esym("f", "0x10", calling=[]), "new": esym("f", "0x10", strings=["patched marker string"])}
    _, yar = run(write_diff(tmp_path, [fix]), tmp_path)
    (tmp_path / "sig.yar").write_text(yar)
    r = subprocess.run(["yara", str(tmp_path / "sig.yar"), "/bin/ls"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_signature_uses_diff_wide_strings_for_unnamed_fix(tmp_path):
    # An auto-named fix function (FUN_...) with no strings of its own, but the patch added
    # strings elsewhere: the signature should use those, not emit byte garbage.
    fix = {"diff_type": ["code"], "ratio": 0.3,
           "diff": "@@\n+  if (n > 0x3d0) return -1;\n",
           "old": esym("FUN_0010ccc0", "0x10ccc0", calling=["FUN_1"]),
           "new": esym("FUN_0010d7c0", "0x10d7c0", strings=[])}
    doc = {"old_meta": {"Program Name": "libx"}, "new_meta": {"Program Name": "libx"},
           "strings": {"added": ["XML_ERROR_AMPLIFICATION_LIMIT_BREACH", "reparseDeferralEnabled"], "deleted": []},
           "functions": {"added": [], "deleted": [], "modified": [fix]}}
    (tmp_path / "d.json").write_text(json.dumps(doc))
    import subprocess as sp
    sp.run([sys.executable, str(SIG), str(tmp_path / "d.json"), "--old", str(tmp_path/"a"),
            "--new", str(tmp_path/"b"), "--out", str(tmp_path)], check=True, capture_output=True)
    yar = (tmp_path / "signature.yar").read_text()
    assert "XML_ERROR_AMPLIFICATION_LIMIT_BREACH" in yar
    assert "{ 10 0 }" not in yar and "uneven" not in yar       # no malformed byte patterns
    if shutil.which("yara"):
        r = sp.run(["yara", str(tmp_path / "signature.yar"), "/bin/ls"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_no_code_changes(tmp_path):
    only_names = {"diff_type": ["name"], "diff": "", "old": esym("a", "0x1"), "new": esym("b", "0x1")}
    md, yar = run(write_diff(tmp_path, [only_names]), tmp_path)
    assert "No code-level function changes" in md
    assert "No code-level changes" in yar
