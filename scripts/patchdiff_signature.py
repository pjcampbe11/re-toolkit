#!/usr/bin/env python3
"""patchdiff_signature.py - turn a ghidriff/BinDiff diff into a root-cause shortlist.

A security patch usually changes a handful of functions, and the fix is often a new
bounds or length check, a new comparison, a size clamp, or a replaced unsafe call. This
reads the machine diff and does the triage a researcher does by hand first:

  * ranks the modified functions by how much the fix is likely to live in them, using
    signals from the decompiled-code diff: added length/size/bounds checks, new
    comparisons against lengths, added calls to safer APIs, removed unsafe ones, and how
    small and surgical the change is (a 3-line change in one function is the classic
    one-fix patch; a wholesale rewrite is noise)
  * writes patchdiff.md: the shortlist, each with the added/removed lines that matter and
    the functions that call it (the reachability a PoC needs)
  * writes signature.yar: a YARA rule that recognises the PATCHED build of the top
    function (its distinctive new strings/constants), to tell patched from unpatched
    hosts at scale - the defensive use of the same diff

Input is ghidriff's *_diff.json (default) or a BinDiff export (--format bindiff). The
tool never writes a PoC or exploit; it points at the changed code and the strings that
identify it.

Usage:
  python3 scripts/patchdiff_signature.py OUT/ghidriff/old_new_diff.json --old OLD --new NEW --out OUT
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Signals in the +/- lines of a decompiled-code diff. Each (regex, weight, why).
# Positive weight on an ADDED line (a check the patch introduces) or a REMOVED unsafe
# call is what marks a likely fix site.
ADDED_SIGNALS = [
    (re.compile(r"\b(len|length|size|count|num|n|cb|cch|bound|limit|max|min)\w*\s*(<|<=|>|>=|==|!=)", re.I), 3, "new length/size comparison"),
    (re.compile(r"\b(if|while)\b.*\b(0x[0-9a-f]+|\d+)\b"), 1, "new constant-bounded branch"),
    (re.compile(r"\b(overflow|underflow|oob|out[_ ]?of[_ ]?bound|sanitiz|validat|verify|check)\w*", re.I), 3, "added validation"),
    (re.compile(r"\b(_s\b|strncpy|strncat|snprintf|memcpy_s|memmove_s|strcpy_s|strlcpy|strlcat|RtlULongAdd|RtlSizeTMult)\b"), 3, "added bounds-checked API"),
    (re.compile(r"\b(return|goto)\b.*\b(error|fail|einval|status|-1|0)\b", re.I), 1, "added early-out on bad input"),
    (re.compile(r"\b(IntSafe|SIZE_MAX|ULONG_MAX|INT_MAX|UINT_MAX|integer overflow)\b", re.I), 2, "added integer-overflow guard"),
]
REMOVED_SIGNALS = [
    (re.compile(r"\b(strcpy|strcat|sprintf|gets|memcpy|alloca|lstrcpy|wcscpy|wcscat)\b"), 2, "removed unsafe call"),
]


def diff_lines(text: str) -> tuple[list[str], list[str]]:
    added, removed = [], []
    for line in (text or "").splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
    return added, removed


def score_change(diff: str, old: dict, new: dict) -> tuple[float, list[str]]:
    """Heuristic score and the reasons, for one modified function."""
    added, removed = diff_lines(diff)
    reasons, score = [], 0.0
    for text, signals, tag in ((added, ADDED_SIGNALS, "+"), (removed, REMOVED_SIGNALS, "-")):
        for line in text:
            for rx, weight, why in signals:
                if rx.search(line):
                    score += weight
                    if len(reasons) < 12:
                        reasons.append(f"[{tag}] {why}: {line.strip()[:90]}")
    # Surgical changes score higher: a small net line delta over a non-trivial function.
    net = abs(len(added) - len(removed))
    if old.get("length") and 0 < net <= 10:
        score += 3
        reasons.append(f"small, targeted change ({len(added)} added / {len(removed)} removed lines)")
    elif net > 80:
        score -= 2                       # a rewrite or recompile-wide change: usually not the fix
    # A new parameter often accompanies a fix that threads a length through.
    if new.get("paramcount", 0) > old.get("paramcount", 0):
        score += 2
        reasons.append("the patched function takes an extra parameter (often a length/size)")
    return score, reasons


def _string_text(item) -> str:
    """Recover a string's text from ghidriff's entry. Plain strings pass through. Ghidra
    labels it strings as s_<text>_<hexaddr> (spaces/punct become underscores), so only a
    label whose recovered text is a clean token (letters, digits, _) is byte-exact enough
    to put in a YARA rule; anything with lost punctuation is dropped."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        if item.get("value"):
            return item["value"]
        name = item.get("name") or ""
        m = re.match(r"^s_(.+?)_[0-9a-fA-F]{6,}$", name)
        if m and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{5,}", m.group(1)):
            return m.group(1)
    return ""


def load_ghidriff(doc: dict) -> dict:
    funcs = doc.get("functions", {})
    # ghidriff's top-level strings diff: real strings added in the patched binary.
    sd = doc.get("strings", {})
    added_strings = [_string_text(x) for x in (sd.get("added", []) if isinstance(sd, dict) else [])]
    added_strings = [x for x in added_strings if x]
    return {"added": funcs.get("added", []), "deleted": funcs.get("deleted", []),
            "modified": funcs.get("modified", []), "added_strings": added_strings,
            "old_name": doc.get("old_meta", {}).get("Program Name", "old"),
            "new_name": doc.get("new_meta", {}).get("Program Name", "new")}


def load_bindiff(doc: dict) -> dict:
    """A thin adapter for a BinDiff export reduced to the same shape by bindiff_run.sh."""
    mod = []
    for m in doc.get("modified", doc.get("functions", {}).get("modified", [])):
        mod.append({"old": {"name": m.get("name"), "address": m.get("address_primary"), "length": m.get("length", 0),
                            "calling": m.get("callers", []), "paramcount": 0},
                    "new": {"name": m.get("name2", m.get("name")), "address": m.get("address_secondary"), "paramcount": 0,
                            "code": m.get("code_new", ""), "strings": m.get("strings_new", [])},
                    "diff": m.get("diff", ""), "diff_type": ["code"], "ratio": m.get("similarity", 0)})
    return {"added": doc.get("added", []), "deleted": doc.get("deleted", []), "modified": mod,
            "added_strings": doc.get("added_strings", []),
            "old_name": doc.get("old", "old"), "new_name": doc.get("new", "new")}


def yara_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def signature_rule(func: dict, old: dict, new: dict, meta: dict, added_strings: list, absent=None) -> str:
    """A YARA rule that recognises the PATCHED build. Reliable content only: strings the
    patch added - first any new strings in the changed function, then the diff-wide new
    strings. Decompiled C constants are NOT byte patterns, so they are never emitted as
    bytes. If no new strings exist and the function has a real (non-auto) name, the rule
    matches that symbol name; otherwise it explains that this patch adds no string marker."""
    raw_name = func.get("name") or "patched_func"
    name = re.sub(r"\W", "_", raw_name)[:60] or "patched_func"
    is_auto = bool(re.match(r"^(FUN|SUB|LAB|DAT|UNK|thunk_FUN)_[0-9a-fA-F]+$", raw_name))

    def usable(strings):
        seen, out = set(), []
        for s in strings or []:
            if isinstance(s, str) and 6 <= len(s) <= 120 and s.isprintable() and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    # Keep only strings that are genuinely NOT in the old binary, so a match really does
    # mean "patched" (ghidriff's "added" can include relabeled strings present in both).
    def discriminating(cands):
        return [c for c in cands if absent is None or absent(c)]
    strings = discriminating(usable(new.get("strings"))) or discriminating(usable(added_strings))
    lines = [f"rule Patched_{name}", "{", "    meta:",
             f'        description = "Recognizes the patched build: new strings from {yara_escape(raw_name)}"'
             if func.get("strings") else
             f'        description = "Recognizes the patched build of {yara_escape(str(meta.get("new_name")))} (strings added by the patch)"',
             f'        old_build = "{yara_escape(str(meta.get("old_name")))}"',
             f'        new_build = "{yara_escape(str(meta.get("new_name")))}"',
             '        note = "A match means the patched strings are present; absence suggests an unpatched build. Confirm before acting."',
             "    strings:"]
    used = []
    for i, st in enumerate(strings[:8]):
        lines.append(f'        $s{i} = "{yara_escape(st)}" ascii wide')
        used.append(f"$s{i}")
    if not used:
        if not is_auto:
            lines.append(f'        $name = "{yara_escape(raw_name)}" ascii')
            used = ["$name"]
        else:
            # No new strings and no real symbol name: a reliable signature needs the
            # function's opcode bytes (open it in Ghidra). Emit a non-matching placeholder.
            return ("// This patch added no string marker and the fix function is unnamed "
                    f"({yara_escape(raw_name)}).\n// Build a code-byte signature from it in Ghidra, "
                    "or use the ghidriff report directly.\n")
    lines += ["    condition:", f"        {' or '.join(used)}", "}"]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="root-cause shortlist and signature from a binary diff")
    ap.add_argument("diff_json", type=Path)
    ap.add_argument("--old", type=Path, required=True)
    ap.add_argument("--new", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--format", choices=["ghidriff", "bindiff"], default="ghidriff")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if not args.diff_json or not args.diff_json.exists():
        print(f"diff JSON not found: {args.diff_json}", file=sys.stderr)
        return 2
    doc = json.loads(args.diff_json.read_text())
    data = load_bindiff(doc) if args.format == "bindiff" else load_ghidriff(doc)
    meta = {"old_name": data["old_name"], "new_name": data["new_name"]}

    ranked = []
    for m in data["modified"]:
        old, new = m.get("old", {}) or {}, m.get("new", {}) or {}
        if "code" not in "".join(m.get("diff_type", [])) and not m.get("diff"):
            continue                     # name/offset-only churn, not a code change
        score, reasons = score_change(m.get("diff", ""), old, new)
        ranked.append((score, m, old, new, reasons))
    ranked.sort(key=lambda r: -r[0])

    md = [f"# Patch diff: {data['old_name']} -> {data['new_name']}", "",
          f"old: `{args.old}`  ", f"new: `{args.new}`", "",
          f"{len(data['added'])} function(s) added, {len(data['deleted'])} removed, "
          f"{len(data['modified'])} modified. Shortlist below, ranked by how much the change looks like a fix.",
          "", "## Likely fix sites", ""]
    if not ranked:
        md.append("No code-level function changes were found (the diff may be name/offset churn only).")
    for score, m, old, new, reasons in ranked[: args.top]:
        name = old.get("name") or new.get("name") or "?"
        md.append(f"### {name}  (score {score:.0f}, similarity {m.get('ratio', '?')})")
        md.append(f"- old `{old.get('address')}` -> new `{new.get('address')}`; "
                  f"{old.get('length', '?')} bytes; called by: "
                  f"{', '.join((old.get('calling') or [])[:6]) or 'nothing found'}")
        for r in reasons:
            md.append(f"- {r}")
        diff = (m.get("diff") or "").strip()
        if diff:
            snippet = "\n".join(diff.splitlines()[:40])
            md.append("\n```diff\n" + snippet + "\n```")
        md.append("")
    if data["added"]:
        md.append("## New functions (added by the patch)")
        md.append("")
        for f in data["added"][:20]:
            md.append(f"- `{f.get('name')}` at `{f.get('address')}` ({f.get('length', '?')} bytes)")
        md.append("")
    md.append("## What next")
    md.append("")
    md.append("Open the top function in Ghidra (through REA) and read it with its callers to reconstruct "
              "the condition the patch now guards. `signature.yar` tells a patched build from a vulnerable "
              "one. Research only what you're authorised to.")
    (args.out / "patchdiff.md").write_text("\n".join(md) + "\n")

    old_bytes = b""
    try:
        old_bytes = args.old.read_bytes()
    except OSError:
        pass

    def absent_from_old(text: str) -> bool:
        if not old_bytes:
            return True
        return text.encode("utf-8", "ignore") not in old_bytes and text.encode("utf-16le", "ignore") not in old_bytes

    if ranked:
        _, top_m, top_old, top_new, _ = ranked[0]
        rule = signature_rule({**top_new, "name": top_old.get("name") or top_new.get("name")}, top_old, top_new,
                              {**meta, "diff": top_m.get("diff", "")}, data.get("added_strings", []), absent_from_old)
    else:
        rule = "// No code-level changes to build a signature from.\n"
    (args.out / "signature.yar").write_text("/* Generated by RE Toolkit patchdiff_signature.py. Review before use. */\n" + rule + "\n")

    print(f"  {len(ranked)} code change(s); top: "
          f"{ranked[0][2].get('name') or ranked[0][3].get('name') if ranked else 'none'}")
    print(f"  {args.out / 'patchdiff.md'}  ,  {args.out / 'signature.yar'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
