#!/usr/bin/env python3
"""
check_docs.py - make sure every link in the repo's markdown works on GitHub.

Checks (images too: ![..](docs/demos/x.gif) must exist):
  1. Relative links (docs/x.md, scripts/trace.sh) point at files that exist.
  2. Anchor links (#some-heading, or other.md#some-heading) match a real heading,
     using the same slug rules GitHub uses:
        - lower-case
        - drop every character that isn't a letter, digit, space, hyphen or underscore
        - spaces become hyphens (repeated hyphens are kept, GitHub doesn't collapse them)
        - a repeated heading gets -1, -2 ... appended

Run:  python3 scripts/check_docs.py      Exit 0 = all good.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def github_slug(text: str) -> str:
    # Inline code ticks and markdown emphasis don't survive into the slug.
    text = text.strip().lower().replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text)       # \w keeps letters, digits, underscore
    return text.replace(" ", "-")


def anchors_for(md: Path) -> set:
    seen = {}
    out = set()
    in_code = False
    for line in md.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_code = not in_code          # headings inside code blocks don't count
            continue
        m = None if in_code else re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            slug = github_slug(m.group(2))
            n = seen.get(slug, 0)
            out.add(slug if n == 0 else f"{slug}-{n}")
            seen[slug] = n + 1
    return out


problems = 0
checked = 0
SKIP = {"node_modules", ".git", "runs", ".pytest_cache"}
for md in sorted(p for p in ROOT.rglob("*.md") if not SKIP & set(p.relative_to(ROOT).parts)):
    text = md.read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        checked += 1
        path, _, anchor = target.partition("#")
        dest = (md.parent / path).resolve() if path else md
        if not dest.exists():
            problems += 1
            print(f"BROKEN FILE   {md.relative_to(ROOT)} -> {target}")
            continue
        if anchor and dest.suffix == ".md" and anchor not in anchors_for(dest):
            problems += 1
            print(f"BROKEN ANCHOR {md.relative_to(ROOT)} -> {target}")

print(f"{checked} links checked, {problems} problems")
sys.exit(1 if problems else 0)
