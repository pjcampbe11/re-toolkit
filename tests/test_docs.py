"""Docs: every relative link and anchor works, diagrams fit their boxes."""
from conftest import script


def test_markdown_links_and_anchors():
    out = script("check_docs.py").stdout
    assert out.strip().endswith(", 0 problems"), out


def test_diagrams_regenerate_without_layout_warnings(tmp_path):
    # --check exits 1 if any label overflows its box
    script("build_diagrams.py", "--check")
