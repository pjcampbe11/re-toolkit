"""The dashboard page itself: the JavaScript parses, and in a real browser every
playbook button renders and a run shows its results tab."""
import shutil
import subprocess
import time

import pytest

from conftest import REPO
from test_dashboard import TOKEN, free_port, start_server, call, wait, DEFAULT_INPUTS


def test_javascript_parses():
    node = shutil.which("node")
    if not node:
        pytest.fail("node is required (REA needs it anyway)")
    subprocess.run([node, "--check", str(REPO / "dashboard" / "static" / "app.js")], check=True)


def test_page_renders_and_runs_in_a_browser(tmp_path):
    playwright = pytest.importorskip("playwright.sync_api", reason="pip install playwright for the browser test")
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        pytest.skip("no Chrome/Chromium for the browser test")
    proc, base = start_server(tmp_path, {})
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(executable_path=chrome, args=["--no-sandbox", "--disable-gpu"])
            page = browser.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"{base}/?token={TOKEN}")
            page.wait_for_selector(".pb")
            _, books = call(base, "/api/playbooks")
            assert page.locator(".pb").count() == len(books)
            assert "token" not in page.url                       # removed from the address bar
            page.fill("#capture", str(REPO / "tests/fixtures/demo_tls_dsb.pcapng"))
            page.fill("#apps", str(REPO / "tests/fixtures/demo-app"))
            page.click(".pb[data-id='find-the-code']")
            page.wait_for_selector(".status.done", timeout=120000)
            page.wait_for_selector(".tab", timeout=10000)
            assert "Report" in page.locator("#tabs").inner_text()
            assert "RE Toolkit trace report" in page.locator("#result").inner_text()
            assert not errors, errors
            browser.close()
    finally:
        proc.terminate()
