#!/usr/bin/env python3
"""
demos/record_dashboard.py - record docs/demos/dashboard.gif in a real browser.

Starts the dashboard on the demo workspace, opens it in headless Chrome, fills in a
capture and an app, presses "Full trace", and captures the page while the run streams
and finishes, then clicks through the result tabs. Real run, real output.

Needs: playwright (pip install playwright), Google Chrome or Chromium, Pillow,
gifsicle. Run bash demos/prepare.sh first.
Usage: python3 demos/record_dashboard.py [docs/demos/dashboard.gif]
       python3 demos/record_dashboard.py --web [docs/demos/dashboard-web.gif]
         the browser-case flow: Browser cases list -> load a case -> Web trace -> tabs.
         Uses the committed tests/fixtures/web-case (local test traffic), copied to
         /tmp/re-toolkit-demo-web/cases/shop-visit.
"""
import io
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parent.parent
WEB = "--web" in sys.argv
ARGS = [a for a in sys.argv[1:] if a != "--web"]
DEMO = Path("/tmp/re-toolkit-demo-web" if WEB else "/tmp/re-toolkit-demo")
OUT = Path(ARGS[0] if ARGS else REPO / "docs" / "demos" / ("dashboard-web.gif" if WEB else "dashboard.gif"))
TOKEN = "demo-token"
W, H = 1360, 860


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def record_full(page, shot):
    """Capture + app -> Full trace -> result tabs."""
    shot(page, 1500)
    page.fill("#capture", str(DEMO / "cases" / "capture.pcapng"))
    shot(page, 600)
    page.fill("#apps", "\n".join([str(DEMO / "cases" / "demo-app"), str(DEMO / "cases" / "linux")]))
    shot(page, 900)
    page.hover(".pb[data-id='full-trace']")
    shot(page, 700)
    page.click(".pb[data-id='full-trace']")
    end = time.time() + 120
    while time.time() < end:
        shot(page, 450)
        if page.locator(".status.done, .status.failed").count():
            break
        time.sleep(0.25)
    page.wait_for_selector(".tab", timeout=10000)
    time.sleep(0.8)
    shot(page, 3000)                       # the report
    for label, hold in (("Requests", 2500), ("YARA", 2500), ("Hunt rule", 2000), ("Report", 2500)):
        page.locator(".tab", has_text=label).first.click()
        time.sleep(0.5)
        shot(page, hold)


def record_web(page, shot):
    """Browser cases list -> load the case -> Web trace -> its tabs."""
    page.wait_for_selector(".case")
    shot(page, 2200)
    page.hover(".case")
    shot(page, 900)
    page.click(".case")
    time.sleep(0.4)
    shot(page, 2200)                     # hint shown, Web playbooks highlighted
    page.hover(".pb[data-id='web-trace']")
    shot(page, 800)
    page.click(".pb[data-id='web-trace']")
    end = time.time() + 120
    while time.time() < end:
        shot(page, 450)
        if page.locator(".status.done, .status.failed").count():
            break
        time.sleep(0.25)
    page.wait_for_selector(".tab", timeout=10000)
    time.sleep(1.0)
    shot(page, 3000)
    for label, hold in (("Code matches", 3000), ("Site code", 2500), ("Browser's own", 2500), ("Report", 2500)):
        page.locator(".tab", has_text=label).first.click()
        time.sleep(0.5)
        shot(page, hold)


def main():
    port = free_port()
    if WEB:
        shutil.rmtree(DEMO, ignore_errors=True)
        shutil.copytree(REPO / "tests" / "fixtures" / "web-case", DEMO / "cases" / "shop-visit")
    runs = DEMO / "dash-runs"
    shutil.rmtree(runs, ignore_errors=True)
    server = subprocess.Popen([sys.executable, str(REPO / "dashboard" / "server.py"), "--port", str(port),
                               "--token", TOKEN, "--root", str(DEMO), "--runs", str(runs)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    frames = []   # (image, ms)

    def shot(page, ms):
        img = Image.open(io.BytesIO(page.screenshot(timeout=20000))).convert("RGB")
        if frames and frames[-1][0].tobytes() == img.tobytes():
            frames[-1] = (frames[-1][0], frames[-1][1] + ms)
        else:
            frames.append((img, ms))

    try:
        time.sleep(1.2)
        with sync_playwright() as p:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            browser = p.chromium.launch(executable_path=chrome, args=["--no-sandbox", "--disable-gpu"])
            page = browser.new_page(viewport={"width": W, "height": H})
            page.goto(f"http://127.0.0.1:{port}/?token={TOKEN}")
            page.wait_for_selector(".pb")
            page.evaluate("localStorage.clear()")
            (record_web if WEB else record_full)(page, shot)
            browser.close()
    finally:
        server.terminate()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    scaled = [f.resize((W * 3 // 4, H * 3 // 4), Image.LANCZOS) for f, _ in frames]
    pal = [s.convert("P", palette=Image.ADAPTIVE, colors=128) for s in scaled]
    pal[0].save(OUT, save_all=True, append_images=pal[1:], duration=[max(60, d) for _, d in frames],
                loop=0, disposal=1)
    if shutil.which("gifsicle"):
        subprocess.run(["gifsicle", "-O3", "--colors", "128", "--batch", str(OUT)], check=True)
    print(f"{OUT}: {len(frames)} frames, {OUT.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
