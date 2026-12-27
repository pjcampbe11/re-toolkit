#!/usr/bin/env python3
"""
build_diagrams.py - generate the SVG diagrams in docs/images/.

Generated, not hand-drawn, so they stay consistent and can be regenerated when the
toolkit changes. Every text line is checked against the width of its box (assuming a
wide font, DejaVu Sans), so labels never spill over a border on GitHub.

Diagrams:
  pipeline.svg      the whole flow: capture -> what left -> which code -> confirmed
  tls-hook.svg      where ecapture reads the data vs. where a proxy sits (why pinning
                    doesn't stop it)
  attribution.svg   from a request to a code location: the source path and the binary path

Run:  python3 scripts/build_diagrams.py         (writes docs/images/, prints warnings)
      python3 scripts/build_diagrams.py --check  (exit 1 if any label overflows)
No third-party packages.
"""
import sys
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
FONT = "Segoe UI, Helvetica, Arial, DejaVu Sans, sans-serif"
MONO = "Consolas, Menlo, DejaVu Sans Mono, monospace"

# Palette: every diagram has its own white background, so it reads on GitHub's light
# and dark themes alike.
INK = "#1f2933"
MUTED = "#52606d"
LINE = "#7b8794"
BOX = "#ffffff"
APP = "#eef4ff"        # the app and its process
KERNEL = "#e8eef7"     # kernel band
CAPTURE = "#fff8e6"    # capture artefacts
TOOL = "#f5f7fa"       # toolkit steps
AGENT = "#f3ecff"      # Codex / agent step
ACCENT = "#1565c0"     # flow arrows / toolkit
HOOK = "#c62828"       # ecapture hook points
PROXY = "#e65100"      # proxy / MITM
GOOD = "#2e7d32"
ATTACK = HOOK
POST = PROXY
DEFEND = ACCENT

WARNINGS = []


def text_width(s, size, mono=False):
    """Rough rendered width for DejaVu Sans (deliberately on the wide side)."""
    per = 0.62 if mono else 0.58
    return len(s) * size * per


class SVG:
    def __init__(self, w, h, title):
        self.w, self.h, self.parts = w, h, []
        self.title = title
        self.rect(0, 0, w, h, fill="#ffffff", stroke="none", rx=0)

    # -- primitives --------------------------------------------------------------------
    def rect(self, x, y, w, h, fill=BOX, stroke=LINE, rx=8, sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
                          f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=13, weight="normal", fill=INK, anchor="start", mono=False,
             italic=False):
        fam = MONO if mono else FONT
        st = ' font-style="italic"' if italic else ""
        if mono:
            st += ' xml:space="preserve"'   # keep column alignment in monospace lines
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" '
                          f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{st}>'
                          f'{escape(s)}</text>')

    def line(self, x1, y1, x2, y2, color=LINE, sw=1.4, dash=None, arrow=True):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
                          f'stroke-width="{sw}"{d}{m}/>')

    def path(self, d, color=LINE, sw=1.4, dash=None, arrow=True):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da}{m}/>')

    def badge(self, cx, cy, label, color=ATTACK, r=11):
        """Numbered circle used for attack points (red), post-ex (orange), controls (blue)."""
        self.parts.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>')
        self.parts.append(f'<text x="{cx}" y="{cy + 4.5}" font-family="{FONT}" font-size="12.5" '
                          f'font-weight="bold" fill="#ffffff" text-anchor="middle">{escape(label)}</text>')

    # -- composite: box with a bold title and body lines; checks every line fits ----------
    def box(self, x, y, w, h, title, lines=(), fill=BOX, stroke=LINE, title_size=14,
            line_size=12, mono_lines=(), dash=None, pad=12, title_color=INK, sw=1.2):
        self.rect(x, y, w, h, fill=fill, stroke=stroke, dash=dash, sw=sw)
        ty = y + pad + title_size
        if title:
            self.text(x + pad, ty, title, size=title_size, weight="bold", fill=title_color)
            self._check(title, title_size, w - 2 * pad, False, title)
        ly = ty + (line_size + 7 if title else 0)
        for i, ln in enumerate(lines):
            mono = i in mono_lines
            self.text(x + pad, ly, ln, size=line_size, fill=MUTED if not mono else INK, mono=mono)
            self._check(ln, line_size, w - 2 * pad, mono, title)
            ly += line_size + 6
        if ly - line_size > y + h:
            WARNINGS.append(f"[{self.title}] box '{title}' content overflows its height ({ly - line_size:.0f} > {y + h})")

    def _check(self, s, size, room, mono, where):
        need = text_width(s, size, mono)
        if need > room:
            WARNINGS.append(f"[{self.title}] '{s}' in '{where}' needs {need:.0f}px, box gives {room:.0f}px")

    def save(self, name):
        markers = "".join(
            f'<marker id="arrow-{c.strip("#")}" viewBox="0 0 10 10" refX="9" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
            for c in (LINE, ATTACK, POST, DEFEND, INK))
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" '
               f'width="{self.w}" height="{self.h}" role="img" aria-label="{escape(self.title)}">'
               f'<title>{escape(self.title)}</title><defs>{markers}</defs>'
               + "".join(self.parts) + "</svg>")
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / name).write_text(svg, encoding="utf-8")
        print("wrote", OUT / name)


def arrow_r(s, x1, x2, y, color=ACCENT):
    s.line(x1, y, x2 - 2, y, color=color, sw=1.8)


def arrow_d(s, x, y1, y2, color=ACCENT):
    s.line(x, y1, x, y2 - 2, color=color, sw=1.8)


# =========================================================================================
# 1. Pipeline
# =========================================================================================
def diagram_pipeline():
    s = SVG(1240, 720, "RE Toolkit pipeline: capture, what left, which code, confirm")
    s.text(24, 38, "RE Toolkit: from a capture to the code that sent it", size=21, weight="bold")
    s.text(24, 62, "Left to right. Blue arrows are data flow. Steps 2 and 3 run without any AI model; "
                   "step 4 has Codex confirm the candidates.", size=13, fill=MUTED)

    cols = [(20, "1  Capture (Linux, root)"), (325, "2  What left"), (630, "3  Which code"),
            (935, "4  Confirm")]
    for x, label in cols:
        s.rect(x, 84, 285, 548, fill="#fbfcfd", stroke="#d9e2ec", rx=10)
        s.text(x + 14, 108, label, size=15, weight="bold")

    # 1. capture
    s.box(36, 124, 253, 84, "The app (any process)", ["Calls SSL_write / SSL_read in", "OpenSSL, BoringSSL, NSS, Go..."],
          fill=APP)
    arrow_d(s, 162, 208, 230)
    s.box(36, 230, 253, 104, "ecapture tls -m pcapng", ["eBPF uprobes on the TLS library", "+ packet capture on the interface",
          "No CA cert, no proxy: pinning", "doesn't apply"], fill=BOX, stroke=HOOK, title_color=HOOK, line_size=11)
    arrow_d(s, 162, 334, 350)
    s.box(36, 350, 253, 84, "capture.pcapng", ["Encrypted packets + TLS keys", "(Decryption Secrets Block)",
          "Keep private: it holds tokens"], fill=CAPTURE, line_size=11)
    s.box(36, 456, 253, 104, "Other inputs that work", ["HAR from DevTools, mitmproxy,", "Burp, Charles, Fiddler",
          "Any pcap + NSS keylog", "(SSLKEYLOGFILE, ecapture keylog)"], fill=BOX, dash="5 4", line_size=11)
    s.text(36, 590, "scripts/capture.sh", size=12, mono=True, fill=MUTED)
    s.text(36, 608, "writes manifest.json + sha256", size=12, fill=MUTED)

    # Both inputs feed requests_from_pcap.py (elbow up the gutter between columns).
    s.path("M 289 392 L 312 392 L 312 176 L 339 176", color=ACCENT, sw=1.8)
    s.path("M 289 508 L 312 508 L 312 392", color=ACCENT, sw=1.8, arrow=False)

    # 2. what left
    s.box(341, 124, 253, 104, "requests_from_pcap.py", ["tshark decrypts with the keys", "HTTP/1.x and HTTP/2 (incl. gRPC)",
          "One record per request", "Names only: no values by default"], fill=TOOL, line_size=11)
    arrow_d(s, 467, 228, 252)
    s.box(341, 252, 253, 104, "requests.jsonl", ["method, host, path, SNI", "query + body field names",
          "custom header names", "carries_data + why"], fill=CAPTURE, line_size=11)
    s.box(341, 380, 253, 96, "REA cross-check", ["inspect_pcap_capture (or HAR)", "independent second read",
          "URIs + SNI must match"], fill=BOX, stroke=LINE, line_size=11)
    s.line(467, 356, 467, 378, color=LINE, sw=1.2, dash="4 3")
    # requests.jsonl also feeds the hunt-rule generator (down the right-hand gutter).
    s.path("M 594 330 L 612 330 L 612 550 L 596 550", color=ACCENT, sw=1.8)
    s.box(341, 504, 253, 92, "yara_from_requests.py", ["hunt.yar: one rule per host", "find the same code in other",
          "binaries, versions, shares"], fill=TOOL, line_size=11)

    arrow_r(s, 594, 646, 300)

    # 3. which code
    s.box(646, 124, 253, 106, "unpack.py", ["APK IPA JAR deb rpm asar", "AppImage squashfs 7z msi dmg",
          "recursive, by magic bytes", "never executes, bomb-safe"], fill=TOOL, line_size=11)
    arrow_d(s, 772, 230, 252)
    s.box(646, 252, 253, 104, "match_source.py", ["source: file:line", "binary: file@0xOFFSET",
          "source maps: original line", "ranked candidates per request"], fill=TOOL, line_size=11)
    s.box(646, 380, 253, 104, "YARA", ["TLS library -> ecapture module", "pinning, embedded secrets",
          "analytics / ads / crash SDKs", "packers + the hunt rule"], fill=BOX, line_size=11)
    s.box(646, 508, 253, 88, "VirusTotal (lookup only)", ["domains, public IPs, binary hashes", "nothing uploaded; cached;",
          "4/min free-tier pacing"], fill=BOX, line_size=11)

    arrow_r(s, 899, 951, 300)

    # 4. confirm
    s.box(951, 124, 253, 96, "report.md", ["per request: fields sent,", "destination, most likely code,",
          "YARA + VirusTotal + cross-check"], fill=CAPTURE, line_size=11)
    arrow_d(s, 1077, 220, 244)
    s.box(951, 244, 253, 140, "Codex (GPT-6.3 Astra)", ["prompts/codex-trace.md", "source: $graphify call graph",
          "binary: REA + Ghidra / IDA /", "Hopper decompile at the offset", "walk callers to the trigger"],
          fill=AGENT, line_size=11, mono_lines=(0,))
    arrow_d(s, 1077, 384, 408)
    s.box(951, 408, 253, 116, "Result, per request", ["what left (field names)", "where it went (host, IP, SNI)",
          "file:line or function @ address", "call chain + confidence"], fill="#e8f5e9", stroke=GOOD, line_size=11)

    # dashboard band
    s.rect(20, 650, 1200, 52, fill="#eef4ff", stroke=ACCENT, rx=10, dash="6 4")
    s.text(36, 682, "dashboard/server.py: local web UI on 127.0.0.1. Playbook buttons run named combinations of "
                    "steps 2 and 3 (Full trace, Find the code, Package deep dive, Hunt rule...).", size=13, fill=INK)
    s.save("pipeline.svg")


# =========================================================================================
# 2. Where ecapture reads vs. where a proxy sits
# =========================================================================================
def diagram_tls_hook():
    s = SVG(1240, 560, "Where ecapture reads TLS data compared with a proxy")
    s.text(24, 38, "Why certificate pinning doesn't stop ecapture", size=21, weight="bold")
    s.text(24, 62, "A proxy has to sit in the middle of the TLS connection, so the app must trust its certificate. "
                   "ecapture reads inside the app's own process.", size=13, fill=MUTED)

    s.rect(20, 88, 620, 300, fill=APP, stroke="#9fb3c8", rx=10)
    s.text(36, 112, "The app's process (user space)", size=14, weight="bold")
    s.box(40, 128, 260, 82, "App code / SDK", ['builds {"device_id": ...}', "calls SSL_write(buf)"], fill=BOX, line_size=12)
    arrow_r(s, 300, 352, 168)
    s.box(352, 128, 268, 82, "TLS library", ["OpenSSL / BoringSSL / GnuTLS /", "NSS / Go crypto/tls"], fill=BOX, line_size=12)
    s.badge(352, 128, "H1", color=HOOK, r=14)
    s.text(40, 246, "H1  eBPF uprobe on SSL_write / SSL_read and the handshake:", size=12.5, fill=HOOK, weight="bold")
    s.text(40, 266, "    sees plaintext (text mode) or the session keys (pcapng mode)", size=12.5, fill=INK)
    s.text(40, 292, "    before encryption, inside the process. Pinning is a check on", size=12.5, fill=INK)
    s.text(40, 312, "    the server's certificate; it never touches this path.", size=12.5, fill=INK)
    s.text(40, 350, "Needs: root, eBPF, and a TLS library ecapture has a module for.", size=12.5, fill=MUTED)

    s.rect(20, 400, 620, 66, fill=KERNEL, stroke="#9fb3c8", rx=10)
    s.text(36, 424, "Kernel: socket -> network interface", size=14, weight="bold")
    s.badge(600, 433, "H2", color=HOOK, r=14)
    s.text(36, 448, "H2  packet capture (TC hook) writes the encrypted packets to the pcapng", size=12.5, fill=INK)
    arrow_d(s, 486, 210, 398, color=LINE)

    s.box(700, 150, 250, 120, "Proxy / MITM", ["mitmproxy, Burp, Charles", "Re-encrypts with its own CA",
          "App must trust that CA", "Pinned apps refuse it"], fill="#fff3e0", stroke=PROXY, title_color=PROXY, line_size=12)
    s.box(990, 150, 230, 120, "Server", ["telemetry.example", "Real certificate"], fill=BOX, line_size=12)
    s.path("M 640 433 L 670 433 L 670 210 L 698 210", color=LINE)
    arrow_r(s, 950, 990, 210, color=LINE)
    s.text(700, 300, "With pinning: the TLS handshake to the proxy", size=12.5, fill=PROXY)
    s.text(700, 320, "fails and you see nothing.", size=12.5, fill=PROXY)
    s.text(700, 352, "With ecapture: no proxy at all. The app talks", size=12.5, fill=HOOK)
    s.text(700, 372, "to the real server; the data is read at H1/H2.", size=12.5, fill=HOOK)

    s.rect(20, 490, 1200, 50, fill="#fbfcfd", stroke="#d9e2ec", rx=10)
    s.text(36, 520, "Run the 'Before you capture' playbook (rules/yara/tls_libraries.yar) first: it tells you which "
                    "module to use (tls, gnutls, nss, gotls), or that there isn't one.", size=12.5, fill=INK)
    s.save("tls-hook.svg")


# =========================================================================================
# 3. From a request to code: source path and binary path
# =========================================================================================
def diagram_attribution():
    s = SVG(1240, 560, "From a captured request to the code that built it")
    s.text(24, 38, "From a request to the code that built it", size=21, weight="bold")
    s.text(24, 62, "match_source.py ranks candidates by the strings a developer had to write. The agent then "
                   "confirms the call path, in source or in the binary.", size=13, fill=MUTED)

    s.box(380, 86, 480, 92, "Captured request (requests.jsonl)", ["POST telemetry.example/v1/collect",
          "fields: device_id, install_id, events", "header: x-sdk-version"], fill=CAPTURE, mono_lines=(0, 1, 2), line_size=12)
    s.box(380, 206, 480, 84, "match_source.py: indicator weights", ["host 3  full path 3  path tail 2",
          "custom header 2  field name 1   (distinct, per file)"], fill=TOOL, mono_lines=(0, 1), line_size=12)
    arrow_d(s, 620, 178, 206)
    s.path("M 500 290 L 500 312 L 230 312 L 230 336", color=ACCENT, sw=1.8)
    s.path("M 740 290 L 740 312 L 1010 312 L 1010 336", color=ACCENT, sw=1.8)

    s.text(40, 330, "Source", size=16, weight="bold", fill=ACCENT)
    s.box(40, 338, 380, 62, "src/telemetry.js:31", ["':path': '/v1/collect'  (best hit)"], fill=BOX, mono_lines=(0,), line_size=12)
    arrow_d(s, 230, 400, 422)
    s.box(40, 422, 380, 62, "$graphify  explain / path", ["sendTelemetry()  <-  main()  (src/main.js:31)"],
          fill=AGENT, mono_lines=(0,), line_size=12)
    s.text(40, 512, "Exact file:line, and the call chain from the graph.", size=12.5, fill=GOOD)

    s.text(800, 330, "Binary", size=16, weight="bold", fill=ACCENT)
    s.box(800, 338, 400, 62, "libnet.so@0x20b8", ["the string's byte offset in the file"], fill=BOX, mono_lines=(0,), line_size=12)
    arrow_d(s, 1000, 400, 422)
    s.box(800, 422, 400, 62, "REA + Ghidra / IDA / Hopper", ["offset -> address -> xrefs -> decompile -> callers"],
          fill=AGENT, line_size=12)
    s.text(800, 512, "Function and address, not a source line.", size=12.5, fill=GOOD)

    s.box(470, 338, 300, 146, "A match is a lead", ["the string is in the file;", "it can still be dead code,",
          "a test, or a bundled SDK.", "Confirm the path before", "you call it the sender."], fill="#fff8e6", line_size=12)
    s.save("attribution.svg")


# =========================================================================================
# 4. Start here: which step answers which question
# =========================================================================================
def diagram_which_tool():
    """A lookup map for readers who don't reverse engineer every day: find your question
    on the left, run the command in the middle, get the answer on the right."""
    rows = [
        # (question, command, what you get back)
        ("What did the app send, and where to?", "capture.sh  then  trace.sh", "every request, its fields and host"),
        ("Which code built that request?", "trace.sh  (match_source.py)", "file:line, or binary@0xOFFSET"),
        ("Who really sent it, right now?", "tls_stacks.sh  /  Frida", "live call stack, caller + function"),
        ("What does that function do?", "rea decompile  (Ghidra)", "decompiled code and its callers"),
        ("Can't hook the TLS library?", "memory.sh scan / dump / vol", "the plaintext, found in memory"),
        ("What did a security patch fix?", "patchdiff.sh", "ranked fix sites + a YARA signature"),
        ("Where else does this code exist?", "yara_from_requests.py", "a hunt rule for other builds/hosts"),
        ("How do I hand it to the SOC?", "mitre_map.py  export_maltego.py", "ATT&CK/ATLAS layer, Maltego graph"),
    ]
    top, rh = 128, 54
    h = top + len(rows) * rh + 96
    s = SVG(1240, h, "Start here: which RE Toolkit step answers which question")
    s.text(24, 38, "Start here: which step answers your question", size=21, weight="bold")
    s.text(24, 62, "Find your question on the left, run the command in the middle, get the answer on the right. "
                   "The first four rows are the core loop.", size=13, fill=MUTED)
    for x, label in ((40, "You want to know"), (470, "Run"), (874, "You get")):
        s.text(x, 108, label, size=14, weight="bold", fill=ACCENT)

    # Band behind the core loop (rows 0-3) vs. the branches (rows 4-7).
    s.rect(24, top - 8, 1192, 4 * rh + 4, fill="#f5f9ff", stroke="#d9e2ec", rx=10)
    s.rect(24, top - 8 + 4 * rh + 12, 1192, 4 * rh + 4, fill="#fbfcfd", stroke="#d9e2ec", rx=10, dash="5 4")
    for i, (q, cmd, out) in enumerate(rows):
        y = top + i * rh + (12 if i >= 4 else 0)
        s.box(40, y, 390, 42, q, fill=APP, title_size=13, pad=11)
        arrow_r(s, 430, 470, y + 21)
        s.box(470, y, 364, 42, "", [cmd], fill=TOOL, mono_lines=(0,), line_size=12.5, pad=12)
        arrow_r(s, 834, 874, y + 21)
        s.box(874, y, 326, 42, out, fill="#e8f5e9", stroke=GOOD, title_size=13, pad=11)
    foot = top + 8 * rh + 24
    s.text(40, foot + 18, "Core loop (top): capture, trace, prove, decompile. Branches (dashed): take one only "
                          "when the job calls for it.", size=12.5, fill=MUTED)
    s.text(40, foot + 40, "Every command has --help, and the dashboard runs the common combinations as "
                          "one-click playbooks.", size=12.5, fill=MUTED)
    s.save("which-tool.svg")


# =========================================================================================
# 5. From a live call stack to the function: why it's a file offset, not an address
# =========================================================================================
def diagram_stack_to_function():
    s = SVG(1240, 600, "From a live call stack to the function that sent the request")
    s.text(24, 38, "From a live call stack to the function that sent it", size=21, weight="bold")
    s.text(24, 62, "tls_stacks.sh stops the app at each TLS write and records who called it. Each caller "
                   "becomes a file offset you can open in any decompiler.", size=13, fill=MUTED)

    # 1. the stack at the moment of SSL_write
    s.text(40, 104, "1  The stack at SSL_write", size=15, weight="bold")
    frames = [("SSL_write", "libssl.so.3", HOOK), ("http_send", "libnet.so", ACCENT),
              ("send_telemetry", "libnet.so", ACCENT), ("main", "app", LINE)]
    for i, (fn, lib, col) in enumerate(frames):
        y = 118 + i * 62
        s.box(40, y, 330, 50, fn, [lib], fill=BOX if i else "#fdecea", stroke=col, title_size=13,
              line_size=11, pad=10)
        if i:
            s.line(205, y, 205, y - 10, color=LINE, sw=1.2)
    s.text(40, 384, "Read it bottom up: main called send_telemetry,", size=12, fill=MUTED)
    s.text(40, 402, "which called http_send, which called SSL_write.", size=12, fill=MUTED)

    # 2. address -> file offset -> function start
    s.text(430, 104, "2  Take one frame: address to file offset", size=15, weight="bold")
    s.box(430, 118, 380, 50, "", ["ret into send_telemetry  0x7f3a9c4020f4"], fill=TOOL, mono_lines=(0,), line_size=12.5)
    s.box(430, 186, 380, 50, "", ["- libnet.so base  0x7f3a9c400000"], fill=TOOL, mono_lines=(0,), line_size=12.5)
    s.box(430, 254, 380, 50, "", ["= file offset             0x20f4"], fill=CAPTURE, mono_lines=(0,), line_size=12.5)
    arrow_d(s, 620, 304, 322)
    s.box(430, 322, 380, 72, ".eh_frame lookup", ["the function containing 0x20f4", "starts at 0x20b8"],
          fill=BOX, line_size=11.5)
    s.path("M 370 267 L 398 267 L 398 143 L 428 143", color=ACCENT, sw=1.8)

    # 3. decompile
    s.text(870, 104, "3  Open it in the decompiler", size=15, weight="bold")
    s.box(870, 118, 340, 72, "", ["rea decompile libnet.so \\", "  --file-offset=0x20b8"],
          fill=AGENT, mono_lines=(0, 1), line_size=12.5)
    arrow_d(s, 1040, 190, 212)
    s.box(870, 212, 340, 112, "send_telemetry()", ["builds the JSON body:", "device_id, install_id, events",
          "then calls http_send()"], fill="#e8f5e9", stroke=GOOD, line_size=11.5)
    s.path("M 810 355 L 840 355 L 840 154 L 868 154", color=ACCENT, sw=1.8)

    # why offsets: the ASLR explainer for non-RE readers
    s.rect(24, 432, 1192, 146, fill="#fff8e6", stroke="#e0c97a", rx=10)
    s.text(40, 458, "Why a file offset and not the address?", size=14, weight="bold")
    s.text(40, 482, "ASLR loads each library at a random address every time the program starts, so 0x7f3a9c4020f4 "
                    "is only true for this one run.", size=12.5, fill=INK)
    s.text(40, 504, "Subtracting the library's load base gives the position inside the file on disk, which never "
                    "changes. That's what Ghidra, IDA,", size=12.5, fill=INK)
    s.text(40, 526, "Hopper and a teammate on another machine can all open. tls_stacks.sh does the subtraction and "
                    "the .eh_frame lookup for you.", size=12.5, fill=INK)
    s.text(40, 554, "Tip: a return address points just after a call instruction, so it lands inside the calling "
                    "function. Look up the function that contains it.", size=12.5, fill=MUTED)
    s.save("stack-to-function.svg")


# =========================================================================================
# 6. N-day patch diffing: from a security update to the fix and a signature
# =========================================================================================
def diagram_patch_diff():
    s = SVG(1240, 560, "N-day patch diffing: from a security update to the fix and a signature")
    s.text(24, 38, "From a security update to the fix it made", size=21, weight="bold")
    s.text(24, 62, "Vendors rarely say what a patch changed. Diffing the old and new build shows the code that "
                   "moved, and the fix is usually small.", size=13, fill=MUTED)

    s.box(40, 100, 290, 82, "Old build (vulnerable)", ["libexpat.so.1  2.7.4-1", "apt download / any file"],
          fill="#fdecea", stroke=HOOK, title_color=HOOK, line_size=11.5)
    s.box(40, 210, 290, 82, "New build (patched)", ["libexpat.so.1  2.7.4-1ubuntu0.5", "the security update"],
          fill="#e8f5e9", stroke=GOOD, title_color=GOOD, line_size=11.5)
    s.path("M 330 141 L 362 141 L 362 196 L 392 196", color=ACCENT, sw=1.8)
    s.path("M 330 251 L 362 251 L 362 196", color=ACCENT, sw=1.8, arrow=False)

    s.box(392, 150, 270, 92, "ghidriff (Ghidra)", ["analyses both builds", "matches functions by name,",
          "symbols and code shape"], fill=TOOL, line_size=11.5)
    arrow_r(s, 662, 702, 196)
    s.box(702, 120, 250, 152, "What changed", ["functions added", "functions deleted", "functions modified,",
          "with decompiled diffs", "strings added/removed"], fill=CAPTURE, line_size=11.5)
    arrow_r(s, 952, 990, 196)
    s.box(990, 100, 226, 192, "Ranked: likely fix", ["patchdiff_signature.py", "scores each change:",
          "new bounds checks,", "new error returns,", "size comparisons,", "small, focused edits"],
          fill="#e8f5e9", stroke=GOOD, line_size=11.5, mono_lines=(0,))

    arrow_d(s, 1103, 292, 330)
    s.box(820, 330, 396, 96, "YARA: patched vs vulnerable", ["built from strings present only in the new",
          "build; matches patched, misses vulnerable", "-> sweep hosts for unpatched copies"],
          fill=AGENT, line_size=11.5)
    s.box(40, 330, 740, 96, "Command", ['bash scripts/patchdiff.sh --apt libexpat1 \\',
          '  --path "/usr/lib/x86_64-linux-gnu/libexpat.so.1*" --out diff'],
          fill=TOOL, mono_lines=(0, 1), line_size=12.5)

    s.rect(24, 450, 1192, 92, fill="#fbfcfd", stroke="#d9e2ec", rx=10)
    s.text(40, 476, "Why this matters if you don't do RE: when a fix ships, attackers diff it too, so the window "
                    "between patch and exploit is short.", size=12.5, fill=INK)
    s.text(40, 498, "The diff tells you what was really broken (to judge exposure) and the signature tells you "
                    "which hosts are still running the old build.", size=12.5, fill=INK)
    s.text(40, 522, "Tip: start with the top-ranked function's decompiled diff. A new 'if (len > ...) return "
                    "error' is the classic shape of a memory-safety fix.", size=12.5, fill=MUTED)
    s.save("patch-diff.svg")


def diagram_web_capture():
    s = SVG(1240, 640, "Capturing a browser on Windows from a Linux box: every way you connect")
    s.text(24, 38, "Browse on Windows, capture and trace on Linux", size=21, weight="bold")
    s.text(24, 62, "eBPF only sees programs on the Linux box. The browser's traffic is routed through it instead, "
                   "and the browser's own key log decrypts it.", size=13, fill=MUTED)

    s.box(40, 100, 330, 150, "Windows PC", ["capture-web.ps1 starts Chrome/Edge:", "  fresh private profile",
          "  SSLKEYLOGFILE -> keys.log", "  --proxy-server=... (below)", "  or -App: any program"],
          fill=CAPTURE, line_size=11.5, mono_lines=())
    s.box(450, 100, 340, 150, "How the traffic reaches Linux", ["WSL2: 127.0.0.1:8080 (forwarded)",
          "SSH/cloud: ssh -L 18080:127.0.0.1:8080", "container: -p 127.0.0.1:8080:8080",
          "no Linux box: -Capture local", "  (same proxy, Python on Windows)"], fill=TOOL, line_size=11.5)
    arrow_r(s, 370, 450, 175)
    s.box(870, 100, 330, 150, "tunnel_proxy.py (Linux)", ["CONNECT / SOCKS5 pass-through:",
          "no CA, the real certificate", "writes every tunnel to",
          "upstream.pcap: nothing dropped", "tunnels.jsonl: host, port, bytes"], fill=AGENT, line_size=11.5)
    arrow_r(s, 790, 870, 175)

    arrow_d(s, 1035, 250, 300)
    s.box(560, 300, 640, 120, "trace_web.sh CASE", ["1. editcap: upstream.pcap + keys.log -> capture.pcapng",
          "2. web_assets.py: the JavaScript/HTML the site served -> assets/",
          "3. split: requests the PAGE sent vs the browser's own (Sec-Fetch-Site, Referer)",
          "4. trace.sh --app assets: each request -> the script line that built it"],
          fill="#e8f5e9", stroke=GOOD, line_size=11.5)
    s.box(40, 300, 480, 120, "keys.log comes over by itself", ["-SendTo wsl:~/cases/web1",
          "-SendTo you@server:cases/web1   (scp)", "-SendTo C:\\mounted\\folder   (container)",
          "-RunTrace: run trace_web.sh there too"], fill=CAPTURE, line_size=11.5, mono_lines=(0, 1, 2))
    arrow_r(s, 520, 560, 360)

    s.rect(24, 446, 1192, 176, fill="#fbfcfd", stroke="#d9e2ec", rx=10)
    s.text(40, 474, "Two commands for any setup:", size=13, weight="bold", fill=INK)
    s.text(40, 500, "Linux:    bash scripts/capture_web.sh --case ~/cases/web1", size=12.5, fill=INK, mono=True)
    s.text(40, 522, "Windows:  .\\windows\\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://site -SendTo wsl:~/cases/web1 -RunTrace",
           size=12.5, fill=INK, mono=True)
    s.text(40, 552, "Why a proxy and not tcpdump: the proxy already holds every byte, so it writes them out itself. "
                    "No root, and a fast page load can't", size=12.5, fill=MUTED)
    s.text(40, 574, "drop packets (a sniffer can, and on WSL2 it does). Why not a MITM proxy: no CA to install, "
                    "pinning and HSTS still work, nothing is re-signed.", size=12.5, fill=MUTED)
    s.text(40, 600, "Tip: Chrome is the default because Edge signs in with your Windows account on its own, and "
                    "its account calls would land in the capture.", size=12.5, fill=MUTED)
    s.save("web-capture.svg")


if __name__ == "__main__":
    diagram_pipeline()
    diagram_tls_hook()
    diagram_attribution()
    diagram_which_tool()
    diagram_stack_to_function()
    diagram_patch_diff()
    diagram_web_capture()
    for w in WARNINGS:
        print("WARNING:", w)
    if "--check" in sys.argv and WARNINGS:
        sys.exit(1)
