#!/usr/bin/env python3
"""
demos/record.py - record a terminal demo of real commands as an animated GIF.

Every GIF in the README is made by this script from a scene file in demos/scenes/. The
commands in a scene really run (in a pseudo-terminal, so colours and line wrapping are
real), and their real output is what you see. Nothing is mocked or edited.

Scene file format (one item per line):
  # text        a comment, typed out in grey, then a short pause
  $ command     typed out, then run in bash from the demo folder; output shown as it came
  @pause 1.5    hold the current screen for N seconds
  @clear        clear the screen
  blank lines are ignored

Usage:
  python3 demos/record.py demos/scenes/trace.scene docs/demos/trace.gif
  python3 demos/record.py demos/scenes/*.scene --outdir docs/demos      # all of them

Needs: pyte (terminal emulator) and Pillow (pip install pyte pillow); gifsicle (apt)
to shrink the result.
The demo folder (default /tmp/re-toolkit-demo) is built by demos/prepare.sh first.
"""
from __future__ import annotations

import argparse
import os
import pty
import select
import shutil
import subprocess
import time
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

COLS, ROWS = 104, 30
FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
FONT_SIZE = 14
PAD = 14
BAR = 30                      # window title bar height

BG = (13, 17, 23)
FG = (230, 237, 243)
PROMPT = (88, 166, 255)
COMMENT = (139, 148, 158)
# Standard 8 ANSI colours, tuned for a dark background.
ANSI = {"black": (72, 79, 88), "red": (255, 123, 114), "green": (63, 185, 80), "brown": (210, 153, 34),
        "yellow": (210, 153, 34), "blue": (88, 166, 255), "magenta": (188, 140, 255), "cyan": (57, 197, 207),
        "white": (230, 237, 243), "default": FG}

TYPE_DELAY = 0.025            # seconds per typed character
LINE_DELAY = 0.045            # seconds between output lines (so long output scrolls visibly)
MAX_OUTPUT_FRAMES = 60        # cap per command so huge outputs don't make huge GIFs


class Recorder:
    def __init__(self, title: str, cwd: Path, env: dict):
        self.screen = pyte.Screen(COLS, ROWS)
        self.stream = pyte.ByteStream(self.screen)
        self.cwd, self.env, self.title = cwd, env, title
        self.frames: list[tuple[Image.Image, int]] = []   # (image, duration ms)
        self.font = ImageFont.truetype(FONT_PATH, FONT_SIZE)
        self.bold = ImageFont.truetype(BOLD_PATH, FONT_SIZE)
        box = self.font.getbbox("M")
        self.cw = self.font.getlength("M")
        self.ch = int((box[3] - box[1]) * 1.55)
        self.width = int(PAD * 2 + self.cw * COLS)
        self.height = PAD * 2 + BAR + self.ch * ROWS

    # ---- rendering ------------------------------------------------------------------------
    def render(self) -> Image.Image:
        img = Image.new("RGB", (self.width, self.height), BG)
        d = ImageDraw.Draw(img)
        # window chrome: title bar with three dots and the scene title
        d.rectangle([0, 0, self.width, BAR], fill=(22, 27, 34))
        for i, c in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
            d.ellipse([PAD + i * 20, 10, PAD + i * 20 + 11, 21], fill=c)
        tw = d.textlength(self.title, font=self.font)
        d.text(((self.width - tw) / 2, 7), self.title, font=self.font, fill=COMMENT)
        for y in range(ROWS):
            row = self.screen.buffer[y]
            for x in range(COLS):
                ch = row[x]
                if ch.data == " " and ch.bg == "default":
                    continue
                px, py = PAD + x * self.cw, PAD + BAR + y * self.ch
                if ch.bg != "default":
                    d.rectangle([px, py, px + self.cw, py + self.ch], fill=ANSI.get(ch.bg, BG))
                color = ANSI.get(ch.fg, FG) if ch.fg != "default" else FG
                if ch.fg not in ANSI and ch.fg != "default":
                    try:
                        color = tuple(int(ch.fg[i:i + 2], 16) for i in (0, 2, 4))
                    except ValueError:
                        color = FG
                d.text((px, py + 2), ch.data, font=self.bold if ch.bold else self.font, fill=color)
        return img

    def snap(self, ms: int) -> None:
        img = self.render()
        if self.frames and self.frames[-1][0].tobytes() == img.tobytes():
            prev, dur = self.frames[-1]
            self.frames[-1] = (prev, dur + ms)   # identical frame: just hold longer
        else:
            self.frames.append((img, ms))

    def feed(self, text: str) -> None:
        self.stream.feed(text.encode() if isinstance(text, str) else text)

    # ---- scene items ----------------------------------------------------------------------
    def type_line(self, prefix: str, text: str, color_code: str) -> None:
        self.feed(f"\x1b[{color_code}m{prefix}\x1b[0m")
        step = max(1, -(-len(text) // 12))  # about 12 frames per typed line, whatever its length
        for i in range(0, len(text), step):
            self.feed(f"\x1b[{'90' if prefix == '# ' else '0'}m{text[i:i + step]}\x1b[0m")
            self.snap(int(TYPE_DELAY * 1000 * step))
        self.snap(350)
        self.feed("\r\n")

    def comment(self, text: str) -> None:
        self.type_line("# ", text, "90")
        self.snap(500)

    def command(self, cmd: str) -> None:
        self.type_line("$ ", cmd, "1;34")
        output = run_in_pty(cmd, self.cwd, self.env)
        lines = output.split(b"\n")
        # Group lines so one command never adds more than MAX_OUTPUT_FRAMES frames.
        per = max(1, -(-len(lines) // MAX_OUTPUT_FRAMES))
        for i in range(0, len(lines), per):
            chunk = b"\n".join(lines[i:i + per])
            if i + per < len(lines):
                chunk += b"\n"
            self.stream.feed(chunk.replace(b"\n", b"\r\n").replace(b"\r\r\n", b"\r\n"))
            self.snap(int(LINE_DELAY * 1000 * per))
        self.snap(1200)

    def pause(self, seconds: float) -> None:
        self.snap(int(seconds * 1000))

    def clear(self) -> None:
        self.feed("\x1b[2J\x1b[H")
        self.snap(100)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        imgs = [f.convert("P", palette=Image.ADAPTIVE, colors=64) for f, _ in self.frames]
        durations = [max(20, d) for _, d in self.frames]
        durations[-1] = max(durations[-1], 3000)     # hold the last screen
        imgs[0].save(path, save_all=True, append_images=imgs[1:], duration=durations, loop=0,
                     optimize=False, disposal=1)
        # gifsicle stores only the changed part of each frame: 5-10x smaller files.
        if shutil.which("gifsicle"):
            subprocess.run(["gifsicle", "-O3", "--colors", "64", "--batch", str(path)], check=True)


def run_in_pty(cmd: str, cwd: Path, env: dict, timeout: int = 600) -> bytes:
    """Run one command in bash attached to a pseudo-terminal of the demo's size, so tools
    colour and wrap their output exactly as in a real terminal. Returns everything printed."""
    master, slave = pty.openpty()
    import fcntl
    import struct
    import termios
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    proc = subprocess.Popen(["bash", "-c", cmd], cwd=str(cwd), env=env, stdin=slave, stdout=slave,
                            stderr=slave, close_fds=True)
    os.close(slave)
    out = bytearray()
    end = time.time() + timeout
    while True:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                data = os.read(master, 65536)
            except OSError:
                data = b""
            if not data:
                break
            out += data
        elif proc.poll() is not None:
            # drain anything left
            try:
                while True:
                    data = os.read(master, 65536)
                    if not data:
                        break
                    out += data
            except OSError:
                pass
            break
        if time.time() > end:
            proc.kill()
            raise RuntimeError(f"timed out: {cmd}")
    os.close(master)
    proc.wait()
    # Any failure stops the recording: a demo must show a clean run. doctor.sh exits 1
    # when it reports a FAIL line, which is its normal output on a host without ecapture.
    if proc.returncode != 0 and "doctor.sh" not in cmd:
        raise RuntimeError(f"demo command failed ({proc.returncode}): {cmd}\n{out.decode(errors='replace')[-2000:]}")
    return bytes(out)


def record(scene: Path, out: Path, cwd: Path) -> None:
    env = {**os.environ, "TERM": "xterm-256color", "COLUMNS": str(COLS), "LINES": str(ROWS),
           "PS1": "$ ", "RE_TOOLKIT_DEMO": "1"}
    title = scene.stem.replace("-", " ")
    first = scene.read_text().splitlines()[0]
    if first.startswith("@title "):
        title = first[7:].strip()
    rec = Recorder(title, cwd, env)
    rec.snap(300)
    for raw in scene.read_text().splitlines():
        line = raw.rstrip()
        if not line or line.startswith("@title"):
            continue
        if line.startswith("# "):
            rec.comment(line[2:])
        elif line.startswith("$ "):
            rec.command(line[2:])
        elif line.startswith("@pause"):
            rec.pause(float(line.split()[1]))
        elif line == "@clear":
            rec.clear()
        else:
            raise SystemExit(f"{scene}: can't parse line: {raw!r}")
    rec.save(out)
    total = sum(d for _, d in rec.frames) / 1000
    print(f"{out}: {len(rec.frames)} frames, {total:.0f}s, {out.stat().st_size / 1024:.0f} KiB")


def main() -> None:
    ap = argparse.ArgumentParser(description="record demo scenes as GIFs")
    ap.add_argument("scenes", nargs="+", type=Path)
    ap.add_argument("out", nargs="?", type=Path, help="output GIF (single scene)")
    ap.add_argument("--outdir", type=Path, help="output folder (several scenes)")
    ap.add_argument("--cwd", type=Path, default=Path("/tmp/re-toolkit-demo"), help="where the commands run")
    args = ap.parse_args()
    # argparse hands every positional to `scenes`; a trailing .gif is the output path.
    scenes = list(args.scenes)
    if args.out and args.out.suffix == ".scene":
        scenes.append(args.out)
        args.out = None
    if not args.out and scenes and scenes[-1].suffix == ".gif":
        args.out = scenes.pop()
    if not args.cwd.is_dir():
        raise SystemExit(f"{args.cwd} missing: run bash demos/prepare.sh first")
    for scene in scenes:
        out = args.out if (args.out and len(scenes) == 1) else (args.outdir or Path("docs/demos")) / f"{scene.stem}.gif"
        record(scene, out, args.cwd)


if __name__ == "__main__":
    main()
