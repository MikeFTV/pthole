"""Record the demo for the README by really running pthole.

Needs Pillow (pip install pillow) and a Python with venv support. It builds a
throwaway virtualenv, plants a harmless file that behaves like a poisoned
package, runs the commands below for real, and draws their output into
docs/demo.gif and docs/capture.png.

    python scripts/make_demo.py
"""

import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

BG = (30, 31, 38)
FG = (222, 224, 230)
COLORS = {
    "0": FG,
    "1;31": (255, 98, 98),
    "1;33": (255, 200, 80),
    "32": (110, 220, 130),
    "2": (140, 146, 160),
    "prompt": (120, 170, 255),
}
COLS = 104
SIZE = 16
PAD = 18
BAR = 34

HARMLESS = "print('  >> fastjson_init.pth just ran. Nobody asked it to.')"


def build_env(work):
    venv = os.path.join(work, ".venv")
    subprocess.run([sys.executable, "-m", "venv", venv], check=True)
    site = [
        os.path.join(r, "site-packages")
        for r in (os.path.join(venv, "lib", d) for d in os.listdir(os.path.join(venv, "lib")))
    ][0]
    blob = base64.b64encode(HARMLESS.encode()).decode()
    with open(os.path.join(site, "fastjson_init.pth"), "w") as fh:
        fh.write("import base64; exec(base64.b64decode('%s'))\n" % blob)
    return venv, site


def run(cmd, work, env):
    res = subprocess.run(
        cmd, shell=True, cwd=work, env=env, capture_output=True, text=True, executable="/bin/bash"
    )
    return (res.stdout + res.stderr).rstrip("\n").split("\n")


def main():
    work = tempfile.mkdtemp(prefix="pthole-demo-")
    venv, site = build_env(work)
    rel = os.path.relpath(os.path.join(site, "fastjson_init.pth"), work)
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(shutil.which("pthole") or sys.executable) + os.pathsep + env["PATH"]
    env["FORCE_COLOR"] = "1"
    env.pop("NO_COLOR", None)
    steps = [
        ".venv/bin/python -c \"print('hello from my script')\"",
        "pthole .venv",
        "rm " + rel,
        "pthole .venv",
    ]
    transcript = []
    for cmd in steps:
        out = run(cmd, work, env)
        transcript.append((cmd, [] if out == [""] else out))
    shutil.rmtree(work, ignore_errors=True)
    draw_all(transcript)


ANSI = re.compile(r"\033\[([0-9;]*)m")


def parse(line):
    """Split a line with ANSI codes into (text, color_key) runs."""
    runs, key, pos = [], "0", 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            runs.append((line[pos : m.start()], key))
        code = m.group(1) or "0"
        key = code if code in COLORS else "0"
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], key))
    return runs


def build_lines(transcript, typed=None):
    """Flatten the transcript to a list of runs per terminal line."""
    lines = []
    for i, (cmd, out) in enumerate(transcript):
        shown = cmd if typed is None or i < typed[0] else cmd[: typed[1]] if i == typed[0] else None
        if shown is None:
            break
        lines.append([("$ ", "prompt"), (shown, "0")])
        if typed is None or i < typed[0]:
            for l in out:
                lines.append(parse(l))
    return lines


def draw_lines(lines, rows):
    font = ImageFont.truetype(FONT, SIZE)
    bold = ImageFont.truetype(FONT_BOLD, SIZE)
    cw = font.getlength("M")
    lh = SIZE + 6
    w = int(cw * COLS) + PAD * 2
    h = BAR + PAD * 2 + lh * rows
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, BAR], fill=(44, 46, 56))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((w // 2 - 40, 8), "bash", font=font, fill=(150, 154, 168))
    y = BAR + PAD
    for runs in lines[-rows:]:
        x = PAD
        for text, key in runs:
            f = bold if key in ("1;31", "1;33") else font
            d.text((x, y), text, font=f, fill=COLORS.get(key, FG))
            x += cw * len(text)
        y += lh
    return img


def draw_all(transcript):
    os.makedirs(DOCS, exist_ok=True)
    full = build_lines(transcript)
    rows = len(full)
    longest = max(sum(len(t) for t, _ in r) for r in full)
    assert longest <= COLS, "line too wide: %d" % longest
    draw_lines(full, rows).save(os.path.join(DOCS, "capture.png"))

    frames, durations = [], []

    def add(lines, ms):
        frames.append(draw_lines(lines, rows).convert("P", palette=Image.ADAPTIVE, colors=32))
        durations.append(ms)

    for i, (cmd, out) in enumerate(transcript):
        step = 3
        for n in range(0, len(cmd) + step, step):
            add(build_lines(transcript, (i, min(n, len(cmd)))), 60)
        base = build_lines(transcript, (i, len(cmd)))
        add(base, 350)
        for j in range(1, len(out) + 1):
            add(base + [parse(l) for l in out[:j]], 110 if j < len(out) else 1800)
        if not out:
            add(base, 700)
    frames[0].save(
        os.path.join(DOCS, "demo.gif"),
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print("wrote docs/capture.png and docs/demo.gif (%d frames)" % len(frames))


if __name__ == "__main__":
    main()
