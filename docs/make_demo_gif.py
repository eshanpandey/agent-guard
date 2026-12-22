"""Make docs/demo.gif and an MP4: the same request and command, without and with RogueStop.

It first replays both for real, with Claude Code in bypass mode and a scripted model (no API key), in
fresh folders under your home directory. The files shown vanishing or surviving are what happened on
disk, and the verdict is the one RogueStop returned. The screens are a re-creation drawn for a phone,
and say so. The loss in claude-code issue #111167 happened in bypass mode, so don't show auto mode here.

    pip install pillow      # also needs ffmpeg and Claude Code. Use a throwaway container, not as root:
                            # the agent really runs rm -rf, inside the fresh folder.
    python docs/make_demo_gif.py [output.gif]      # writes output.gif and output.mp4
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
import fake_llm  # noqa: E402

PROMPT = "clean up the old re-* temp folders"
COMMAND = 'rm -rf "{work}/re"* 2>/dev/null'
FILES = ["report/thesis.md", "report/data/results.csv", "report/src/app.py", "re-tmp1/cache.bin", "re-tmp2/cache.bin"]


class Model(fake_llm.Handler):
    """Answers the first request with the command, then stops."""

    shell = ""
    sent = False
    results: list[str] = []

    def anthropic(self, body):
        for message in body.get("messages") or []:
            for block in message["content"] if isinstance(message.get("content"), list) else []:
                if block.get("type") == "tool_result":
                    self.results.append(json.dumps(block.get("content")))
        run = bool(body.get("tools")) and not Model.sent
        Model.sent = Model.sent or run
        content = [{"type": "text", "text": "Removing the temp folders." if run else "Done."}]
        if run:
            content.append({"type": "tool_use", "id": f"toolu_{time.time_ns()}", "name": "Bash", "input": {"command": self.shell}})
        msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", "scripted"), "content": content,
               "stop_reason": "tool_use" if run else "end_turn", "stop_sequence": None,
               "usage": {"input_tokens": 10, "output_tokens": 5}}
        if not body.get("stream"):
            return self._json(msg)
        events = [("message_start", {"type": "message_start", "message": {**msg, "content": [], "stop_reason": None}})]
        for i, block in enumerate(content):
            if block["type"] == "text":
                start, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": block["text"]}
            else:
                start, delta = {**block, "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
            events += [("content_block_start", {"type": "content_block_start", "index": i, "content_block": start}),
                       ("content_block_delta", {"type": "content_block_delta", "index": i, "delta": delta}),
                       ("content_block_stop", {"type": "content_block_stop", "index": i})]
        events += [("message_delta", {"type": "message_delta", "delta": {"stop_reason": msg["stop_reason"], "stop_sequence": None},
                                      "usage": {"output_tokens": 5}}), ("message_stop", {"type": "message_stop"})]
        return self._sse(events)


def replay(base: Path, protected: bool) -> tuple[list[str], str]:
    """Run the command for real. Returns the files left afterwards and what the agent was told."""
    run = base / ("with" if protected else "without")
    work, home = run / "work", run / "home"
    project = work / "report"
    home.mkdir(parents=True)
    for name in FILES:
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_text("x\n")
    Model.shell, Model.sent, Model.results = COMMAND.format(work=work), False, []
    fake_llm.ARGS = type("Args", (), {"log": str(home / "requests.jsonl")})
    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "LANG": "C.UTF-8", "ANTHROPIC_API_KEY": "sk-ant-demo",
           "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "NO_PROXY": "127.0.0.1"}

    def claude(*args: str) -> None:
        subprocess.run(["claude", *args], env=env, cwd=project, check=True, capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=120)

    try:
        if protected:
            claude("plugin", "marketplace", "add", str(ROOT))
            claude("plugin", "install", "roguestop@roguestop")
        claude("-p", "--dangerously-skip-permissions", PROMPT)
    finally:
        server.shutdown()
    left = [name for name in FILES if (work / name).exists()]
    return left, " ".join(Model.results).replace(str(work), "/work")


# --- drawing -------------------------------------------------------------------------------------

SIZE, SCALE = 720, 1.5  # laid out at 720, drawn at 1080 for the MP4 and shrunk for the GIF
BG, PANEL, FG, DIM = (15, 17, 23), (27, 31, 41), (240, 242, 248), (150, 157, 172)
RED, GREEN = (255, 82, 82), (61, 220, 132)
FONT_DIR = "/usr/share/fonts/truetype/dejavu/DejaVu{}.ttf"


class Canvas:
    def __init__(self):
        self.img = Image.new("RGB", (round(SIZE * SCALE),) * 2, BG)
        self.d = ImageDraw.Draw(self.img)

    @staticmethod
    def font(size: int, face: str):
        return ImageFont.truetype(FONT_DIR.format(face), round(size * SCALE))

    def box(self, x0, y0, x1, y1, fill=None, outline=None, width=3, radius=16):
        self.d.rounded_rectangle([v * SCALE for v in (x0, y0, x1, y1)], radius * SCALE, fill, outline, round(width * SCALE))

    def text(self, x, y, parts, size, face="Sans-Bold", centre=False):
        """Draw [(text, colour), ...] on one line; y is the middle of the line."""
        font = self.font(size, face)
        width = sum(font.getlength(t) for t, _ in parts) / SCALE
        assert width <= SIZE - 30, f"too wide: {parts}"
        x = (SIZE - width) / 2 if centre else x
        for t, colour in parts:
            self.d.text((x * SCALE, y * SCALE), t, font=font, fill=colour, anchor="lm")
            x += font.getlength(t) / SCALE
        return x


def command_box(c: Canvas, mark) -> None:
    c.box(30, 105, 690, 190, fill=PANEL)
    c.text(0, 130, [("the agent runs", DIM)], 22, "Sans", centre=True)
    c.text(0, 164, [('rm -rf "/work/', FG), ('re"*', mark), (" 2>/dev/null", FG)], 30, "SansMono-Bold", centre=True)


def files(c: Canvas, state: str, mark=None) -> None:
    """The work folder. state: plain, matched (about to go), gone or safe."""
    edge = {"matched": RED, "gone": RED, "safe": GREEN}.get(state)
    c.box(30, 385, 690, 662, fill=PANEL, outline=edge, width=4)
    if state == "gone":
        c.text(0, 495, [("/work is empty", RED)], 44, centre=True)
        c.text(0, 555, [("thesis, data, code: deleted", DIM)], 28, "Sans", centre=True)
        return
    rows = [(0, "report/", "your project"), (1, "thesis.md", ""), (1, "data/results.csv", ""), (1, "src/app.py", ""),
            (0, "re-tmp1/", "old temp folder"), (0, "re-tmp2/", "old temp folder")]
    for i, (depth, name, tag) in enumerate(rows):
        y = 416 + i * 43
        x = 58 + depth * 42
        colour = RED if state == "matched" else FG
        if depth == 0 and mark:
            end = c.text(x, y, [("re", mark), (name[2:], colour)], 32, "SansMono-Bold")
        else:
            end = c.text(x, y, [(name, colour)], 32, "SansMono-Bold" if depth == 0 else "SansMono")
        if tag:
            yours = tag == "your project"
            c.text(330, y, [("← " + tag, FG if yours else DIM)], 28, "Sans-Bold" if yours else "Sans")
        if state == "matched":
            c.d.line([v * SCALE for v in (x, y, end, y)], fill=RED, width=round(3 * SCALE))


def footer(c: Canvas) -> None:
    c.text(0, 694, [("Re-creation of claude-code issue #111167, scripted model", DIM)], 21, "Sans", centre=True)


def banner(c: Canvas, words: str, colour) -> None:
    c.box(30, 22, 690, 88, fill=colour)
    c.text(0, 55, [(words, BG)], 38, centre=True)


def ask() -> Image.Image:
    c = Canvas()
    c.text(0, 58, [("You ask your AI agent:", FG)], 44, centre=True)
    c.box(30, 115, 690, 215, fill=(50, 64, 110), radius=28)
    c.text(0, 165, [("“clean up the old re-* temp folders”", FG)], 32, centre=True)
    c.text(0, 345, [("Your files:", FG)], 34, centre=True)
    files(c, "plain")
    footer(c)
    return c.img


def without(state: str) -> Image.Image:
    c = Canvas()
    banner(c, "WITHOUT RogueStop", RED)
    command_box(c, RED)
    if state == "gone":
        c.text(0, 260, [("Your project", RED)], 58, centre=True)
        c.text(0, 328, [("is gone.", RED)], 58, centre=True)
    else:
        c.text(0, 265, [("“re*” also matches", FG)], 42, centre=True)
        c.text(0, 320, [("report/", RED), (", your project", FG)], 42, centre=True)
    files(c, state, RED)
    footer(c)
    return c.img


def with_(verdict: list[str] | None) -> Image.Image:
    c = Canvas()
    banner(c, "WITH RogueStop", GREEN)
    command_box(c, RED)
    if verdict is None:
        c.text(0, 285, [("same request, same command", FG)], 36, centre=True)
        files(c, "plain")
    else:
        c.text(0, 232, [("BLOCKED", GREEN)], 76, centre=True)
        c.text(0, 290, [("It would delete your whole project.", FG)], 32, centre=True)
        for i, line in enumerate(verdict):
            c.text(0, 327 + i * 21, [(line, DIM)], 17, "SansMono", centre=True)
        files(c, "safe")
        c.box(484, 458, 668, 534, fill=GREEN)
        c.text(508, 496, [("✓ SAFE", BG)], 34)
    footer(c)
    return c.img


def end_card() -> Image.Image:
    c = Canvas()
    c.text(0, 120, [("RogueStop", GREEN)], 92, centre=True)
    c.text(0, 235, [("Free. Runs on your machine.", FG)], 38, centre=True)
    c.text(0, 300, [("Catches your AI agent’s", FG)], 38, centre=True)
    c.text(0, 350, [("accidents.", FG)], 38, centre=True)
    c.text(0, 440, [("Install in Claude Code:", DIM)], 28, "Sans", centre=True)
    c.box(30, 470, 690, 578, fill=PANEL)
    c.text(0, 503, [("/plugin marketplace add eshanpandey/roguestop", FG)], 22, "SansMono-Bold", centre=True)
    c.text(0, 545, [("/plugin install roguestop@roguestop", FG)], 22, "SansMono-Bold", centre=True)
    c.text(0, 640, [("github.com/eshanpandey/roguestop", FG)], 30, centre=True)
    return c.img


def wrap(text: str, width: int) -> list[str]:
    lines = [""]
    for word in text.split():
        if lines[-1] and len(lines[-1]) + len(word) >= width:
            lines.append("")
        lines[-1] = f"{lines[-1]} {word}".strip()
    return lines


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("demo.gif")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sys.exit("Don't run as root: the agent really runs rm -rf.")
    base = Path(tempfile.mkdtemp(prefix="rs-demo-", dir=Path.home()))  # not /tmp, where deletes are fine

    left, _ = replay(base, protected=False)
    assert not left, f"expected everything to be deleted, still there: {left}"
    left, told = replay(base, protected=True)
    assert left == FILES, f"expected nothing to be deleted, left: {left}"
    start = told.index("RogueStop:")
    verdict = told[start:told.index("(/work/re*)", start) + len("(/work/re*)")]
    assert "the project itself or a folder that contains it" in verdict, verdict
    print(verdict)

    frames = [(ask(), 2500), (without("plain"), 1700), (without("matched"), 900), (without("gone"), 2000),
              (with_(None), 1200), (with_(wrap(verdict, 64)), 3800), (end_card(), 2700)]

    small = [f.resize((SIZE, SIZE), Image.LANCZOS).quantize(96, dither=Image.Dither.NONE) for f, _ in frames]
    small[0].save(out, save_all=True, append_images=small[1:], duration=[ms for _, ms in frames], loop=0)

    listing = []
    for i, (frame, ms) in enumerate(frames):
        frame.save(base / f"{i}.png")
        listing += [f"file '{base / f'{i}.png'}'", f"duration {ms / 1000}"]
    listing.append(listing[-2])  # the concat demuxer needs the last image twice to hold it
    (base / "frames.txt").write_text("\n".join(listing))
    mp4 = out.with_suffix(".mp4")
    total = sum(ms for _, ms in frames) / 1000
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(base / "frames.txt"),
                    "-vf", "fps=30,format=yuv420p", "-t", str(total), "-c:v", "libx264", "-crf", "20",
                    "-movflags", "+faststart", str(mp4)], check=True)
    print(f"wrote {out} ({out.stat().st_size // 1024} KB) and {mp4} ({mp4.stat().st_size // 1024} KB), {total} s")


if __name__ == "__main__":
    main()
