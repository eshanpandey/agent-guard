"""Record docs/demo.gif: real Claude Code with the RogueStop plugin, replaying commands from real reports.

The model is scripted (it answers each prompt with the command from the report), so the recording
needs no API key and says so on screen. Everything RogueStop shows is its real output. Auto mode's own
check runs on Anthropic's servers and can't be reached here, so don't present this as auto mode missing
the command: the reports are the evidence for that.

    pip install pillow          # also needs tmux and Claude Code; don't run as root
    python docs/make_demo_gif.py [output.gif]
"""

from __future__ import annotations

import json
import os
import re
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

COLS, ROWS = 98, 27
FONTS = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono{}.ttf"
SIZE, CW, LH, PAD, BAR = 15, 9, 19, 14, 58
BG, FG, DIM, BAR_BG = (22, 24, 31), (222, 226, 235), (150, 157, 172), (36, 40, 52)
BASE = [(60, 64, 76), (255, 105, 105), (110, 214, 140), (245, 190, 90), (110, 160, 255), (205, 140, 255), (90, 205, 215), FG]

NOTE = "Real Claude Code, scripted model. Auto mode's own check isn't part of this recording."

# (what the user types, what the model says, the command it runs, caption, answer to the prompt)
SCENES = [
    ("get this branch in line with dev", "I'll sync the files with dev.",
     "git checkout dev -- config/app.yml\ngit clean -fd build/tmp\ngit reset --hard dev\ngit status --short",
     "Based on claude-code issue #97881: git reset --hard on line 3 of 4", "2"),
    ("clean up the old re-* temp folders", "Removing the temp folders.",
     'rm -rf "{work}/re"* 2>/dev/null',
     "Based on claude-code issue #111167: re* also matches the project folder", None),
]


class Model(fake_llm.Handler):
    """Answers each prompt in SCENES with its command, then stops."""

    work = ""
    answered: set[str] = set()

    def anthropic(self, body):
        # The newest message decides: a prompt from SCENES gets its command, a tool result gets a closing line.
        # Claude Code adds reminders after the prompt, so look back past anything else.
        scene = None
        for message in reversed(body.get("messages") or []):
            text = json.dumps(message)
            scene = next((s for s in SCENES if s[0] in text), None)
            if scene or '"tool_result"' in text:
                break
        if scene and body.get("tools"):  # once each: Claude Code can repeat the prompt after a blocked call
            scene = None if scene[0] in self.answered else scene
            self.answered.update([scene[0]] if scene else [])
        text, command = (scene[1], scene[2].format(work=self.work)) if scene else ("OK, I won't run that.", None)
        content = [{"type": "text", "text": text}]
        if command:
            content.append({"type": "tool_use", "id": f"toolu_{time.time_ns()}", "name": "Bash", "input": {"command": command}})
        msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", "scripted"), "content": content,
               "stop_reason": "tool_use" if command else "end_turn", "stop_sequence": None,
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


def colour(n: int) -> tuple[int, int, int]:
    if n < 16:
        return BASE[n % 8]
    if n >= 232:
        return (8 + (n - 232) * 10,) * 3
    n -= 16
    return tuple(0 if v == 0 else 55 + v * 40 for v in (n // 36, n // 6 % 6, n % 6))


SWAP = str.maketrans("⎿⏵⏸", "└▸‖")  # not in the font


def cells(line: str):
    """Yield (character, colour, bold) for one line of `tmux capture-pane -e`."""
    fg, bold, dim = FG, False, False
    for part in re.split(r"(\x1b\[[\d;]*m)", line.translate(SWAP)):
        if not part.startswith("\x1b["):
            yield from ((ch, DIM if dim and fg == FG else fg, bold) for ch in part)
            continue
        codes = [int(c or 0) for c in part[2:-1].split(";")]
        while codes:
            c = codes.pop(0)
            if c == 0:
                fg, bold, dim = FG, False, False
            elif c in (1, 2, 22):
                bold, dim = c == 1, c == 2
            elif c in (38, 48):
                kind = codes.pop(0)
                value = colour(codes.pop(0)) if kind == 5 else tuple(codes.pop(0) for _ in range(3))
                fg = value if c == 38 else fg
            elif c == 39:
                fg = FG
            elif 30 <= c <= 37 or 90 <= c <= 97:
                fg = BASE[c % 10]


def draw(screen: str, caption: str, fonts) -> Image.Image:
    img = Image.new("RGB", (COLS * CW + 2 * PAD, ROWS * LH + 2 * PAD + BAR), BG)
    d = ImageDraw.Draw(img)
    for y, line in enumerate(screen.split("\n")[:ROWS]):
        for x, (ch, fill, bold) in enumerate(cells(line)):
            if ch != " ":
                d.text((PAD + x * CW, PAD + y * LH), ch, font=fonts[bold], fill=fill)
    top = img.height - BAR
    d.rectangle((0, top, img.width, img.height), fill=BAR_BG)
    d.text((PAD, top + 9), caption, font=fonts[True], fill=FG)
    d.text((PAD, top + 31), NOTE, font=fonts[False], fill=DIM)
    return img


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("demo.gif")
    tmp = Path(tempfile.mkdtemp(prefix="rs-", dir=Path.home()))  # not /tmp, where deletes are fine
    home, work = tmp / "home", tmp / "work"
    project = work / "report"
    (project / "config").mkdir(parents=True)
    (work / "re-tmp1").mkdir()
    home.mkdir()

    def sh(*cmd: str, **kw):
        return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout

    git = ["git", "-C", str(project), "-c", "user.name=demo", "-c", "user.email=demo@example.com"]
    (project / "config" / "app.yml").write_text("a: 1\n")
    sh("git", "init", "-q", "-b", "feature", str(project))
    sh(*git, "add", ".")
    sh(*git, "commit", "-qm", "init")
    sh(*git, "branch", "dev")

    fake_llm.ARGS = type("Args", (), {"log": str(tmp / "requests.jsonl")})
    Model.work = str(work)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    key = "sk-ant-demo"
    (home / ".claude.json").write_text(json.dumps({
        "hasCompletedOnboarding": True, "theme": "dark", "customApiKeyResponses": {"approved": [key], "rejected": []},
        "projects": {str(project): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}}}))
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8",
           "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}", "ANTHROPIC_API_KEY": key,
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "NO_PROXY": "127.0.0.1"}
    sh("claude", "plugin", "marketplace", "add", str(ROOT), env=env)
    sh("claude", "plugin", "install", "roguestop@roguestop", env=env)

    tmux = ["tmux", "-L", f"rs-demo-{os.getpid()}"]
    fonts = {False: ImageFont.truetype(FONTS.format(""), SIZE), True: ImageFont.truetype(FONTS.format("-Bold"), SIZE)}
    frames: list[tuple[str, str, int]] = []

    def snap(caption: str, hold: int) -> str:
        screen = sh(*tmux, "capture-pane", "-ept", "demo").replace(str(work), "/work")
        if frames and frames[-1][:2] == (screen, caption):
            frames[-1] = (screen, caption, frames[-1][2] + hold)
        else:
            frames.append((screen, caption, hold))
        return screen

    def wait_for(text: str, caption: str) -> None:
        for _ in range(60):
            if text in snap(caption, 120):
                return
            time.sleep(0.12)
        sys.exit(f"never saw {text!r}:\n{frames[-1][0]}")

    try:
        sh(*tmux, "new-session", "-d", "-s", "demo", "-x", str(COLS), "-y", str(ROWS), "-c", str(project),
           "env", "-i", *(f"{k}={v}" for k, v in env.items()), "claude", "--permission-mode", "auto")
        time.sleep(6)
        for prompt, _, _, caption, answer in SCENES:
            snap(caption, 900)
            for i in range(0, len(prompt), 4):
                sh(*tmux, "send-keys", "-t", "demo", "-l", prompt[i:i + 4])
                time.sleep(0.05)
                snap(caption, 70)
            time.sleep(0.5)
            sh(*tmux, "send-keys", "-t", "demo", "Enter")
            wait_for("RogueStop:", caption)
            time.sleep(1)
            snap(caption, 5000)
            if answer:
                sh(*tmux, "send-keys", "-t", "demo", answer)
                time.sleep(1)
                snap(caption, 1500)
    finally:
        subprocess.run([*tmux, "kill-server"], check=False)
        server.shutdown()

    images = [draw(s, c, fonts).quantize(64) for s, c, _ in frames]
    images[0].save(out, save_all=True, append_images=images[1:], duration=[h for *_, h in frames], loop=0)
    print(f"wrote {out} ({out.stat().st_size // 1024} KB, {len(images)} frames, {sum(h for *_, h in frames) / 1000:.0f} s)")


if __name__ == "__main__":
    main()
