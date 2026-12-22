"""How long the copies for `roguestop undo` take. Works only inside a temporary folder; deletes nothing else.

    python scripts/undo_bench.py
"""

import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from roguestop.models import ToolCall  # noqa: E402
from roguestop.undo import store  # noqa: E402
from roguestop.undo.targets import Plan  # noqa: E402


def make(folder: Path, files: int, size: int) -> None:
    content = os.urandom(size)
    for i in range(files):
        sub = folder / f"d{i // 100}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"f{i}").write_bytes(content)


def hook(command: str, cwd: Path, env: dict) -> float:
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command},
             "cwd": str(cwd), "session_id": "bench"}
    start = time.perf_counter()
    subprocess.run([sys.executable, str(ROOT / "hooks" / "roguestop_hook.py")], input=json.dumps(event),
                   env=env, check=True, capture_output=True, text=True)
    return time.perf_counter() - start


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        os.environ["ROGUESTOP_HOME"] = str(base / "home")
        work = base / "work"
        limit = store.MAX_SECONDS
        store.MAX_SECONDS = 60.0       # measure the whole copy, not where it is cut off
        store.MAX_FILES, store.MAX_BYTES, store.MAX_FILE = 100_000, 1 << 30, 1 << 30
        print(f"{'files':>6} {'each':>8} {'total':>8} {'seconds':>8}")
        for files, size in ((1, 4096), (100, 4096), (1000, 4096), (3000, 4096), (10000, 4096),
                            (100, 1 << 20), (1, 50 << 20), (1, 200 << 20)):
            make(work, files, size)
            start = time.perf_counter()
            done = store.take(Plan(paths={str(work): False}), ToolCall("Bash", {"command": "bench"}, cwd=tmp))
            took = time.perf_counter() - start
            assert done and done["files"] == files, done
            print(f"{files:>6} {size >> 10:>6}KB {files * size / (1 << 20):>6.0f}MB {took:>8.3f}")
            shutil.rmtree(work)
            shutil.rmtree(store.folder())

        small = work / "one"
        small.mkdir(parents=True)
        (small / "a").write_text("x")
        for _ in range(store.KEEP_COUNT):
            store.take(Plan(paths={str(small): False}), ToolCall("Bash", {"command": "bench"}, cwd=tmp))
        start = time.perf_counter()
        store.prune()
        print(f"looking through {store.KEEP_COUNT} old snapshots: {time.perf_counter() - start:.3f} s")
        shutil.rmtree(store.folder())
        store.MAX_SECONDS = limit

        print("\nwhole hook, one process per call, median of 7 (seconds)")
        make(work / "data", 200, 4096)
        (work / "one.txt").write_text("x" * 4096)
        env = {**os.environ}
        for label, command in (("nothing to copy", "ls -la"), ("one file", "rm one.txt"),
                               ("200 files", "rm -rf data")):
            on = statistics.median(hook(command, work, env) for _ in range(7))
            policy = base / "home" / "policy.yaml"
            policy.write_text("undo: false\n")
            off = statistics.median(hook(command, work, env) for _ in range(7))
            policy.unlink()
            print(f"  {label:<16} undo off {off:.3f}   undo on {on:.3f}")


if __name__ == "__main__":
    main()
