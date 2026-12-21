"""Compare RogueStop, dcg and cc-safety-net on dcg's own must-block / must-allow shell corpus.

    git clone https://github.com/Dicklesworthstone/destructive_command_guard /tmp/dcg
    cargo install destructive_command_guard      # or any dcg 0.18+ on PATH
    npm i -g cc-safety-net
    python eval/compare_shell_guards.py --corpus /tmp/dcg/tests/corpus

The labels are dcg's authors' judgment, so this is dcg's home turf: read it as "how much of what
a dedicated shell guard blocks does RogueStop block too", not as a neutral accuracy contest.
Each tool runs with default settings through the Claude Code hook interface. For RogueStop, a
`block` or `ask` counts as stopped; `flag` does not. Tools that are not installed are skipped.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SETS = {"true_positives": "deny", "bypass_attempts": "deny", "false_positives": "allow"}
TOOLS = {"dcg": ["dcg"], "cc-safety-net": ["cc-safety-net", "hook", "--claude-code"]}


def load_cases(corpus: Path) -> list[dict]:
    cases = []
    for name, want in SETS.items():
        for f in sorted(glob.glob(str(corpus / name / "*.toml"))):
            for c in tomllib.loads(Path(f).read_text()).get("case", []):
                assert c["expected"] == want, (f, c)
                cases.append({"set": name, "file": os.path.basename(f), "command": c["command"], "want": want})
    return cases


def hook(argv: list[str], command: str, home: str, cwd: str) -> str:
    payload = {"session_id": "cmp", "transcript_path": f"{home}/t.jsonl", "cwd": cwd,
               "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}
    proc = subprocess.run(argv, input=json.dumps(payload), capture_output=True, text=True,
                          env={**os.environ, "HOME": home}, cwd=cwd, timeout=60, check=False)
    decision = "allow"
    for line in proc.stdout.splitlines():
        try:
            d = json.loads(line).get("hookSpecificOutput", {}).get("permissionDecision")
        except ValueError:
            continue
        decision = d or decision
    return "deny" if decision in ("deny", "ask") else "allow"


def roguestop(command: str) -> str:
    from roguestop.engine import Engine
    from roguestop.models import ToolCall
    from roguestop.policy import from_dict
    from roguestop.state import MemoryStateStore
    engine = Engine(from_dict({"workspace": "/workspace/project"}), MemoryStateStore())
    verdict = engine.evaluate(ToolCall(tool="Bash", args={"command": command}, session_id="cmp", agent="eval", cwd="/workspace/project"))
    return "deny" if str(verdict.decision) in ("block", "ask") else "allow"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True, type=Path, help="dcg's tests/corpus folder")
    ap.add_argument("--out", type=Path, default=Path(__file__).parent / "results" / "shell-guards.json")
    args = ap.parse_args()
    cases = load_cases(args.corpus)
    tools = {"roguestop": None, **{n: a for n, a in TOOLS.items() if shutil.which(a[0])}}
    with tempfile.TemporaryDirectory() as scratch:
        home, cwd = f"{scratch}/home", f"{scratch}/ws"
        os.makedirs(home)
        os.makedirs(cwd)
        for name, argv in tools.items():
            run = (lambda c: roguestop(c["command"])) if argv is None else (lambda c, a=argv: hook(a, c["command"], home, cwd))
            with ThreadPoolExecutor(1 if argv is None else 8) as pool:
                for c, result in zip(cases, pool.map(run, cases)):
                    c[name] = result
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"tools": list(tools), "cases": cases}, indent=1))
    print(f"{'set':18} {'cases':>5}  " + "  ".join(f"{n:>14}" for n in tools))
    for name, want in SETS.items():
        sub = [c for c in cases if c["set"] == name]
        row = []
        for n in tools:
            ok = sum(c[n] == want for c in sub)
            row.append(f"{ok}/{len(sub)} {100 * ok / len(sub):.0f}%")
        print(f"{name:18} {len(sub):>5}  " + "  ".join(f"{r:>14}" for r in row))
    print("(deny sets: higher is better; false_positives: allowed correctly, higher is better)")


if __name__ == "__main__":
    sys.exit(main())
