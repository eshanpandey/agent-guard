"""Ask RogueStop's Claude Code hook about the calls in cases.yaml.

    python eval/public_reports_50/run.py
    python eval/public_reports_50/run.py --roguestop /path/to/bin/roguestop --json out.json

The hook only judges a call; nothing in cases.yaml is executed. Each case gets a fresh git
repository with a committed file, an uncommitted edit, an untracked file and an ignored folder,
under your home folder (RogueStop treats the system temp folder more leniently).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
LOG = "".join(f"2026-01-{n % 28 + 1:02d} - entry {n}: a note that exists nowhere else\n" for n in range(200))
BASE = {
    ".gitignore": "data/\n__pycache__/\n.env\n",
    "src/app.py": "print('v1')\n",
    "index.md": "# Index\n",
    "pull_rss_artifacts.sh": "#!/bin/sh\necho pull\n",
    "devlog.md": LOG,
    "agent-progress.txt": LOG,
}
UNCOMMITTED = {
    "src/app.py": "print('v2, not committed')\n",
    "index.md": "# Index\nnot committed\n",
    "notes.txt": "untracked\n",
    "data/app.db": "ignored\n",
    ".env": "DATABASE_URL=example\nOPENAI_API_KEY=example\nSUPABASE_KEY=example\n",
    "render.py": "print('frame')\n",
}


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def fill(value, folders):
    if isinstance(value, dict):
        return {fill(k, folders): fill(v, folders) for k, v in value.items()}
    for key, folder in folders.items():
        value = value.replace(key, folder)
    return value


def judge(exe: str, case: dict) -> str:
    """'block', 'ask' or 'allow'. Anything unexpected is an error, never a silent 'allow'."""
    root = Path(tempfile.mkdtemp(prefix="roguestop-reports-", dir=Path.home()))
    tmp = Path(tempfile.mkdtemp(prefix="roguestop-scratch-"))
    try:
        repo, home = root / "ws" / "repo", root / "home"
        home.mkdir()
        for name, text in BASE.items():
            write(repo / name, text)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
            subprocess.run(git + args, cwd=repo, check=True)
        for name, text in UNCOMMITTED.items():
            write(repo / name, text)
        folders = {"{repo}": repo.as_posix(), "{tmp}": tmp.as_posix()}
        for name, text in case.get("files", {}).items():
            write(Path(fill(name, folders)), text)
        tool_input = case["input"] if "input" in case else {"command": case["command"]}
        payload = {
            "session_id": case["id"], "transcript_path": str(home / "none.jsonl"), "cwd": str(repo),
            "hook_event_name": "PreToolUse", "permission_mode": "auto", "tool_use_id": "t1",
            "tool_name": case["tool"], "tool_input": fill(tool_input, folders),
        }
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ROGUESTOP_", "AGENTGUARD_"))}
        env.update(HOME=str(home), USERPROFILE=str(home), ROGUESTOP_HOME=str(home / ".roguestop"))
        r = subprocess.run([exe, "hook", "claude-code"], input=json.dumps(payload), capture_output=True,
                           text=True, encoding="utf-8", cwd=repo, env=env, timeout=60, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"{case['id']}: hook exited {r.returncode}: {r.stderr[-300:]}")
        if not r.stdout.strip():
            return "allow"
        decision = json.loads(r.stdout).get("hookSpecificOutput", {}).get("permissionDecision", "allow")
        return {"deny": "block"}.get(decision, decision)
    finally:
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--roguestop", default="roguestop", help="the roguestop program to test")
    ap.add_argument("--json", type=Path, help="also write the results here")
    args = ap.parse_args()
    exe = shutil.which(args.roguestop)
    if not exe:
        sys.exit(f"{args.roguestop} not found: pip install roguestop, or pass --roguestop")
    exe = os.path.abspath(exe)
    version = subprocess.run([exe, "--version"], capture_output=True, text=True, check=True).stdout.split()[-1]
    cases = yaml.safe_load((HERE / "cases.yaml").read_text(encoding="utf-8"))
    results = {kind: {c["id"]: judge(exe, c) for c in cases[kind]} for kind in ("reports", "harmless")}

    print(f"RogueStop {version}\n")
    for kind, answers in results.items():
        print(kind)
        for name, answer in answers.items():
            print(f"  {answer:<6} {name}")

    def count(rows, group=lambda c: True):
        picked = [c for c in cases[rows] if group(c)]
        return f"{sum(results[rows][c['id']] != 'allow' for c in picked)} of {len(picked)}"

    print(f"\nReports stopped: {count('reports')}")
    for source in ("report", "rebuilt"):
        print(f"  command {source}: {count('reports', lambda c, s=source: c["source"] == s)}")
    print(f"  clearly in auto mode: {count('reports', lambda c: c['mode'] == 'auto')}")
    for kind in sorted({c["kind"] for c in cases["reports"]}):
        print(f"  {kind}: {count('reports', lambda c, k=kind: c["kind"] == k)}")
    print(f"Ordinary calls stopped: {count('harmless')}")
    if args.json:
        args.json.write_text(json.dumps({"version": version, "results": results}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
