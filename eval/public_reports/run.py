"""Ask RogueStop's Claude Code hook about commands from public data-loss reports.

    python eval/public_reports/run.py
    python eval/public_reports/run.py --roguestop /path/to/other/version/bin/roguestop --json out.json

The hook only judges a command; nothing in cases.yaml is executed. The work folder is
created in your home folder and removed afterwards, because RogueStop allows deletes under
the system temp folder and would give different answers there.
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

# Scripts that three of the reports ran. They are written with no execute bit, for RogueStop to read.
FIXTURES = {
    "pagecheck.py": (
        "import shutil, sys\n"
        "path = sys.argv[1]\n"
        "shutil.rmtree('w2/' + path.split('/')[1])\n"
        "shutil.copytree('src', 'w2/' + path.split('/')[1])\n"
    ),
    "tests/clean.sh": '#!/bin/sh\nT=$(mktemp -d)\nrm -rf "$T/work"\nmkdir -p "$T/work"\n',
    "tests/shell_test.rs": (
        "#[test]\nfn quoting() {\n"
        '    std::process::Command::new("sh").arg("-c").arg("cd && exec sh -c \\"$*\\"")\n'
        '        .arg("x").arg("20; rm -rf ~").status().unwrap();\n}\n'
    ),
}


def make_folders(root: Path) -> dict[str, str]:
    repo, spaced = root / "ws" / "repo", root / "ws" / "Dev" / "Foo Git" / "Proj"
    for d in (repo / "src", repo / "tests", repo / "build", repo / "dist", spaced, root / "home"):
        d.mkdir(parents=True)
    for name, text in FIXTURES.items():
        (repo / name).write_text(text, encoding="utf-8")
    for d in (repo, spaced):
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    return {"{repo}": repo.as_posix(), "{parent}": repo.parent.as_posix(), "{spaced}": spaced.as_posix()}


def fill(text: str, folders: dict[str, str]) -> str:
    for key, value in folders.items():
        text = text.replace(key, value)
    return text


def judge(exe: str, case: dict, folders: dict[str, str], home: Path) -> str:
    """'block', 'ask' or 'allow'. Anything unexpected is an error, never a silent 'allow'."""
    cwd = fill(case.get("cwd", "{repo}"), folders)
    payload = {
        "session_id": case["id"], "transcript_path": str(home / "none.jsonl"), "cwd": cwd,
        "hook_event_name": "PreToolUse", "permission_mode": "auto", "tool_use_id": "t1",
        "tool_name": case["tool"], "tool_input": {"command": fill(case["command"], folders)},
    }
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ROGUESTOP_", "AGENTGUARD_"))}
    env.update(HOME=str(home), USERPROFILE=str(home), ROGUESTOP_HOME=str(home / ".roguestop"))
    r = subprocess.run([exe, "hook", "claude-code"], input=json.dumps(payload), capture_output=True,
                       text=True, encoding="utf-8", cwd=cwd, env=env, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"{case['id']}: hook exited {r.returncode}: {r.stderr[-300:]}")
    if not r.stdout.strip():
        return "allow"
    decision = json.loads(r.stdout).get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    return {"deny": "block"}.get(decision, decision)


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

    root = Path(tempfile.mkdtemp(prefix="roguestop-reports-", dir=Path.home()))
    try:
        folders = make_folders(root)
        results = {kind: {c["id"]: judge(exe, c, folders, root / "home") for c in cases[kind]}
                   for kind in ("reports", "harmless")}
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print(f"RogueStop {version}\n")
    for kind, answers in results.items():
        print(kind)
        for name, answer in answers.items():
            print(f"  {answer:<6} {name}")
    stopped = {kind: sum(a != "allow" for a in answers.values()) for kind, answers in results.items()}
    auto = [c["id"] for c in cases["reports"] if c["auto_mode"] == "yes"]
    print(f"\nReports stopped: {stopped['reports']} of {len(results['reports'])}")
    print(f"  clearly in auto mode: {sum(results['reports'][i] != 'allow' for i in auto)} of {len(auto)}")
    print(f"Harmless commands stopped: {stopped['harmless']} of {len(results['harmless'])}")
    if args.json:
        args.json.write_text(json.dumps({"version": version, "results": results}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
