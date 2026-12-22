#!/usr/bin/env python3
"""Standard-library-only RogueStop CLI used by the plugin's slash commands.

The full CLI (`pip install roguestop`, then `roguestop ...`) has more
commands; this one covers what the slash commands need without extra installs.
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = os.environ.get("CLAUDE_PLUGIN_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "hooks"))

import find_python  # noqa: E402

if not find_python.ensure():
    print(find_python.TOO_OLD)
    sys.exit(1)

from roguestop import __version__  # noqa: E402
from roguestop.audit import AuditLog, home  # noqa: E402
from roguestop.engine import Engine  # noqa: E402
from roguestop.models import ToolCall  # noqa: E402
from roguestop.policy import load as load_policy, review_and_trust  # noqa: E402
from roguestop.report import build, describe_args, render  # noqa: E402
from roguestop.textio import utf8_stdio  # noqa: E402


def cmd_report(args):
    log = AuditLog()
    if not log.path.exists():
        print(f"No audit log yet at {log.path}. RogueStop writes one as soon as Claude makes a tool call.")
        return 0
    print(render(build(log.records()), args.format), end="")
    return 0


def cmd_verify(args):
    log = AuditLog()
    if not log.path.exists():
        print(f"No audit log yet at {log.path}.")
        return 0
    ok, _, msg = log.verify()
    print(f"{'OK' if ok else 'TAMPERED'}: {msg} ({log.path})")
    return 0  # a failed command would hide the message from /roguestop:verify-log


def cmd_tail(args):
    log = AuditLog()
    rows = [r for r in log.records() if args.all or r.get("max_severity")] if log.path.exists() else []
    if not rows:
        print("No flagged events yet." if not args.all else "No events yet.")
        return 0
    for r in rows[-args.count:]:
        top = r.get("findings") or [{}]
        print(f"{r.get('ts')}  {r.get('decision', '?'):<5}  {r.get('tool', '?'):<14}  {top[0].get('message', '')}")
        shown = describe_args(r.get("args"))
        if shown:
            print(f"    {shown}")
    return 0


def cmd_status(args):
    policy = load_policy(search_from=args.cwd or os.getcwd())
    try:
        import yaml  # noqa: F401
        yaml_note = "PyYAML installed: full policy syntax"
    except ImportError:
        yaml_note = "PyYAML not installed: simple policies only (custom_rules need `pip install pyyaml`)"
    log = AuditLog()
    print(f"RogueStop {__version__}  (Python {sys.version.split()[0]})")
    print(f"Mode: {policy.mode}   change freeze: {policy.change_freeze}")
    print(f"Disabled rules: {', '.join(sorted(policy.disabled_rules)) or 'none'}   custom rules: {len(policy.custom_rules)}")
    print(f"Audit log: {log.path}{'' if log.path.exists() else ' (not created yet)'}")
    print(f"State: {home() / 'state'}")
    print(yaml_note)
    for warning in policy.warnings:
        print(f"WARNING: {warning}")
    return 0


def cmd_check(args):
    if args.args is None:  # a single argument is a shell command
        args.tool, args.args = "Bash", args.tool
    try:
        tool_args = json.loads(args.args) if args.args.strip().startswith("{") else {"command": args.args}
    except json.JSONDecodeError as exc:
        print(f"Arguments are not valid JSON: {exc}")
        return 2
    engine = Engine(load_policy(search_from=os.getcwd()))
    verdict = engine.evaluate(ToolCall(tool=args.tool, args=tool_args, session_id="plugin-check", cwd=os.getcwd()))
    print(verdict.decision.upper())
    for f in verdict.findings:
        print(f"  [{f.severity}] {f.rule_id}: {f.message}  ({', '.join(f.owasp + f.atlas)})")
    return 0


def cmd_trust(args):
    def ask(question):
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    return review_and_trust(Path.cwd(), print, ask, sys.stdin.isatty() and sys.stdout.isatty())


def cmd_allow(args):
    from roguestop.allow import run
    return run(args.code, args.always, args.list, args.remove)


def cmd_undo(args):
    from roguestop.undo.restore import run
    return run(args.id)


def main(argv=None):
    p = argparse.ArgumentParser(prog="roguestop-lite")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--format", choices=["text", "md"], default="md")
    r.set_defaults(fn=cmd_report)
    sub.add_parser("verify").set_defaults(fn=cmd_verify)
    t = sub.add_parser("tail")
    t.add_argument("count", nargs="?", type=int, default=20)
    t.add_argument("--all", action="store_true")
    t.set_defaults(fn=cmd_tail)
    s = sub.add_parser("status")
    s.add_argument("--cwd")
    s.set_defaults(fn=cmd_status)
    c = sub.add_parser("check")
    c.add_argument("tool")
    c.add_argument("args", nargs="?", help='a shell command, or the tool input as JSON')
    c.set_defaults(fn=cmd_check)
    sub.add_parser("trust").set_defaults(fn=cmd_trust)
    w = sub.add_parser("allow")
    w.add_argument("code", nargs="?")
    w.add_argument("--always", action="store_true")
    w.add_argument("--list", action="store_true")
    w.add_argument("--remove", metavar="CODE")
    w.set_defaults(fn=cmd_allow)
    u = sub.add_parser("undo")
    u.add_argument("id", nargs="?")
    u.set_defaults(fn=cmd_undo)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    utf8_stdio()
    sys.exit(main())
