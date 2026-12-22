#!/usr/bin/env python3
"""Claude Code hook entry point for the RogueStop plugin.

Runs on the standard library alone: it loads the roguestop package bundled
with the plugin (src/), so `/plugin install` needs no pip step. PyYAML, if
present, is used for policy files; without it a simple YAML subset is read.
Fails open: if RogueStop itself can't run, the tool call goes ahead, and the
user is told at each prompt that nothing is being checked.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("CLAUDE_PLUGIN_ROOT") or os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

import find_python  # noqa: E402


def unprotected(why):
    """Allow the call, but say so where the user sees it (stderr of a passing hook is hidden)."""
    sys.stderr.write("roguestop: {0}; allowing call\n".format(why))
    try:
        event = json.load(sys.stdin)
    except ValueError:
        event = {}
    if isinstance(event, dict) and event.get("hook_event_name") == "UserPromptSubmit":
        json.dump({"systemMessage": why}, sys.stdout)
    sys.exit(0)


if not find_python.ensure():
    unprotected(find_python.TOO_OLD)

try:
    from roguestop.integrations.claude_code import run_hook
    from roguestop.textio import utf8_stdio
except Exception as exc:  # fail open
    unprotected("RogueStop is NOT protecting this session: it could not load ({0}).".format(exc))

utf8_stdio()
sys.exit(run_hook())
