---
description: Ask RogueStop what it would do with a tool call, without running it
argument-hint: "<tool> <shell command or JSON input>"
allowed-tools: Bash(python3:*), Bash(python:*)
---

The user wants to know how RogueStop would judge this tool call: $ARGUMENTS

Run it through the checker, without executing the call itself. The first word is the tool name (for example Bash, Write, WebFetch); the rest is a shell command or the tool input as JSON. Use:

`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" check <tool> '<command or JSON>'`

On Windows `python3` may only print that Python was not found. If so, use `python` instead.

Then explain the verdict (allow, flag, ask or block) and each finding in plain words.
