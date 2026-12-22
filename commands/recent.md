---
description: Show the most recent tool calls RogueStop flagged, blocked or asked about
argument-hint: "[count]"
allowed-tools: Bash(python3:*), Bash(python:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" tail $ARGUMENTS || python "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" tail $ARGUMENTS`

Show these events to the user as a short list, newest last, and point out any pattern (for example repeated blocks on the same tool).
