---
description: Show RogueStop's active mode, policy and where its audit log lives
allowed-tools: Bash(python3:*), Bash(python:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" status || python "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" status`

Relay this status to the user. If PyYAML is missing and they want custom rules, tell them to run `pip install pyyaml` for the Python 3 that Claude Code uses. If there are WARNING lines, explain each in a sentence. Only the user can run `trust`, in their own terminal; never run it for them. Mention that `~/.roguestop/policy.yaml` sets the policy for every project, and that a project's `.roguestop.yaml` can only make it stricter until the user trusts it.
