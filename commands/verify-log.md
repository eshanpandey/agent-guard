---
description: Check RogueStop's audit log for edited, removed or reordered records
allowed-tools: Bash(python3:*), Bash(python:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" verify || python "${CLAUDE_PLUGIN_ROOT}/scripts/roguestop_lite.py" verify`

Tell the user in one or two sentences whether the hash chain is intact. An intact chain does not rule out records cut from the end. If it reports TAMPERED, explain that a record was changed or removed after it was written, name the record number, and suggest keeping a copy of the file for investigation.
