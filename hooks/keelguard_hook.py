#!/usr/bin/env python3
"""Claude Code hook entry point for the Keelguard plugin.

Runs on the standard library alone: it loads the keelguard package bundled
with the plugin (src/), so `/plugin install` needs no pip step. PyYAML, if
present, is used for policy files; without it a simple YAML subset is read.
Fails open: if Keelguard itself breaks, the tool call goes ahead.
"""

import os
import sys

ROOT = os.environ.get("CLAUDE_PLUGIN_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

if sys.version_info < (3, 10):
    sys.stderr.write("keelguard: Python 3.10+ is required; allowing call\n")
    sys.exit(0)

try:
    from keelguard.integrations.claude_code import run_hook
except Exception as exc:  # fail open
    sys.stderr.write(f"keelguard: could not load ({exc}); allowing call\n")
    sys.exit(0)

sys.exit(run_hook())
