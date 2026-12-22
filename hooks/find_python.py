"""Make sure the plugin runs on Python 3.10+, even where `python3` is older (macOS ships 3.9).

Must stay parseable by old Pythons: no new syntax here.
"""

import os
import shutil
import sys

TOO_OLD = ("RogueStop is NOT protecting this session: it needs Python 3.10 or newer, and `{0}` is {1}.{2}. "
           "Install a newer Python (for example `brew install python`), then restart Claude Code."
           ).format(sys.executable or "python3", sys.version_info[0], sys.version_info[1])


def ensure():
    """True if this Python will do. Otherwise restart under a newer one, or return False if there is none."""
    if sys.version_info >= (3, 10):
        return True
    if os.name == "nt" or os.environ.get("ROGUESTOP_REEXEC"):
        return False
    for minor in range(19, 9, -1):
        exe = shutil.which("python3.{0}".format(minor)) or _well_known(minor)
        if exe:
            os.environ["ROGUESTOP_REEXEC"] = "1"  # never loop
            try:
                os.execv(exe, [exe] + sys.argv)  # keeps stdin, so the hook event is still there to read
            except OSError:
                continue
    return False


def _well_known(minor):
    # Apps started from the macOS Dock don't get these on PATH: Homebrew, python.org, uv and MacPorts.
    for folder in ("/opt/homebrew/bin", "/usr/local/bin", os.path.expanduser("~/.local/bin"), "/opt/local/bin"):
        exe = os.path.join(folder, "python3.{0}".format(minor))
        if os.access(exe, os.X_OK):
            return exe
    return None
