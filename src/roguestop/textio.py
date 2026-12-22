"""Reading and writing text as UTF-8 everywhere.

On Windows, Python's default is the old code page (cp1252 and friends), while the agents write their
settings and hook events in UTF-8. Left alone, that garbles accents, and fails on emoji and curly quotes.
"""

from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path
from typing import Any


def read_text(path: Path) -> str:
    """The file's text. Raises UnicodeDecodeError, a ValueError, if it isn't UTF-8."""
    return path.read_text(encoding="utf-8-sig")      # Windows PowerShell and Notepad may add a byte order mark


def read_json(path: Path) -> dict[str, Any]:
    text = read_text(path).strip() if path.exists() else ""
    return json.loads(text) if text else {}


def write_json(path: Path, data: dict[str, Any]) -> Path:
    """Write a settings file, keeping its accents and line endings as they were."""
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    try:
        content = text.encode("utf-8")
    except UnicodeEncodeError:      # half of an emoji, which JSON can only hold as an escape
        content = (json.dumps(data, indent=2) + "\n").encode("ascii")
    if path.exists() and b"\r\n" in path.read_bytes():
        content = content.replace(b"\n", b"\r\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def utf8_stdio() -> None:
    """Make stdin, stdout and stderr UTF-8, and never fail on a character that doesn't fit."""
    for stream, errors in ((sys.stdin, "replace"), (sys.stdout, "backslashreplace"), (sys.stderr, "backslashreplace")):
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(encoding="utf-8", errors=errors)
