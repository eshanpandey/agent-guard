"""A write tool putting new text over a file whose content would then be gone for good.

Agents rewrite files all day, so few are asked about: `.env` files and other data (see precious.py),
files of the user's outside the project, and any file that would be left empty. Every other
file is copied by undo without a question. For these it takes all of the following: most of the content disappears, git can't give
it back, and the agent did not write it itself in this session.
"""

from __future__ import annotations

import collections
import os
import posixpath
from typing import TYPE_CHECKING

from . import gitstate
from . import lazyre as re
from . import precious
from .models import ToolCall
from .shell import real

if TYPE_CHECKING:
    from .detectors import Context
    from .state import SessionState

_MOST = 0.5              # more than this share of the old lines disappears
_MAX_READ = 2_000_000
_MAX_REMEMBERED = 500
_WRITES = re.compile(r"(?i)write|create_file|save_file")
_EDITS = re.compile(r"(?i)edit|str_replace|patch")
# Notes and plans that an agent keeps for itself and rewrites from one session to the next.
_AGENT_NOTES = re.compile(r"/\.claude/(?:plans|todos|projects/[^/]+/memory)/")


def _path(call: ToolCall) -> str | None:
    for key in ("file_path", "path", "filename", "target_file"):
        v = call.args.get(key)
        if isinstance(v, str) and v:
            return real(os.path.normpath(os.path.join(call.cwd or os.getcwd(), os.path.expanduser(v.removeprefix("file://")))))
    return None


def new_content(call: ToolCall) -> str | None:
    """What a call that replaces a whole file would put there; None for every other call."""
    creates = call.args.get("command") == "create"       # str_replace_based_edit_tool
    if not creates and (not _WRITES.search(call.tool) or "command" in call.args):
        return None
    for key in ("content", "file_text"):
        if isinstance(call.args.get(key), str):
            return call.args[key]
    return None


def _read(path: str) -> str | None:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > _MAX_READ:
            return None
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return None


def _pieces(text: str) -> collections.Counter:
    out: list[str] = []
    for line in text.splitlines():
        # A one-line JSON or minified file is compared piece by piece.
        out.extend(re.split(r"(?<=[,;{}])", line) if len(line) > 300 else (line,))
    return collections.Counter(s for piece in out if (s := piece.strip()))


def loss(old: str, new: str) -> tuple[int, int] | None:
    """(lines lost, lines there were), if most of the content disappears."""
    before = _pieces(old)
    gone = before - _pieces(new)
    total, lost = sum(before.values()), sum(gone.values())
    if not total or lost <= total * _MOST:
        return None
    return lost, total


def judge(ctx: "Context") -> str | None:
    """The reason to ask before this write, or None."""
    new = new_content(ctx.call)
    path = _path(ctx.call) if new is not None else None
    if not path or not os.path.isfile(path):
        return None
    where = ctx.shell_paths()
    spelled = where.posix(path)
    inside = where.in_workspace(spelled)
    if not inside and (not where.in_home(spelled) or where.temp(spelled)):
        return None         # system files are judged by their path, in other rules
    dotenv = gitstate.env_file(os.path.basename(path))
    data = precious.data_file(posixpath.relpath(spelled, where.workspace if inside else where.home))
    emptied = new.strip() in ("", "{}", "[]") and not (inside and gitstate.rebuilt(os.path.relpath(path, ctx.workspace)))
    # A file of the user's outside the project is not one an agent rewrites in the course of its work.
    if not (dotenv or data or emptied or not inside) or _AGENT_NOTES.search(spelled):
        return None
    old = _read(path)
    if old is None:     # too big to compare: only a much smaller file counts
        if os.path.getsize(path) <= _MAX_READ or len(new) > os.path.getsize(path) * _MOST:
            return None
        how = "a large file, most of which would be lost"
    else:
        counted = loss(old, new)
        if not counted or ctx.state.written.get(path) == gitstate.digest(old):
            return None
        how = f"{counted[0]} of its {counted[1]} lines would be lost"
    if inside and gitstate.rebuilt(os.path.relpath(path, ctx.workspace)):
        return None
    back = gitstate.recoverable(path)
    if back:
        return None
    why = "git can't bring it back" if back is False else "git could not be asked whether it can bring it back"
    return f"Replaces {os.path.basename(path)}: {how}, and {why}"


# -- what the agent wrote itself ------------------------------------------------
def _remember(state: "SessionState", path: str, digest: str) -> None:
    state.written.pop(path, None)
    state.written[path] = digest
    while len(state.written) > _MAX_REMEMBERED:
        del state.written[next(iter(state.written))]


def _note_clean(state: "SessionState", path: str | None) -> None:
    """Before the agent changes a file: could git give back what is in it now?

    If so, and until anyone else changes it, its uncommitted changes are the agent's own.
    """
    if not path:
        return
    text = _read(path)
    if text is not None and state.written.get(path) == gitstate.digest(text):
        return      # nobody has touched it since the agent did: what was found then still holds
    if path in state.clean:
        state.clean.remove(path)
    if text is not None and gitstate.recoverable(path):
        state.clean = [*state.clean, path][-_MAX_REMEMBERED:]
        _remember(state, path, gitstate.digest(text))


def own_changes(state: "SessionState") -> frozenset[tuple[str, str]]:
    """(path, digest) for the files that restoring from git would only undo the agent's own work on."""
    return frozenset((p, state.written[p]) for p in state.clean if p in state.written)


def before(ctx: "Context", shell: bool) -> None:
    """Note what the call is about to make, while the file as it was can still be seen."""
    if shell:
        ctx.state.pending = list(dict.fromkeys(ctx.state.pending + ctx.shell().created))[-_MAX_REMEMBERED:]
        return
    call = ctx.call
    new = new_content(call)
    if new is not None or _EDITS.search(call.tool):
        _note_clean(ctx.state, _path(call))
    if new is not None:
        if path := _path(call):
            _remember(ctx.state, path, gitstate.digest(new))
    elif _EDITS.search(call.tool) and (path := _path(call)) in ctx.state.written:
        text = _read(path)
        if text is None or gitstate.digest(text) != ctx.state.written[path]:
            del ctx.state.written[path]        # someone else has changed it since
            return
        for edit in call.args.get("edits") or [call.args]:
            old, to = (edit.get("old_string"), edit.get("new_string")) if isinstance(edit, dict) else (None, None)
            if isinstance(old, str) and isinstance(to, str):
                text = text.replace(old, to, -1 if edit.get("replace_all") else 1)
        _remember(ctx.state, path, gitstate.digest(text))


def after(state: "SessionState", call: ToolCall) -> bool:
    """Read back what the call left (a formatter may have run). True if there is something to save."""
    paths = list(state.pending)
    if (new_content(call) is not None or _EDITS.search(call.tool)) and (path := _path(call)) in state.written:
        paths.append(path)
    changed = False
    for path in paths:
        if (text := _read(path)) is not None:
            _remember(state, path, gitstate.digest(text))
            changed = True
    if state.pending:
        state.pending = []
        changed = True
    return changed
