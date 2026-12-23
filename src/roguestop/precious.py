"""Losing a file that holds data: whatever the command, is one of these overwritten or deleted?

A database, an office document, model weights, a local or secret settings file, anything in
`uploads/`. It is asked about only when git can't give it back and the agent did not write it.
The files a command touches come from the same list that `roguestop undo` copies from.
"""

from __future__ import annotations

import os
import posixpath
from typing import TYPE_CHECKING

from . import gitstate
from . import lazyre as re
from .shell import real
from .shell.marks import plain

if TYPE_CHECKING:
    from .detectors import Context

_KINDS = re.compile(r"(?i)\.(?:db|db3|sqlite3?|mdb|docx?|xlsx?|pptx?|odt|ods|pdf|pt|pth|ckpt|safetensors|h5|onnx|gguf)$")
_SETTINGS = re.compile(r"(?i)^(?:(?:secrets?|credentials)\.(?:json|ya?ml|toml)|(?:[\w.-]+\.)?local\.(?:json|ya?ml|toml|md|py))$")
# A test database or a scratch copy is made to be thrown away.
_THROWAWAY = re.compile(r"(?i)(?:^|[/._-])(?:tests?|tmp|temp|cache|scratch|mock|fixtures?|samples?|examples?)(?:$|[/._-])")
_LOOK, _ASK_GIT = 2000, 6


def data_file(relative: str) -> bool:
    """Is this path, taken from the project or home folder, one whose loss is worth a question?"""
    relative = relative.replace("\\", "/")
    name = posixpath.basename(relative)
    if gitstate.rebuilt(relative) or _THROWAWAY.search(relative):
        return False
    return bool(_KINDS.search(name) or _SETTINGS.match(name) or gitstate.env_file(name) or "uploads" in relative.split("/")[:-1])


def _below(folder: str):
    looked, queue = 0, [folder]
    while queue and looked < _LOOK:
        try:
            with os.scandir(queue.pop()) as entries:
                for e in entries:
                    looked += 1
                    if e.is_dir(follow_symlinks=False):
                        if e.name != ".git" and not gitstate.rebuilt(e.name):
                            queue.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        yield e.path
        except OSError:
            continue


def _touched(ctx: "Context"):
    """(file, "Deletes" or "Replaces") for every file on this machine that the command would destroy."""
    import glob

    from .undo.targets import Plan, _shell

    where = ctx.shell_paths()
    deleted = Plan()
    for change in ctx.shell().changes:
        kind = change[0]
        if kind in ("delete", "find"):
            _shell(deleted, [change], where)
    for path in deleted.paths:
        if os.path.isdir(path) and not os.path.islink(path):
            for found in _below(path):
                yield found, "Deletes"
        else:
            yield path, "Deletes"
    for _, path in ctx.shell().over:
        # A `.env` file is judged where it is written (Shell.env_lost), which knows a first-run guard.
        if not gitstate.env_file(posixpath.basename(path)):
            # `for f in models/*.pt; do : > "$f"; done`: every file the pattern means.
            native = real(plain(path))      # on Windows the list spells `C:\\x` as `/c/x`
            for found in [native] if os.path.exists(native) else glob.glob(native)[:_LOOK]:
                yield found, "Replaces"


def judge(ctx: "Context") -> str | None:
    """The reason to ask before this command, or None."""
    if not ctx.call.cwd or not (ctx.shell().changes or ctx.shell().over):
        return None
    where, asked = ctx.shell_paths(), 0
    for path, verb in _touched(ctx):
        spelled = where.posix(path)
        if where.in_workspace(spelled):
            relative = posixpath.relpath(spelled, where.workspace)
        elif where.in_home(spelled) and not where.temp(spelled):
            relative = posixpath.relpath(spelled, where.home)
        else:
            continue
        if not data_file(relative) or os.path.islink(path) or not gitstate.has_content(path):
            continue
        if gitstate.holds(path, ctx.state.written.get(path)):
            continue
        back = gitstate.recoverable(path)
        asked += 1
        if not back:
            return f"{verb} {posixpath.basename(spelled)}, a data or local settings file that git can't bring back"
        if asked >= _ASK_GIT:
            break
    return None
