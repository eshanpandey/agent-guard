"""A second chance: copy what a call would delete or overwrite, before it runs.

`before` is the only entry point for the hook. It never changes the verdict, and what it reports is
only what it really wrote: see targets.py (what would be lost), store.py (the copies and their
limits) and restore.py (`roguestop undo`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..audit import home_is_users

if TYPE_CHECKING:
    from ..detectors import Context

__all__ = ["before", "describe"]


def before(ctx: "Context") -> dict[str, Any] | None:
    """Copy what `ctx.call` would delete or overwrite. None when there is nothing to copy."""
    from .targets import plan

    if not ctx.call.cwd:        # an API or proxy call with no folder: the files may not even be on this machine
        return None
    wanted = plan(ctx)
    if not wanted:
        return None
    if not home_is_users(ctx.call.cwd):
        return {"status": "none", "why": ["ROGUESTOP_HOME is inside the project"]}
    from .store import take
    return take(wanted, ctx.call)


def describe(info: dict[str, Any]) -> str:
    """One sentence for the prompt. It says "saved" only for files that were written."""
    from ..allow import _command

    why = "; ".join(info.get("why") or [])
    status, files = info.get("status"), int(info.get("files") or 0)
    count = f"{files} file{'' if files == 1 else 's'}"
    if status == "saved":
        left = f", leaving out {why}" if why else ""
        return f". Undo: saved a copy of {count} first{left} (`{_command()} undo {info.get('id')}`)"
    if status == "partial":
        return f". Undo: only PARTLY saved ({count}; {why}). `{_command()} undo {info.get('id')}` restores only those"
    return f". Undo: NOT saved ({why})" if why else ""
