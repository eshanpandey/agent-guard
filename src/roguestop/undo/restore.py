"""`roguestop undo`: list the snapshots, or put one back. Only a person at a terminal can restore."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import time
from typing import Any

from ..audit import AuditLog
from ..models import ToolCall
from ..report import describe_args
from .store import MAX_BYTES, folder, long_path, prune, snapshots, take
from .targets import Plan

_SHOWN = 30


def _load(identity: str) -> tuple[dict[str, Any], str] | None:
    try:
        raw = (folder() / identity / "manifest.json").read_bytes()
        return json.loads(raw), hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError):
        return None


def _age(seconds: float) -> str:
    if seconds < 5400:
        return f"{int(seconds // 60)} min ago"
    if seconds < 172800:
        return f"{int(seconds // 3600)} h ago"
    return f"{int(seconds // 86400)} days ago"


def _text(value: str) -> str:
    """A path safe to print: no control characters that could redraw the screen."""
    return describe_args({"path": value}, 1000)


def _list(command: str) -> int:
    rows = snapshots()
    if not rows:
        print("Nothing has been saved in the last 7 days.")
        return 0
    for row in rows[-20:]:
        loaded = _load(row["id"])
        if not loaded:
            continue
        m = loaded[0]
        print(f"{row['id']}  {_age(time.time() - row['at']):>11}  {m.get('files', 0)} files"
              + ("  PARTLY saved" if m.get("partial") else ""))
        print(f"          {describe_args(m.get('args'), 150)}\n          in {_text(str(m.get('cwd')))}")
    print(f"\nRestore one from your own terminal: {command} undo <id>")
    return 0


def _state(entry: dict[str, Any]) -> str:
    """"missing", "same", "differs", or why it can't be put back."""
    path = entry["p"]
    if not os.path.isabs(path):
        return "it is not a full path"
    parent = os.path.dirname(path)
    while not os.path.lexists(long_path(parent)):
        parent = os.path.dirname(parent)
    if os.path.normcase(os.path.realpath(parent)) != os.path.normcase(parent):
        return "a folder on the way is now a link"
    try:
        info = os.lstat(long_path(path))
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "it can't be read"
    if entry["t"] == "d":
        return "same" if stat.S_ISDIR(info.st_mode) else "a file is where the folder was"
    if stat.S_ISDIR(info.st_mode):
        return "a folder is where the file was"
    if entry["t"] == "l":
        return "same" if stat.S_ISLNK(info.st_mode) and os.readlink(long_path(path)) == entry["to"] else "differs"
    if not stat.S_ISREG(info.st_mode) or info.st_size != entry["n"]:
        return "differs"
    digest = hashlib.sha256()
    try:
        with open(long_path(path), "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        return "it can't be read"
    return "same" if digest.hexdigest() == entry["h"] else "differs"


def _put(entry: dict[str, Any], data: Any, replace: bool) -> None:
    path = long_path(entry["p"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if entry["t"] == "d":
        os.makedirs(path, exist_ok=True)
        return
    if entry["t"] == "l":
        if replace:
            os.remove(path)
        os.symlink(entry["to"], path, target_is_directory=bool(entry.get("dir")))
        return
    data.seek(entry["o"])
    content = data.read(entry["n"])
    if hashlib.sha256(content).hexdigest() != entry["h"]:
        raise OSError("the saved copy is damaged")
    target = f"{path}.roguestop-{os.getpid()}" if replace else path
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(content)
    os.utime(target, ns=(entry["mt"], entry["mt"]))
    os.chmod(target, entry["m"])
    if replace:
        try:
            if os.name == "nt":
                os.chmod(path, stat.S_IWRITE)      # a read-only file can't be replaced there
            os.replace(target, path)
        finally:
            if os.path.lexists(target):
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
                os.remove(target)


def _at_a_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _ask(question: str, word: str) -> bool:
    print(question)
    try:
        return input(f'Type "{word}" to go ahead: ').strip().lower() == word
    except (EOFError, KeyboardInterrupt):
        return False


def _restore(identity: str) -> int:
    loaded = _load(identity)
    if not loaded:
        print(f"No saved copy has the id {_text(identity)}.")
        return 1
    manifest, digest = loaded
    if not _at_a_terminal():
        print("Only a person can restore files. Run this yourself, in your own terminal.")
        return 1
    logged = [r.get("undo") or {} for r in AuditLog().records()]
    known = [u.get("manifest") for u in logged if u.get("id") == identity]
    shown = _SHOWN
    if known and digest not in known:
        shown = len(manifest["entries"])      # list every path: any of them may be new
        print("WARNING: this saved copy has been changed since it was made. Check each path before going on.")

    states = [(e, _state(e)) for e in manifest["entries"]]
    missing = [e for e, s in states if s == "missing"]
    differs = [e for e, s in states if s == "differs"]
    blocked = [(e, s) for e, s in states if s not in ("missing", "same", "differs")]
    print(f"Saved before: {describe_args(manifest.get('args'), 2000)}\n")
    if manifest.get("partial"):
        print("This copy is PARTIAL: " + "; ".join(manifest.get("why") or []) + "\n")
    for title, rows in (("Gone, to be restored", missing), ("Changed since, replaced only if you say so", differs)):
        if rows:
            print(f"{title} ({len(rows)}):")
            for e in rows[:shown]:
                print("  " + _text(e["p"]))
            if len(rows) > shown:
                print(f"  ...and {len(rows) - shown} more")
    for e, why in blocked[:_SHOWN]:
        print(f"Left alone, {why}: {_text(e['p'])}")
    if not missing and not differs:
        print("Nothing to restore: every saved file is there, unchanged.")
        return 1 if blocked else 0

    todo: list[tuple[dict[str, Any], bool]] = []
    if missing and _ask(f"\nRestore the {len(missing)} missing?", "yes"):
        todo += [(e, False) for e in missing]
    if differs and _ask(f"\nReplace the {len(differs)} changed with the saved versions? "
                        "The versions there now are saved first.", "overwrite"):
        current = Plan(paths={e["p"]: False for e in differs})
        kept = take(current, ToolCall("undo", {"command": f"roguestop undo {identity}"}, cwd=manifest.get("cwd")))
        sizes = sum(os.path.getsize(long_path(e["p"])) for e in differs if os.path.isfile(long_path(e["p"])))
        if not kept or kept["status"] != "saved":
            print(f"The current versions could not all be saved ({sizes >> 20} MB, limit {MAX_BYTES >> 20} MB). Nothing replaced.")
        else:
            print(f"Current versions saved as {kept['id']}.")
            todo += [(e, True) for e in differs]
    if not todo:
        print("Nothing changed.")
        return 1

    done, failed = 0, []
    with open(folder() / identity / "files.bin", "rb") as data:
        for e, replace in sorted(todo, key=lambda t: (t[0]["t"] != "d", t[0]["p"])):
            try:
                _put(e, data, replace)
                done += e["t"] != "d"
            except OSError as exc:
                failed.append(f"{_text(e['p'])}: {exc.strerror or exc}")
    for e, _ in todo:      # folder permissions last, or a read-only folder would refuse its own files
        if e["t"] == "d":
            try:
                os.chmod(long_path(e["p"]), e["m"])
            except OSError:
                pass
    print(f"Restored {done} file{'' if done == 1 else 's'}.")
    for line in failed:
        print("FAILED " + line)
    return 1 if failed else 0


def run(identity: str | None = None, command: str = "") -> int:
    """`roguestop undo`, shared by the full and the plugin's command line. Returns an exit code."""
    from ..allow import _command

    try:
        prune()
    except OSError:
        pass
    return _restore(identity.lower()) if identity else _list(command or _command())
