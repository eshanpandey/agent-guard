"""The copies: one folder per snapshot, under `~/.roguestop/undo`, readable only by the user.

`files.bin` holds the file contents one after another and `manifest.json` says what goes where.
One data file instead of a tree keeps the hook fast (creating files is what costs, above all on
Windows) and unusual names never have to be spelled twice.

Nothing here follows a link out of what is being copied, and nothing is opened that isn't a plain
file. The limits below are what keeps the hook quick; see scripts/undo_bench.py.
"""

from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from ..audit import ensure_home, home, redact
from ..models import ToolCall
from .targets import GitJob, Plan

MAX_SECONDS = 1.0                    # spent copying, per call
MAX_BYTES = 100 * 1024 * 1024        # per snapshot
MAX_FILE = 50 * 1024 * 1024          # one larger file is left out
MAX_FILES = 3000                     # files, folders and links per snapshot
KEEP_SECONDS = 7 * 86400
KEEP_BYTES = 500 * 1024 * 1024       # all snapshots together
KEEP_COUNT = 300
_CHUNK = 1024 * 1024
_ID = re.compile(r"[0-9a-f]{8}")
_REBUILT = {"node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox"}


def folder() -> Path:
    return home() / "undo"


def long_path(path: str) -> str:
    """Windows refuses paths over 260 characters unless they are written this way."""
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    full = os.path.abspath(path)
    return "\\\\?\\UNC\\" + full[2:] if full.startswith("\\\\") else "\\\\?\\" + full


def is_junction(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & 0x400) and not stat.S_ISLNK(info.st_mode)


def rebuildable(path: str, name: str) -> bool:
    """A folder that a tool makes again: never worth the time."""
    if name in _REBUILT:
        return True
    return os.path.isfile(os.path.join(path, "pyvenv.cfg")) or os.path.isfile(os.path.join(path, "CACHEDIR.TAG"))


class _Full(Exception):
    pass


class _Snapshot:
    def __init__(self, data: Any, deadline: float) -> None:
        self.data, self.deadline = data, deadline
        self.entries: list[dict[str, Any]] = []
        self.seen: set[str] = set()
        self.bytes = 0
        self.files = 0
        self.missed: dict[str, int] = collections.Counter()   # reason -> how many
        self.rebuilt: set[str] = set()
        self.stopped = ""                                    # a limit that ended the copy early
        self.own = os.path.realpath(home())

    def check(self) -> None:
        if len(self.entries) >= MAX_FILES:
            raise _Full(f"over the limit of {MAX_FILES} files")
        if time.monotonic() > self.deadline:
            raise _Full(f"over the time limit of {MAX_SECONDS:g} s")

    def add(self, root: str, follow: bool) -> None:
        """Copy `root` and, for a folder, everything in it."""
        if follow:
            root = os.path.realpath(root)
        else:       # the folders above are resolved, the thing itself is not
            root = os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(root))), os.path.basename(os.path.abspath(root)))
        if os.path.normcase(root + os.sep).startswith(os.path.normcase(self.own + os.sep)):
            return
        queue = collections.deque([(root, os.path.basename(root), True)])
        while queue:
            path, name, top = queue.popleft()
            if path in self.seen:
                continue
            self.seen.add(path)
            try:
                info = os.lstat(long_path(path))
                if stat.S_ISLNK(info.st_mode):
                    self.check()
                    self.entries.append({"p": path, "t": "l", "to": os.readlink(long_path(path)),
                                         "dir": os.path.isdir(long_path(path))})
                elif stat.S_ISDIR(info.st_mode):
                    if is_junction(info):
                        self.missed["Windows junctions"] += 1
                    elif rebuildable(path, name):
                        self.rebuilt.add(name)
                    elif os.path.normcase(path) != os.path.normcase(self.own):
                        self.check()
                        self.entries.append({"p": path, "t": "d", "m": stat.S_IMODE(info.st_mode)})
                        cut = False
                        with os.scandir(long_path(path)) as inside:
                            for e in inside:
                                queue.append((os.path.join(path, e.name), e.name, False))
                                if len(queue) > MAX_FILES * 4 or time.monotonic() > self.deadline:
                                    cut = True
                                    break
                        self.check()
                        if cut:
                            self.stopped = f"over the limit of {MAX_FILES} files"
                elif stat.S_ISREG(info.st_mode):
                    self.check()
                    self.file(path, info)
                elif top:
                    self.missed["not a plain file"] += 1
            except OSError:
                self.missed["could not be read"] += 1

    def file(self, path: str, info: os.stat_result) -> None:
        if info.st_size > MAX_FILE:
            self.missed[f"files over {MAX_FILE >> 20} MB"] += 1
            return
        if self.bytes + info.st_size > MAX_BYTES:
            self.missed[f"over the limit of {MAX_BYTES >> 20} MB"] += 1
            return
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(long_path(path), flags)
        start, digest, size = self.data.tell(), hashlib.sha256(), 0
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a plain file")
            while chunk := os.read(fd, _CHUNK):
                size += len(chunk)
                if size > MAX_FILE or self.bytes + size > MAX_BYTES:
                    self.missed["files that grew while being read"] += 1
                    return self._drop(start)
                if time.monotonic() > self.deadline:
                    raise _Full(f"over the time limit of {MAX_SECONDS:g} s")
                digest.update(chunk)
                self.data.write(chunk)
        except BaseException:
            self._drop(start)
            raise
        finally:
            os.close(fd)
        self.entries.append({"p": path, "t": "f", "o": start, "n": size, "h": digest.hexdigest(),
                             "m": stat.S_IMODE(info.st_mode), "mt": info.st_mtime_ns})
        self.bytes += size
        self.files += 1

    def _drop(self, start: int) -> None:
        self.data.seek(start)
        self.data.truncate()

    def why(self) -> list[str]:
        out = [f"{n} left out: {reason}" for reason, n in self.missed.items()]
        return ([self.stopped] if self.stopped else []) + out


# -- git ------------------------------------------------------------------------
def _git_binary(cwd: str) -> str | None:
    """git from PATH, never one lying in the folder the command runs in."""
    name = "git.exe" if os.name == "nt" else "git"
    for place in os.environ.get("PATH", "").split(os.pathsep):
        path = os.path.join(place, name)
        if os.path.isabs(path) and os.path.isfile(path) and os.access(path, os.X_OK) \
                and not os.path.realpath(path).startswith(os.path.realpath(cwd) + os.sep):
            return path
    return None


def _run_git(git: str, job: GitJob, deadline: float, extra: list[str], *args: str) -> bytes:
    """Read-only: no index refresh, and nothing the repository's config names gets run."""
    cmd = [git, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", *extra, *args]
    env = {**os.environ, "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"}
    left = max(deadline - time.monotonic(), 0.05)
    done = subprocess.run(cmd, cwd=job.folder, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=left)
    if done.returncode not in (0, 1):
        raise OSError(done.stderr.decode("utf-8", "replace").strip().splitlines()[-1][:120] if done.stderr else "git failed")
    return done.stdout


def git_files(job: GitJob, deadline: float) -> list[str]:
    """The files whose contents `job` would throw away."""
    git = _git_binary(job.folder)
    if not git:
        raise OSError("git was not found")
    try:
        top = os.fsdecode(_run_git(git, job, deadline, [], "rev-parse", "--show-toplevel")).strip()
    except OSError as exc:
        if "not a git repository" in str(exc):
            return []       # the command will fail too
        raise
    if not top:
        return []
    # A repository can name programs for git to run on file contents. Switch those off before asking.
    names = _run_git(git, job, deadline, [], "config", "-z", "--name-only", "--get-regexp", r"^filter\.")
    off: list[str] = []
    for name in filter(None, names.split(b"\0")):
        key = os.fsdecode(name)
        if "=" in key:      # `-c` would read it as another setting and leave the filter on
            raise OSError("a filter in the repository's config can't be switched off")
        off += ["-c", key + ("=false" if key.endswith(".required") else "=")]
    args = ["status", "--porcelain=v1", "-z", "--no-renames", "--ignore-submodules=all",
            "--untracked-files=all" if job.untracked or job.ignored else "--untracked-files=no"]
    if job.ignored:
        args.append("--ignored=matching")
    out = []
    for row in _run_git(git, job, deadline, off, *args, "--", *job.specs).split(b"\0"):
        if len(row) < 4:
            continue
        code, name = row[:2], row[3:]
        wanted = job.untracked if code == b"??" else job.ignored if code == b"!!" else job.modified
        if wanted:
            text = name.decode("utf-8", "surrogateescape") if os.name == "nt" else os.fsdecode(name)
            out.append(os.path.join(os.path.normpath(top), os.path.normpath(text)))
    return out


# -- taking a snapshot -------------------------------------------------------------
def take(plan: Plan, call: ToolCall) -> dict[str, Any] | None:
    deadline = time.monotonic() + MAX_SECONDS
    ensure_home(folder())
    identity = secrets.token_hex(4)
    tmp = folder() / f".tmp-{identity}"
    tmp.mkdir(mode=0o700)
    failed: list[str] = []
    try:
        fd = os.open(tmp / "files.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as data:
            snap = _Snapshot(data, deadline)
            roots = list(plan.paths.items())
            for job in plan.git:
                try:
                    roots += [(p, False) for p in git_files(job, deadline)]
                except subprocess.TimeoutExpired:
                    failed.append("git took too long to list the changes")
                except OSError as exc:
                    failed.append(f"git could not list the changes: {exc}")
            try:
                for path, follow in roots:
                    if os.path.lexists(long_path(path)):     # a file git lists as deleted has nothing to save
                        snap.add(path, follow)
            except _Full as full:
                snap.stopped = str(full)
            except OSError as exc:       # a full disk, say: what is already listed was written
                snap.stopped = f"writing failed: {exc.strerror or exc}"
        why = snap.why() + failed
        if plan.unknown:
            why.append("part of what it changes is only known when it runs")
        if plan.cut:
            why.append("too many files to look through them all")
        rebuilt = ", ".join(sorted(snap.rebuilt))
        if not snap.entries:
            if rebuilt and not why:
                why = [f"{rebuilt} can be rebuilt"]
            return {"status": "none", "why": why} if why else None
        if not why and rebuilt:
            why_saved = [f"{rebuilt} (can be rebuilt)"]
        else:
            why_saved = why
        manifest = {"v": 1, "id": identity, "at": time.time(), "tool": call.tool, "args": redact(call.args),
                    "cwd": call.cwd, "partial": bool(why), "why": why_saved, "files": snap.files, "entries": snap.entries}
        text = json.dumps(manifest, default=str).encode("ascii")
        fd = os.open(tmp / "manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(text)
        _rename(tmp, folder() / identity)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
    try:
        prune(keep=identity)
    except OSError:
        pass
    return {"id": identity, "status": "partial" if why else "saved", "files": snap.files, "bytes": snap.bytes,
            "why": why_saved, "manifest": hashlib.sha256(text).hexdigest()}


def _rename(src: Path, dest: Path) -> None:
    for attempt in range(5):
        try:
            os.replace(src, dest)
            return
        except PermissionError:     # Windows: a virus scanner can hold a new file for a moment
            if attempt == 4:
                raise
            time.sleep(0.05)


def snapshots() -> list[dict[str, Any]]:
    """Each snapshot's id, size and age, oldest first."""
    out = []
    try:
        with os.scandir(folder()) as entries:
            for e in entries:
                try:
                    if _ID.fullmatch(e.name):
                        made = os.stat(os.path.join(e.path, "manifest.json"))
                        size = os.stat(os.path.join(e.path, "files.bin")).st_size + made.st_size
                        out.append({"id": e.name, "at": made.st_mtime, "size": size})
                    elif e.name.startswith(".tmp-") and time.time() - e.stat().st_mtime > 3600:
                        shutil.rmtree(e.path, ignore_errors=True)    # left by a hook that was killed
                except OSError:
                    continue
    except OSError:
        return []
    return sorted(out, key=lambda s: s["at"])


def prune(keep: str = "") -> None:
    """Delete snapshots past their age, then the oldest until the rest fit. `keep` stays."""
    rows = snapshots()
    total, count, now = sum(s["size"] for s in rows), len(rows), time.time()
    for half in folder().glob(".tmp-*"):     # left by a hook that was stopped in the middle of a copy
        try:
            if now - half.stat().st_mtime > 600:
                shutil.rmtree(half, ignore_errors=True)
        except OSError:
            pass
    for s in rows:
        if s["id"] == keep or (now - s["at"] <= KEEP_SECONDS and total <= KEEP_BYTES and count <= KEEP_COUNT):
            continue
        shutil.rmtree(folder() / s["id"], ignore_errors=True)
        total, count = total - s["size"], count - 1
