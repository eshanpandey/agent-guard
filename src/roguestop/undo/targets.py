"""Which files and folders a call would delete or overwrite, and which git changes it would discard."""

from __future__ import annotations

import collections
import fnmatch
import glob
import os
import re
import stat
import time
from dataclasses import dataclass, field

from ..detectors import Context, changed_paths, is_file_write, is_shell, sql_text
from ..shell.marks import GLOBS, UNKNOWN, US, plain
from ..shell.paths import Paths, real
from . import archive

_MAX_MATCHES = 2000
_FIND_ENTRIES = 20_000
_FIND_SECONDS = 0.3
_LIST_SECONDS = 0.3        # reading the names in a zip or tar


@dataclass
class GitJob:
    folder: str                                  # where the command runs
    specs: list[str] = field(default_factory=list)   # empty: the whole repository
    modified: bool = True
    untracked: bool = False
    ignored: bool = False


@dataclass
class Plan:
    paths: dict[str, bool] = field(default_factory=dict)   # path -> follow it if it is a link
    git: list[GitJob] = field(default_factory=list)
    unknown: bool = False       # something it changes is only known when it runs
    cut: bool = False           # more files than are looked at

    def __bool__(self) -> bool:
        return bool(self.paths or self.git or self.unknown or self.cut)

    def add(self, path: str | None, follow: bool = False) -> None:
        try:
            mode = os.lstat(path).st_mode if path else 0
        except (OSError, ValueError):
            return
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode):   # not /dev/null
            self.paths[path] = self.paths.get(path, False) or follow


def plan(ctx: Context) -> Plan:
    out = Plan()
    call = ctx.call
    if is_shell(call) and not sql_text(call):
        analysis = ctx.shell()
        _shell(out, analysis.changes, Paths(ctx.workspace, real(call.cwd or ctx.workspace)))
        out.unknown = out.unknown or (bool(out) and not analysis.complete)
    elif re.search(r"(?i)delete|remove|trash", call.tool) or (is_file_write(call) and re.search(r"(?i)write|create", call.tool)) \
            or (call.args.get("command") == "create" and isinstance(call.args.get("file_text"), str)):
        # A tool that deletes a file, or writes a whole new one over it. Small edits are left alone.
        for p in changed_paths(call):
            out.add(ctx.absolute(p), follow=is_file_write(call))
    elif call.args.get("patch"):
        for p in re.findall(r"^\*\*\* Delete File: (.+)$", str(call.args["patch"]), re.M):
            out.add(ctx.absolute(p.strip()))
    return out


# -- shell commands ------------------------------------------------------------
def _shell(out: Plan, changes: list[tuple], paths: Paths) -> None:
    for kind, cwds, *what in changes:
        out.cut = out.cut or kind == "more"
        for cwd in cwds or (None,):
            if kind == "delete":
                _delete(out, paths, what[0], cwd, what[1])
            elif kind == "write":
                for p, _ in _expand(out, paths, what[0], cwd):
                    if not os.path.isdir(p):
                        _add(out, paths, p, follow=True)
            elif kind in ("move", "copy"):
                _overwrite(out, paths, kind, what[0], what[1], cwd)
            elif kind == "git":
                _git(out, paths, what[0], cwd)
            elif kind == "find":
                _find(out, paths, what[0], what[1], cwd)
            elif kind == "unpack":
                _unpack(out, paths, *what, cwd=cwd)


def _delete(out: Plan, paths: Paths, spelled: str, cwd: str | None, recursive: bool) -> None:
    if spelled.endswith("/" + US):      # "whatever the search finds in there"
        spelled, recursive = spelled[:-2] or "/", True      # so copy all of it
    for p, follow in _expand(out, paths, spelled, cwd):
        # `rm dir` without -r fails and loses nothing. On Windows `del dir` empties it.
        if recursive or os.name == "nt" or os.path.islink(p) or not os.path.isdir(p):
            _add(out, paths, p, follow)


def _find(out: Plan, paths: Paths, roots: list[str], names: list[str], cwd: str | None) -> None:
    """What under `roots` matches every `-name`."""
    queue = collections.deque(p for r in roots for p, _ in _expand(out, paths, r, cwd))
    looked, deadline = 0, time.monotonic() + _FIND_SECONDS
    while queue:
        try:
            with os.scandir(queue.popleft()) as entries:
                for e in entries:
                    looked += 1
                    if looked > _FIND_ENTRIES or time.monotonic() > deadline:
                        out.cut = True
                        return
                    if all(fnmatch.fnmatch(e.name, n) for n in names):
                        _add(out, paths, e.path)
                    elif e.is_dir(follow_symlinks=False) and e.name != "node_modules":
                        queue.append(e.path)
        except OSError:
            continue


def _add(out: Plan, paths: Paths, path: str, follow: bool = False) -> None:
    """Scratch files in a temp folder outside the project are not worth the room."""
    spelled = path.replace("\\", "/")
    if paths.temp(spelled) and not paths.in_workspace(spelled):
        return
    out.add(path, follow)


def _native(path: str) -> str | None:
    """The interpreter's `/c/x` spelling as this system's path. None if it names nothing here."""
    if os.name != "nt":
        return path
    if m := re.match(r"/([A-Za-z])(?=/|$)", path):
        return m.group(1).upper() + ":" + (path[2:] or "/")
    return None


def _expand(out: Plan, paths: Paths, spelled: str, cwd: str | None) -> list[tuple[str, bool]]:
    """The files on this machine that `spelled` stands for, each with "follow a link" (`x/`)."""
    if not spelled:
        return []
    if any(c in UNKNOWN for c in spelled):
        out.unknown = True
        return []
    follow = spelled.endswith("/") and spelled != "/"
    full = paths.resolve(spelled, cwd)
    if full is None:
        out.unknown = True
        return []
    native = _native(full)
    if native is None:
        return []
    if not any(c in GLOBS for c in native):
        return [(plain(native), follow)]
    pattern = "".join(plain(c) if c in GLOBS else glob.escape(plain(c)) for c in native)
    cut: list[bool] = []
    found = _match(pattern, cut)
    out.cut = out.cut or bool(cut)
    return [(p, follow) for p in found]


def _match(pattern: str, cut: list[bool]) -> list[str]:
    """Like the shell: `*` skips dot files (not on Windows) and never crosses a folder."""
    head, *parts = pattern.split("/")
    found = [head + "/"]
    for part in parts:
        literal = re.sub(r"\[([*?\[])\]", r"\1", part)
        if not glob.has_magic(re.sub(r"\[[*?\[]\]", "", part)):
            found = [os.path.join(f, literal) for f in found if os.path.lexists(os.path.join(f, literal))]
            continue
        matches: list[str] = []
        for folder in found:
            try:
                with os.scandir(folder) as entries:
                    matches += [e.path for e in entries if fnmatch.fnmatch(e.name, part)
                                and (os.name == "nt" or part.startswith(".") or not e.name.startswith("."))]
            except OSError:
                pass
        found = matches[:_MAX_MATCHES]
        if len(matches) > _MAX_MATCHES:
            cut.append(True)
    return found


def _overwrite(out: Plan, paths: Paths, kind: str, sources: list[str], dest: str, cwd: str | None) -> None:
    """mv and cp: what is lost is what was already at the destination."""
    targets = _expand(out, paths, dest, cwd)
    if len(targets) != 1:
        return
    to = targets[0][0]
    for source in sources:
        for src, _ in _expand(out, paths, source, cwd):
            if os.path.isdir(to):
                name = os.path.basename(src.rstrip("/\\"))
                if name not in ("", ".", ".."):
                    _add(out, paths, os.path.join(to, name))
                else:
                    _add(out, paths, to)
            else:
                _add(out, paths, to, follow=kind == "copy")
            if kind == "move" and paths.loses(source, dest, cwd):     # thrown in /dev/null or temp
                _add(out, paths, src)


def _unpack(out: Plan, paths: Paths, zipped: bool, spelled: str | None, into: str, strip: int, junk: bool,
            cwd: str | None) -> None:
    """unzip and tar: what is lost is what already sits where a file inside would land."""
    folders = _expand(out, paths, into, cwd)
    if len(folders) != 1 or not os.path.isdir(folders[0][0]):
        return      # a new folder has nothing in it to lose
    folder = folders[0][0]
    # Archive names are relative to the folder, so `tar -C d -f a.tar` still reads a.tar from where it runs.
    found = _expand(out, paths, spelled, cwd) if spelled else []
    if len(found) != 1 and spelled and zipped:      # `unzip app`, which means app.zip
        found = _expand(out, paths, spelled + ".zip", cwd)
    if len(found) != 1:
        out.unknown = True
        return
    path = found[0][0]
    if zipped and not os.path.exists(path):
        path += ".zip"
    try:
        inside, whole = archive.names(path, zipped, _LIST_SECONDS)
    except OSError:     # downloaded or built by an earlier part of the same command
        out.unknown = True
        return
    out.cut = out.cut or not whole
    for name in inside:
        parts = [p for p in name.split("/") if p not in ("", ".")]
        parts = parts[-1:] if junk else parts[strip:]
        if parts and ".." not in parts:
            _add(out, paths, os.path.join(folder, *parts), follow=True)


# -- git -----------------------------------------------------------------------
_VALUE_OPTIONS = {"-c", "--git-dir", "--namespace", "--config-env", "--attr-source", "--super-prefix"}


def _git(out: Plan, paths: Paths, args: list[str], cwd: str | None) -> None:
    folder, i = cwd, 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a in ("-C", "--work-tree") and i + 1 < len(args):
            folder = None if any(c in UNKNOWN for c in args[i + 1]) else paths.resolve(plain(args[i + 1]), folder)
            i += 2
        elif a.startswith("--work-tree="):
            folder = paths.resolve(plain(a.split("=", 1)[1]), folder)
            i += 1
        else:
            i += 2 if a in _VALUE_OPTIONS else 1
    if i >= len(args):
        return
    sub, rest = plain(args[i]), args[i + 1:]
    cut = rest.index("--") if "--" in rest else len(rest)
    flags = [plain(a) for a in rest[:cut] if a.startswith("-") and a != "-"]
    words = [a for a in rest[:cut] if not a.startswith("-")]
    after = rest[cut + 1:]

    def has(short: str, *long: str) -> bool:
        return any((f.startswith("--") and len(f) > 3 and any(n.startswith(f) for n in long)) or
                   (not f.startswith("--") and short and short in f[1:]) for f in flags)

    job = None
    if sub == "reset" and has("", "--hard", "--merge", "--keep"):
        job = GitJob("", untracked=True)
    elif sub == "clean" and not has("n", "--dry-run"):
        words = [w for k, w in enumerate(rest[:cut]) if not w.startswith("-") and (k == 0 or rest[k - 1] not in ("-e", "--exclude"))]
        job = GitJob("", specs=words + after, modified=False, untracked=not has("X"), ignored=has("x") or has("X"))
    elif sub == "checkout":
        if after:
            job = GitJob("", specs=after)
        elif has("f", "--force") or has("p", "--patch"):
            job = GitJob("")
        else:           # `checkout .` and `checkout file` discard; `checkout branch` refuses to
            here = _native(folder) if folder else None
            files = [w for w in words if here and (any(c in GLOBS for c in w) or os.path.lexists(os.path.join(here, plain(w))))]
            if files:
                job = GitJob("", specs=files)
    elif sub == "restore" and not (has("S", "--staged") and not has("W", "--worktree")):
        valued = {k + 1 for k, w in enumerate(rest[:cut]) if w in ("-s", "--source")}
        specs = [w for k, w in enumerate(rest[:cut]) if not w.startswith("-") and k not in valued] + after
        if specs or has("p", "--patch"):
            job = GitJob("", specs=specs)
    elif (sub == "switch" and has("f", "--force", "--discard-changes")) or (sub == "checkout-index" and has("f", "--force")) \
            or (sub == "read-tree" and has("u") and has("", "--reset")):
        job = GitJob("")
    elif sub == "rm" and has("f", "--force") and not has("", "--cached"):
        job = GitJob("", specs=words + after)
    if job is None:
        return
    native = _native(folder) if folder else None
    if native is None or not os.path.isdir(native):
        out.unknown = out.unknown or folder is None
        return
    job.folder = native
    if any(c in UNKNOWN for s in job.specs for c in s):
        job.specs = []      # can't tell which files: take every change
    job.specs = [plain(s) for s in job.specs]
    if job not in out.git:
        out.git.append(job)
