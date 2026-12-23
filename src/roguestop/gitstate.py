"""Ask git what a command would really lose. Only commands that read are run here.

Every answer is a list, a bool or None. None means "could not tell": git is missing, too slow or
failed. A folder that is not in a repository is an answer, not a failure.
"""

from __future__ import annotations

import hashlib
import os

from . import lazyre as re

_SECONDS = 1.5
# A repository's own config must not get to run a program just because we looked at it.
_SAFE = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "--no-optional-locks")
# Folders and files that a build or a tool makes again. Losing them costs time, not work.
_REBUILT = {"node_modules", "__pycache__", "dist", "build", "target", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache",
            ".tox", ".next", ".nuxt", ".turbo", ".cache", ".gradle", "coverage", "htmlcov"}
_REBUILT_SUFFIX = (".pyc", ".pyo", ".o", ".obj", ".class", ".egg-info", ".log", ".tmp", ".tsbuildinfo", ".coverage", ".DS_Store")


def digest(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8", "replace")).hexdigest()[:20]


# `.env`, `.env.local`, `prod.env`; not the examples that projects commit.
_ENV_FILE = re.compile(r"(?i)(?!.*\b(?:example|sample|template|dist)\b)(?:\.env(?:\.[\w.-]+)?|[\w.-]+\.env)")


def env_file(name: str) -> bool:
    return bool(_ENV_FILE.fullmatch(name))


def users_own(relative: str) -> bool:
    """Is this path, taken from the home folder, something a person wrote or keeps: a settings file, a document, a picture?"""
    top, _, rest = relative.replace("\\", "/").partition("/")
    if not rest:
        return top.startswith(".") and not top.endswith(("history", "hst", ".DS_Store", ".log", ".tmp"))
    return top in (".config", "Documents", "Desktop", "Pictures") and not rebuilt(relative)


def has_content(path: str, unless_same_as: str | None = None) -> bool:
    """Is there a file here, with something in it that writing over it would lose?"""
    try:
        if not os.path.isfile(path) or not os.path.getsize(path):
            return False
        if unless_same_as and os.path.isfile(unless_same_as) and os.path.getsize(unless_same_as) == os.path.getsize(path) <= 2_000_000:
            with open(path, "rb") as a, open(unless_same_as, "rb") as b:
                return a.read() != b.read()
    except OSError:
        return False
    return True


def has_values(path: str, unless_same_as: str | None = None) -> bool:
    """Does this `.env` file set anything that writing over it would lose?"""
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as fh:
            text = fh.read(200_000)
        if unless_same_as and os.path.isfile(unless_same_as):
            with open(unless_same_as, "rb") as fh:
                if fh.read(200_000) == text:
                    return False
    except OSError:
        return False
    return any(b"=" in line and not line.lstrip().startswith(b"#") for line in text.splitlines())


def holds(path: str, expected: str | None) -> bool:
    """Is `path` still exactly what was noted there?"""
    if not expected:
        return False
    try:
        if os.path.getsize(path) > 2_000_000:
            return False
        with open(path, "rb") as fh:
            return digest(fh.read().decode("utf-8", "replace")) == expected
    except OSError:
        return False


def rebuilt(path: str) -> bool:
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    return any(p in _REBUILT for p in parts) or bool(parts) and parts[-1].endswith(_REBUILT_SUFFIX)


def _git(folder: str, *args: str) -> tuple[int, str] | None:
    import shutil          # most calls never need git: keep the hook quick
    import subprocess

    exe = shutil.which("git")
    # Windows looks in the current folder first: never run a `git` that came with the project.
    if not exe or os.path.dirname(os.path.abspath(exe)) == os.path.abspath(folder):
        return None
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    try:
        done = subprocess.run([exe, *_SAFE, "-C", folder, *args], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=_SECONDS, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if done.returncode and b"not a git repository" in done.stderr:
        return 128, ""
    return done.returncode, done.stdout.decode("utf-8", "replace")


def _status(folder: str, *args: str) -> list[tuple[str, str]] | None:
    """(XY, path from the top of the repository) for each entry; [] outside a repository."""
    done = _git(folder, "status", "--porcelain=v1", "-z", *args)
    if done is None or done[0] not in (0, 128):
        return None
    out, fields = [], iter(done[1].split("\0"))
    for item in fields:
        if len(item) > 3:
            out.append((item[:2], item[3:]))
            if item[0] in "RC":
                next(fields, None)      # the old name of a rename
    return out


def lost(folder: str, specs: list[str], staged: bool, untracked: bool,
         own: frozenset[tuple[str, str]] = frozenset()) -> list[str] | None:
    """The files whose uncommitted changes `git restore` or `git checkout` of `specs` would overwrite.

    `staged`: the index is overwritten too. `untracked`: files are taken from another commit,
    which may write over one that git does not track. No specs: anywhere in the repository.
    `own`: (path, digest) of files whose only uncommitted change is the agent's; those don't count.
    """
    entries = _status(folder, "--untracked-files=" + ("all" if untracked else "no"), "--", *(specs or [":/"]))
    if entries is None:
        return None
    out: list[str] = []
    top = None
    mine = dict(own)
    for (x, y), path in entries:
        if mine and x == " " and y == "M":
            if top is None:
                top = _top(folder)
            full = os.path.realpath(os.path.join(top, path))
            if holds(full, mine.get(full)):
                continue
        if "U" in (x, y) or (x, y) in (("A", "A"), ("D", "D")):
            if top is None:
                top = _top(folder)
            if _conflicted(os.path.join(top, path)):
                continue        # nobody has resolved it yet: both sides are still in git
            out.append(path)
        elif y in "MT?" or (staged and x in "MARCT"):
            out.append(path)
    return out


def _top(folder: str) -> str:
    done = _git(folder, "rev-parse", "--show-toplevel")
    return done[1].strip() if done and not done[0] else folder


def _conflicted(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\n<<<<<<< " in b"\n" + fh.read(2_000_000)
    except OSError:
        return False


def recoverable(path: str) -> bool | None:
    """Could git give back exactly what this file holds now?"""
    folder, name = os.path.split(path)
    listed = _git(folder, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", name)
    if listed is None:
        return None
    if listed[0]:
        return False        # not tracked, ignored or not in a repository
    entries = _status(folder, "--untracked-files=no", "--", ":(literal)" + name)
    if entries is None:
        return None
    return all(y == " " for (_, y), _ in entries)      # clean, or exactly what is staged


def would_clean(folder: str, options: list[str], specs: list[str]) -> list[str] | None:
    """What `git clean` with these options would delete that a build can't make again."""
    done = _git(folder, "clean", "--dry-run", *options, "--", *specs)
    if done is None or done[0] not in (0, 128):
        return None
    names = [line.partition(" remove ")[2] for line in done[1].splitlines()]
    return [n for n in names if n and not rebuilt(n)]
