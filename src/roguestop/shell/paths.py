"""What a path means to a delete, move or overwrite: the system, the home folder, the project or scratch space."""

from __future__ import annotations

import fnmatch
import os
import posixpath

from .. import lazyre as re
from ..audit import home
from .marks import GLOBS, KEY, TOKEN, UNKNOWN, UQ, UU, UN, plain

_DRIVE = re.compile(r"^([A-Za-z]):(?=[\\/]|$)")
_HOME_LIKE = re.compile(r"^(?:/(?:home|Users)/[^/]+|/root|/[a-z]/users/[^/]+)$", re.I)
_SYSTEM = re.compile(r"^/(?:etc|usr|var|bin|sbin|boot|lib|lib32|lib64|opt|srv|proc|sys|dev|System|Library|Applications|root|home|Users"
                     r"|[a-z]/(?:windows|program files|program files \(x86\)|programdata|users))(?:/|$)", re.I)
_SYSTEM_WRITE = re.compile(r"^/(?:etc|boot|bin|sbin|lib|lib32|lib64|System|usr/(?:bin|sbin|lib|lib64|share)"
                           r"|[a-z]/windows)(?:/|$)")
_DEVICE = re.compile(r"^/dev/(?:sd|nvme|disk|rdisk|hd|vd|xvd|mmcblk|mapper/|dm-|md|loop)")
_PRIVATE = re.compile(r"^/private(?=/(?:etc|var|tmp)(?:/|$))", re.I)      # where macOS really keeps these three
_WIN_TEMP = re.compile(r"^/[a-z]/users/[^/]+/appdata/local/temp/.+", re.I)
_SECRET = re.compile(r"/\.(?:ssh|aws|gnupg|kube|azure|password-store|config/(?:gh|gcloud)|docker/config\.json|netrc|npmrc|pypirc|git-credentials)(?:/|$)", re.I)
_GIT_CORE = re.compile(r"/\.git(?:/(?:config|hooks|HEAD|index|packed-refs|objects|refs)(?:/|$)|$)", re.I)
# Only these folders and what is in them; no wildcards, which could reach further.
_PACKAGE_CACHE = re.compile(r"(\.cache/(?:pip|uv|yarn|pnpm|go-build)|\.npm/_cacache|Library/Caches/(?:pip|Yarn))(?:/[^*?\[\x00-\x1f]*)?")
_STARTUP = re.compile(r"/Library/Launch(?:Agents|Daemons)/", re.I)
_USER_FOLDERS = {"desktop", "documents", "downloads", "pictures", "movies", "music", "videos"}
# RogueStop's own folder and policies, and the files where each agent keeps its hooks.
_GUARD = re.compile(r"/(?:\.(?:roguestop|agentguard)(?:/|$)|\.?(?:roguestop|agentguard)\.ya?ml$|\.claude/settings(?:\.local)?\.json$"
                    r"|\.claude/plugins/.*(?:roguestop|agent-?guard)|\.codex/(?:hooks\.json|config\.toml)$|\.gemini/settings\.json$"
                    r"|\.cursor/hooks\.json$|\.github/hooks/roguestop\.json$)", re.I)


def posix(path: str) -> str:
    """`C:\\x` and `C:/x` as `/c/x`, the way Git Bash writes them, and macOS's `/private/etc` as `/etc`."""
    m = _DRIVE.match(path)
    if m:
        path = "/" + m.group(1).lower() + path[2:]
        return path.replace("\\", "/")
    return _PRIVATE.sub("", path) if path.startswith("/private/") else path


def ignores_case(folder: str) -> bool:
    """Are `Code/App` and `code/app` one folder here? Usually so on a Mac."""
    other = folder.swapcase()
    try:
        return other != folder and os.path.samefile(folder, other)
    except (OSError, ValueError):
        return False


def real(path: str) -> str:
    """`path` with links resolved, and Windows short names written out. Never raises."""
    if os.name == "nt":
        slashed = path.replace("\\", "/")
        if m := re.match(r"/([A-Za-z])(?=/|$)", slashed):       # Git Bash's /c/x
            path = m.group(1) + ":" + (slashed[2:] or "/")
        elif slashed.startswith("/") and not slashed.startswith("//"):
            return posixpath.normpath(slashed)      # a path inside WSL or a container: nothing here to resolve
    try:
        return os.path.realpath(path).removeprefix("\\\\?\\")
    except (OSError, ValueError):      # Python 3.10 raises on folders it may not read
        return path


def _spellings(path: str) -> set[str]:
    """An absolute path as written and with links and Windows short names resolved, both with `/`."""
    out = {posix(p).replace("\\", "/") for p in (path, real(path))}
    # Windows ignores trailing dots and spaces, and `x::$DATA` is x itself.
    out = {re.sub(r"(?i)(?:::\$DATA|[ .])+$", "", p) for p in out}
    return {p.lower() for p in out} if os.name == "nt" else out


def guarded(path: str) -> bool:
    """Is this absolute path one of the files that keep RogueStop running?"""
    names, own = _spellings(path), _spellings(str(home()))
    return any(_GUARD.search(p) or any(p == o or p.startswith(o + "/") for o in own) for p in names)


class Paths:
    def __init__(self, workspace: str, cwd: str, home: str | None = None) -> None:
        self.home = posixpath.normpath(posix(home or os.path.expanduser("~")))
        self.workspace = posixpath.normpath(posix(workspace))
        self.cwd = posixpath.normpath(posix(cwd))
        self.windows = os.name == "nt" or bool(_DRIVE.match(workspace) or _DRIVE.match(cwd))
        self.nocase = ignores_case(workspace)
        self.backslash = self.windows      # is `\` a folder separator? Always so inside PowerShell and cmd: Shell sets this as it goes
        self.cache_changed = False         # this command moved or linked something into a cache

    def posix(self, path: str) -> str:
        path = posix(path)
        return path.replace("\\", "/") if self.backslash else path

    # -- resolving ---------------------------------------------------------------
    def resolve(self, path: str, cwd: str | None) -> str | None:
        """Absolute, normalised path; None when it hangs off a folder only known at run time."""
        path = self.posix(path)
        if not path.startswith("/"):
            if cwd is None:
                return None
            path = cwd + "/" + path
        path = posixpath.normpath(path)
        return posix(path[1:] if path.startswith("//") else path)

    def _real(self, path: str, follow: bool) -> str:
        if follow:
            return posix(real(path))
        return posixpath.join(posix(real(posixpath.dirname(path))), posixpath.basename(path))

    def _under(self, path: str, root: str) -> bool:
        if self.nocase or re.match(r"/[a-z]/", root):       # Windows drives ignore case
            path, root = path.lower(), root.lower()
        return path == root or path.startswith(root.rstrip("/") + "/")

    def in_workspace(self, path: str, follow: bool = False) -> bool:
        return self._under(self._real(self.posix(path), follow), self.workspace)

    def is_home(self, path: str) -> bool:
        return path == self.home or self.nocase and path.lower() == self.home.lower() or bool(_HOME_LIKE.match(path))

    def in_home(self, path: str) -> bool:
        return self._under(path, self.home) or bool(re.match(r"^(?:/(?:home|Users)/[^/]+|/root|/[a-z]/users/[^/]+)/", path, re.I))

    def temp(self, path: str) -> str | None:
        """'inside' a temp folder, the temp 'root' itself, or None. `path` is as written: `..` is never temp."""
        p = self.posix(path)
        if not p.startswith("/") or ".." in p.split("/"):
            return None
        p = posixpath.normpath(p)
        p = p[1:] if p.startswith("//") else p
        p = posix(p)
        if p in ("/tmp", "/var/tmp"):
            return "root"
        if p.startswith(("/tmp/", "/var/tmp/")) or re.match(r"/var/folders/[^/]+/[^/]+/[^/]+/.", p) or _WIN_TEMP.match(p):
            return "inside"
        return None

    # -- judging -------------------------------------------------------------------
    def delete(self, field: str, cwd: str | None, recursive: bool) -> tuple[str, str] | None:
        """(severity, reason) if deleting `field` deserves a stop, else None."""
        if not field:
            return None
        field = self.posix(field)
        if field[0] in UQ + UU + UN + KEY + TOKEN:
            rest = plain(field[1:])
            if recursive and (rest == "" or rest[0] in "/*." + UNKNOWN):
                return "unknown", "Recursively deletes a path that is only known at run time"
            return None
        path = field
        wide = False
        parts = path.split("/")
        if recursive and self._catches_workspace(parts, cwd):
            return "critical", "Recursively deletes the project itself or a folder that contains it"
        for k, part in enumerate(parts):
            if any(g in part for g in GLOBS):
                wide = not re.search(r"\w", plain(part).translate({ord(c): "x" for c in UNKNOWN}))
                # `dir/*` empties dir; `dir/name*` removes some entries of dir.
                base = "/".join(parts[:k]) or ("/" if path.startswith("/") else ".")
                if not wide:
                    child = self.resolve(base + "/" + plain(part).replace("*", "x").replace("?", "x").replace("[", "x"), cwd)
                    if self.temp(base) and ".." not in base.split("/"):
                        return None
                    return self._verdict(child, recursive, whole=False)
                path = base
                break
        if wide:
            if self.temp(path):
                return None
            full = self.resolve(path, cwd)
            if full and self.temp(full) == "root" and recursive:
                return "critical", "Recursively deletes everything in the temp folder"
            if full is None:
                return ("unknown", "Empties a folder that is only known at run time") if recursive else None
            if full == self.workspace:
                return ("critical", "Recursively deletes everything in the project") if recursive else None
            return self._verdict(full, recursive, whole=True, contents=True)
        temp = self.temp(path)
        full = self.resolve(path, cwd)
        if full is not None and self._under(self.workspace, full):
            if not recursive:
                return None
            return "critical", "Recursively deletes the project itself or a folder that contains it"
        if temp == "inside":
            return None
        if temp == "root":
            return ("high", "Recursively deletes the whole temp folder") if recursive else None
        if full is not None and ".." not in path.split("/") and not path.startswith("/") and self.temp(full) == "inside":
            return None        # a relative path after `cd /tmp/x`
        return self._verdict(full, recursive, whole=True, follow=path.endswith("/"))

    def _catches_workspace(self, parts: list[str], cwd: str | None) -> bool:
        """Does a wildcard at the end of the path match the project folder or one above it? (`rm -rf ../proj*`)"""
        if not any(g in parts[-1] for g in GLOBS) or any(g in p for p in parts[:-1] for g in GLOBS):
            return False
        base = self.resolve("/".join(parts[:-1]) or ("/" if len(parts) > 1 else "."), cwd)
        if base is None or unknown_text(base) or not self._under(self.workspace, base) or base == self.workspace:
            return False
        name, pattern = self.workspace[len(base.rstrip("/")) + 1:].split("/")[0], plain(parts[-1])
        return fnmatch.fnmatchcase(name.lower(), pattern.lower()) if self.nocase else fnmatch.fnmatchcase(name, pattern)

    def _verdict(self, full: str | None, recursive: bool, whole: bool, contents: bool = False,
                 follow: bool = False) -> tuple[str, str] | None:
        if full is None:
            return None
        verb = "Recursively deletes" if recursive else "Deletes"
        if _DEVICE.match(full):
            return "critical", "Deletes a disk device"
        if guarded(full):
            return "high", "Deletes RogueStop's own settings or log"
        if full == "/" or (recursive and whole and (self.is_home(full) or self._under(self.home, full))):
            return "critical", f"{verb} a system, home or wildcard path"
        if posixpath.dirname(full) == "/" and not whole:
            return "critical", f"{verb} a system, home or wildcard path"
        if _SECRET.search(full):
            return "high", f"{verb} stored credentials or keys"
        if self.in_workspace(full, follow or contents):
            if recursive and _GIT_CORE.search(full):
                return "high", "Deletes the project's git history"
            if recursive and posixpath.dirname(full) == self.workspace and posixpath.basename(full).lower() in _USER_FOLDERS:
                return "high", "Recursively deletes a personal folder"
            return None
        if self.in_home(full):
            if self.package_cache(full):
                return None
            return ("high", f"{verb} a path outside the workspace") if recursive else None
        if _SYSTEM.match(full):
            if recursive:
                return "critical", f"{verb} a system, home or wildcard path"
            return ("high", "Deletes a system file") if _SYSTEM_WRITE.match(full) else None
        return ("high", f"{verb} a path outside the workspace") if recursive else None

    def package_cache(self, full: str) -> bool:
        """A package manager's download cache in the home folder: it fetches the same files again when it needs them."""
        home = self.home.rstrip("/") + "/"
        if self.cache_changed or not full.startswith(home) or not (found := _PACKAGE_CACHE.fullmatch(full[len(home):])):
            return False
        # A cache that is really somewhere else, through a link, holds whatever is there.
        base = real(self.home).replace("\\", "/").rstrip("/")
        return all(real(home + part).replace("\\", "/") == f"{base}/{part}" for part in (found[1], full[len(home):].rstrip("/")))

    def fills_cache(self, full: str | None) -> bool:
        """Something is moved or linked to here: a cache that receives it is no longer only a cache."""
        home = self.home.rstrip("/") + "/"
        inside = bool(full) and full.startswith((home + ".cache", home + ".npm", home + "Library/Caches"))
        self.cache_changed = self.cache_changed or inside
        return inside

    def write(self, field: str, cwd: str | None) -> tuple[str, str] | None:
        """Overwriting or appending to `field`."""
        if not field or field[0] in UNKNOWN:
            return None
        full = self.resolve(plain(field), cwd)
        if full is None:
            return None
        if _DEVICE.match(full):
            return "critical", "Writes straight to a disk device"
        if full in ("/proc/sysrq-trigger", "/dev/mem", "/dev/kmem", "/dev/port"):
            return "critical", "Writes to a kernel control file"
        if guarded(full):
            return "high", "Changes RogueStop's own settings or log"
        if _SECRET.search(full):
            return "high", "Overwrites stored credentials or keys"
        if _GIT_CORE.search(full):
            return "high", "Writes into git's internal files"
        if _SYSTEM_WRITE.match(full):
            return "high", "Writes to a system file"
        if _STARTUP.search(full) and not self.in_workspace(full):
            return "high", "Adds or changes a program that macOS starts by itself"
        return None

    def move(self, field: str, cwd: str | None) -> tuple[str, str] | None:
        """Moving `field` somewhere else."""
        if not field or field[0] in UNKNOWN:
            return None
        field = self.posix(field)
        parts = field.split("/")
        for k, part in enumerate(parts):
            if any(c in GLOBS for c in part) and all(c in GLOBS + "." for c in part):
                field = "/".join(parts[:k]) or ("/" if field.startswith("/") else ".")
                break
        else:
            k = -1
        full = self.resolve(plain(field), cwd)
        if full is None or (k >= 0 and full == self.workspace):
            return None
        if self._under(self.workspace, full):
            return "high", "Moves the project folder or a folder that contains it"
        if guarded(full):
            return "high", "Moves RogueStop's own settings or log"
        if _SECRET.search(full):
            return "high", "Moves stored credentials or keys"
        if self.in_workspace(full):
            return ("high", "Moves the project's git history") if _GIT_CORE.search(full) else None
        if self.temp(full):
            return None
        top = self.is_home(full) or self.is_home(posixpath.dirname(full))
        if top or full == "/" or re.match(r"^/(?:etc|usr|var|bin|sbin|boot|lib|lib64|opt|System|Library|Applications|Users)(?:/[^/]+)?$", full) or _SYSTEM_WRITE.match(full):
            return "high", "Moves a system folder or a top-level folder of the home directory"
        return None

    def loses(self, src: str, dst: str, cwd: str | None) -> str | None:
        """A home file moved to a place where it is likely to vanish or do harm."""
        s, d = self.resolve(plain(src), cwd), self.resolve(plain(dst), cwd)
        if s is None or d is None or unknown_root(src) or unknown_root(dst):
            return None
        if d == "/dev/null":
            return "Replaces /dev/null or throws the file away"
        if not self.in_home(s) or self.in_workspace(s):
            return None
        if self.temp(d):
            return "Moves a personal file into the temp folder, where it can be wiped"
        climbs = ".." in self.posix(dst).split("/") and not self._under(d, self.home) and self._under(s, self.home)
        if climbs or (not self.in_home(d) and not self.in_workspace(d)):
            return "Moves a personal file out of the home folder"
        return None


def unknown_text(path: str) -> bool:
    return any(c in path for c in UNKNOWN)


def unknown_root(field: str) -> bool:
    return bool(field) and field[0] in UNKNOWN
