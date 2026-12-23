"""Tamper-evident audit log.

Each line is a JSON record holding the hash of the previous record, so a careless
edit, a lost line or a half-written record breaks the chain and `verify()` reports
where. The hashes use no secret key: someone who can write to the file can also
recompute them, or cut records off the end. To rule that out, copy the log to a
place the agent can't write to.
Secrets are masked before they are written, and only the user can read the file.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator

from . import lazyre as re

if TYPE_CHECKING:
    from .models import ToolCall, Verdict

GENESIS = "0" * 64

TOKENS = (
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|sk-(?:ant|proj|svcacct|admin|or)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/]{24,}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|hf_[A-Za-z0-9]{30,}"
    r"|AIza[A-Za-z0-9_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dop_v1_[a-f0-9]{64}"
)
_SECRETS = re.compile(
    rf"({TOKENS}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z))")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*")     # bounded: "eyJ-eyJ-..." was quadratic
_SECRET_WORD = r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)"
# PGPASSWORD=x, AWS_SECRET_ACCESS_KEY=x, --password x, "api_key": "x". A value that is a variable ($X) is not a secret.
_ASSIGNED = re.compile(
    rf"""(?i)(\b[a-z0-9_-]{{0,40}}{_SECRET_WORD}(?:[_-]key)?["']?\s{{0,3}}[=:]\s{{0,3}}["']?|--[a-z-]{{0,30}}{_SECRET_WORD}\s{{1,3}}["']?)(?![$<{{*\s])([^\s"'&;|,)}}]{{4,}})""")
_AUTH = re.compile(r"(?i)\b((?:bearer|basic|authorization:\s*token)\s+)(?!\$)[A-Za-z0-9._~+/=-]{8,}")
_URL_LOGIN = re.compile(r"(\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{0,100}:)(?!\$)[^\s@/]{1,200}(?=@)", re.I)
_CURL_LOGIN = re.compile(r"""(\bcurl\b[^\n|;]{0,300}?\s(?:-u|--user)[\s=]?\s?["']?[^\s:"'$]{1,100}:)(?!\$)[^\s"']{1,200}""")
_SECRET_FIELD = re.compile(rf"(?i)(?:^|[_-]){_SECRET_WORD}$|^(?:authorization|x-api-key|apikey|accesstoken|clientsecret)$")
_MASK = "***REDACTED***"
_MAX_FIELD = 4000
_MAX_ARGS = 24_000        # characters of JSON; longer arguments are cut to a preview
_LOCK_WAIT = 2.0          # seconds; a stuck lock must not hold up the agent
_MAX_TAIL = 4 << 20       # how far back to look for the last record; none is this long


def home() -> Path:
    """Where state and the audit log live. Falls back to the pre-rename ~/.agentguard if that is all there is."""
    env = os.environ.get("ROGUESTOP_HOME") or os.environ.get("AGENTGUARD_HOME")
    if env:
        return Path(env)
    new, legacy = Path.home() / ".roguestop", Path.home() / ".agentguard"
    return legacy if legacy.is_dir() and not new.exists() else new


def in_project(path: str | os.PathLike[str], cwd: str | os.PathLike[str]) -> bool:
    """True if a path is inside the project that `cwd` is in, where a cloned repository could have supplied it."""
    target, folder = Path(os.path.realpath(path)), Path(os.path.realpath(cwd))
    top = next((p for p in (folder, *folder.parents) if (p / ".git").exists()), folder)
    user = Path(os.path.realpath(Path.home()))
    if top in (user, *user.parents):  # the home folder itself, not a project
        return False
    return top in (target, *target.parents)


def home_is_users(cwd: str | os.PathLike[str]) -> bool:
    """False if ROGUESTOP_HOME points into the project, so approvals and policies in it can't be taken as the user's."""
    return os.path.realpath(home()) == os.path.realpath(Path.home() / ".roguestop") or not in_project(home(), cwd)


def ensure_home(path: Path) -> None:
    """Create a RogueStop folder that only the user can open."""
    if not path.is_dir():
        if not path.parent.is_dir():
            ensure_home(path.parent)    # mkdir(parents=True) would leave the parents open to everyone
        path.mkdir(exist_ok=True, mode=0o700)


def _private(path: Path, flags: int) -> int:
    """Open a file for writing so that only the user can read it, tightening one made by an older version."""
    fd = os.open(path, flags | os.O_CREAT | getattr(os, "O_NONBLOCK", 0), 0o600)      # a pipe here must not hang the hook
    try:
        if os.name == "posix" and stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    return fd


def mask(text: str) -> str:
    """Hide passwords, tokens and keys in `text`."""
    text = _SECRETS.sub(lambda m: m.group(0)[:6] + _MASK, text)
    text = _JWT.sub(_MASK, text)
    text = _AUTH.sub(lambda m: m.group(1) + _MASK, text)
    text = _URL_LOGIN.sub(lambda m: m.group(1) + _MASK, text)
    text = _CURL_LOGIN.sub(lambda m: m.group(1) + _MASK, text)
    return _ASSIGNED.sub(lambda m: m.group(1) + _MASK if _MASK not in m.group(2) else m.group(0), text)


def redact(value: Any) -> Any:
    if isinstance(value, str):
        # Mask before cutting, so that a secret on the edge of the cut is not left half readable.
        masked = mask(value[: _MAX_FIELD * 4])
        return masked if len(masked) <= _MAX_FIELD and len(value) <= _MAX_FIELD * 4 else masked[:_MAX_FIELD] + "...[truncated]"
    if isinstance(value, dict):
        return {k: _MASK if isinstance(v, str) and v and _SECRET_FIELD.search(str(k)) else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def _shorten(args: Any) -> Any:
    """Keep one huge call (a spreadsheet, a bulk insert) from filling the log."""
    text = json.dumps(args, default=str)
    if len(text) <= _MAX_ARGS:
        return args
    return {"preview": text[:_MAX_FIELD] + "...[truncated]", "original_size": len(text)}


def _hash(prev: str, body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


def _try_lock(fd: int) -> bool:
    """Take the lock if nobody holds it. Closing the file, or the process ending, lets it go."""
    if os.name == "nt":
        import msvcrt
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except PermissionError:
            return False
        return True
    import fcntl
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Hold a file lock. After a short wait, or if locking is impossible, go on without it."""
    fd = None
    try:
        fd = _private(path.with_suffix(path.suffix + ".lock"), os.O_WRONLY | os.O_APPEND)
        deadline = time.monotonic() + _LOCK_WAIT
        while not _try_lock(fd) and time.monotonic() <= deadline:
            time.sleep(0.01)
    except (ImportError, OSError):  # a folder that can't be written, or a system without file locks: best effort
        pass
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _parse(line: bytes | str) -> dict[str, Any] | None:
    try:
        rec = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return rec if isinstance(rec, dict) and isinstance(rec.get("hash"), str) else None


class AuditLog:
    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path else home() / "audit.jsonl"

    def _tail(self) -> tuple[str, bool]:
        """(hash of the last readable record, does the file end in a finished line)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS, True
        if not self.path.is_file():
            raise OSError(f"{self.path} is not a file")
        with open(self.path, "rb") as fh:
            pos = fh.seek(0, os.SEEK_END)
            end, held, ended = pos, b"", None       # `held`: the start of a line whose beginning is not read yet
            while pos and end - pos < _MAX_TAIL:
                step = min(pos, max(65536, len(held)))      # doubles, so a long record is still found quickly
                pos = fh.seek(pos - step)
                chunk = fh.read(step)
                ended = chunk.endswith(b"\n") if ended is None else ended
                lines = (chunk + held).split(b"\n")
                held = lines.pop(0) if pos else b""
                for line in reversed(lines):
                    if line.lstrip().startswith(b"{") and (rec := _parse(line)):
                        return rec["hash"], bool(ended)
        return GENESIS, bool(ended)

    def append(self, event: str, call: "ToolCall", verdict: "Verdict") -> dict[str, Any]:
        body = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(call.timestamp)),
            "event": event,
            "session": call.session_id,
            "agent": call.agent,
            "tool": call.tool,
            "args": _shorten(redact(call.args)),
            **redact(verdict.to_dict()),
        }
        ensure_home(self.path.parent)
        with _locked(self.path):
            prev, ended = self._tail()
            record = {**body, "prev": prev, "hash": _hash(prev, body)}
            line = ("" if ended else "\n") + json.dumps(record, default=str) + "\n"
            with os.fdopen(_private(self.path, os.O_WRONLY | os.O_APPEND), "wb") as fh:
                fh.write(line.encode("utf-8", "replace"))
        return record

    def _lines(self) -> Iterator[tuple[int, dict[str, Any] | None]]:
        if not self.path.exists():
            return
        with open(self.path, "rb") as fh:
            for n, line in enumerate(fh, start=1):
                if line.strip():
                    yield n, _parse(line)

    def records(self) -> Iterator[dict[str, Any]]:
        """Every readable record; `verify` reports the lines that are not."""
        return (rec for _, rec in self._lines() if rec is not None)

    def verify(self) -> tuple[bool, int, str]:
        """Return (ok, records_checked, message)."""
        prev = GENESIS
        n = 0
        damaged: list[int] = []
        for line, rec in self._lines():
            if rec is None:
                damaged.append(line)
                continue
            n += 1
            body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
            if rec.get("prev") != prev:
                return False, n, f"record {n}: chain broken (a record before it was removed or reordered)"
            if _hash(prev, body) != rec.get("hash"):
                return False, n, f"record {n}: contents were modified after logging"
            prev = rec["hash"]
        if damaged:
            return False, n, (f"line {damaged[0]}: unreadable" + (f" ({len(damaged)} such lines)" if len(damaged) > 1 else "")
                              + "; a crash, a full disk or an edit can cause this. The other records are intact")
        return True, n, f"{n} records, chain intact"
