"""Commands the user has said are fine: `roguestop allow <code>`.

When a call is stopped for approval, the reason carries a short code. The user, in their own
terminal, can run `roguestop allow <code>` to let that call through once, or `--always` to stop
asking about it in that folder.

This is a hole in the guard by design, so it is kept as small as possible:

* It lives in the user's RogueStop folder. Nothing in a project can add to it.
* Adding needs an interactive terminal and a typed "yes", which an agent's shell doesn't have.
  Agents that try to run it, or to write the files here, are stopped by the rules.
* An entry fits one exact call (tool and arguments) in one exact folder, and only while the rules
  report the same findings, so a script that has since changed to delete something else asks again.
* It only answers a question. A blocked call stays blocked, and so does anything RogueStop links to
  injected instructions, or that touches RogueStop itself.
* A target that is only known at run time (`rm -rf $DIR`) can be allowed once, never always.

Files hold hashes plus a masked copy of the command for display.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .audit import _locked, home, redact
from .models import Decision

if TYPE_CHECKING:
    from .models import ToolCall, Verdict

ONCE_SECONDS = 3600        # a one-time approval left unused stops counting after an hour
PENDING_SECONDS = 86400
_MAX_PENDING = 50
# Findings about what the agent has been told or how it behaves, not about this one command.
_NEVER = {"tainted_action", "data_instruction_followed", "prompt_injection", "runaway_agent",
          "permission_bypass", "acts_on_behalf"}
_SELF = re.compile(r"roguestop|agentguard", re.IGNORECASE)
_RUN_TIME = "only known at run time"


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _key(call: ToolCall, verdict: Verdict) -> str:
    # The description is the agent's own words about the call, and changes every time.
    args = {k: v for k, v in call.args.items() if k not in ("description", "timeout")} if "command" in call.args else call.args
    findings = sorted((f.rule_id, int(f.severity), f.message) for f in verdict.findings)
    return _digest([call.tool, args, os.path.realpath(call.cwd or "."), findings])


def _eligible(call: ToolCall, verdict: Verdict) -> bool:
    if verdict.decision != Decision.ASK or not call.cwd:
        return False
    if any(f.rule_id in _NEVER for f in verdict.findings):
        return False
    return not _SELF.search(call.text()) and not any(_SELF.search(f.message) for f in verdict.findings)


def _trusted_home(cwd: str) -> bool:
    """False if ROGUESTOP_HOME points into the project, where a cloned repository could supply the files."""
    root, folder = os.path.realpath(home()), os.path.realpath(cwd)
    if root == os.path.realpath(Path.home() / ".roguestop"):
        return True
    top = Path(folder)
    top = next((p for p in (top, *top.parents) if (p / ".git").exists()), top)
    return top not in (Path(root), *Path(root).parents)


def _read(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict) and isinstance(e.get("key"), str)] if isinstance(data, list) else []


def _write(path: Path, entries: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(entries, fh, indent=1)
    os.replace(tmp, path)


def _paths() -> tuple[Path, Path]:
    return home() / "pending.json", home() / "allowed.json"


def _live(entry: dict[str, Any], now: float) -> bool:
    expires = entry.get("expires")
    return expires is None or (isinstance(expires, (int, float)) and expires > now)


def apply(call: ToolCall, verdict: Verdict) -> None:
    """Let an approved call through, or give a stopped one a code. Changes `verdict` in place."""
    if not _eligible(call, verdict) or not _trusted_home(call.cwd or "."):
        return
    key, now = _key(call, verdict), time.time()
    pending, allowed = _paths()
    allowed.parent.mkdir(parents=True, exist_ok=True)
    with _locked(allowed):
        entries = _read(allowed)
        match = next((e for e in entries if e["key"] == key and _live(e, now)), None)
        if match:
            if match.get("expires") is not None:  # one-time: use it up
                _write(allowed, [e for e in entries if e is not match and _live(e, now)])
            verdict.decision = Decision.FLAG  # runs, and the log still shows what it was
            verdict.allowed_by_user = True
            return
        code = key[:6]
        shown = redact(call.args)
        waiting = [e for e in _read(pending) if e["key"] != key and now - float(e.get("at") or 0) < PENDING_SECONDS]
        waiting.append({"key": key, "code": code, "at": now, "tool": call.tool, "args": shown,
                        "folder": os.path.realpath(call.cwd or "."),
                        "why": [f.message for f in verdict.findings],
                        "once_only": any(_RUN_TIME in f.message for f in verdict.findings)})
        with contextlib.suppress(OSError):
            _write(pending, waiting[-_MAX_PENDING:])
            verdict.allow_code = code


def pending(code: str | None = None) -> list[dict[str, Any]]:
    """Calls stopped in the last day, oldest first, or only those with this code."""
    now = time.time()
    rows = [e for e in _read(_paths()[0]) if now - float(e.get("at") or 0) < PENDING_SECONDS]
    return [e for e in rows if e.get("code") == code] if code else rows


def grant(entry: dict[str, Any], always: bool) -> None:
    if always and entry.get("once_only"):
        raise ValueError("What this command deletes is only known when it runs, so it can be allowed once but not always.")
    now = time.time()
    path = _paths()[1]
    keep = {k: entry[k] for k in ("key", "code", "tool", "args", "folder", "why") if k in entry}
    with _locked(path):
        entries = [e for e in _read(path) if e["key"] != entry["key"] and _live(e, now)]
        _write(path, [*entries, {**keep, "added": now, "expires": None if always else now + ONCE_SECONDS}])


def allowed() -> list[dict[str, Any]]:
    now = time.time()
    return [e for e in _read(_paths()[1]) if _live(e, now)]


def revoke(code: str) -> int:
    path = _paths()[1]
    if not path.exists():
        return 0
    with _locked(path):
        entries = _read(path)
        kept = [e for e in entries if e.get("code") != code]
        _write(path, kept)
    return len(entries) - len(kept)


def hint(verdict: Verdict, can_ask: bool = False) -> str:
    """Added to a stopped call's reason: how the user can let it through.

    `can_ask`: the agent shows the reason next to a Yes/No prompt, so keep it short.
    """
    if not verdict.allow_code:
        return ""
    if can_ask:
        how = "type /roguestop:allow" if _plugin() else f"run `{_command()} allow {verdict.allow_code} --always`"
        return f". To stop being asked about exactly this, {how}"
    return (f". To allow exactly this, the user can run `{_command()} allow {verdict.allow_code}` in their own terminal"
            " (add --always to stop asking in this folder)")


def _plugin() -> Path | None:
    """The plugin's command line script, when running from the plugin, which puts nothing on PATH."""
    import sys

    if Path(sys.argv[0]).name == "roguestop_lite.py":
        return Path(sys.argv[0]).resolve()
    root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    return Path(root) / "scripts" / "roguestop_lite.py" if root else None


def _command() -> str:
    script = _plugin()
    return f'python3 "{script}"' if script else "roguestop"


def run(code: str | None, always: bool = False, listing: bool = False, remove: str | None = None) -> int:
    """`roguestop allow`, shared by the full and the plugin's command line. Returns an exit code."""
    import sys

    from .report import describe_args

    def show(e: dict[str, Any], limit: int = 200) -> None:
        print(f"{e.get('code')}  {describe_args(e.get('args'), limit)}\n        in {describe_args({'path': str(e.get('folder'))})}")

    if listing:
        rows = allowed()
        for e in rows:
            show(e)
            print("        " + ("always" if e.get("expires") is None else "once, within the hour"))
        if not rows:
            print("Nothing is allowed.")
        return 0
    if remove:
        gone = revoke(remove)
        print("Removed: it will ask again." if gone else f"Nothing allowed has the code {remove}.")
        return 0 if gone else 1
    if not code:
        rows = pending()
        for e in rows[-10:]:
            show(e)
        print(f"\nAllow one from your own terminal: {_command()} allow <code>\nAdd --always to stop asking about it in that folder."
              if rows else "Nothing has been stopped in the last day.")
        return 0
    found = pending(code.lower())
    if not found:
        print(f"No call stopped in the last day has the code {code}. Run `{_command()} allow` to list them.")
        return 1
    entry = found[-1]
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Only a person can allow a command. Run this yourself, in your own terminal.")
        return 1
    print("This call was stopped:\n")
    show(entry, limit=100_000)  # never ask about a command that is only partly shown
    for why in entry.get("why") or []:
        print(f"        {describe_args({'path': str(why)})}")
    print("\nAllow exactly this, in this folder, " + ("every time?" if always else "once, within the next hour?"))
    try:
        answer = input('Type "yes" to allow: ')
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer.strip().lower() != "yes":
        print("Not allowed.")
        return 1
    try:
        grant(entry, always)
    except ValueError as exc:
        print(exc)
        return 1
    print("Allowed. Tell your agent to try again."
          + (f" Undo with `{_command()} allow --remove {entry['code']}`." if always else ""))
    return 0
