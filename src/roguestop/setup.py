"""`roguestop setup`, `uninstall` and `doctor`: find installed agents, hook or unhook them, and prove it works.

Every agent hook runs the command `roguestop hook <agent>` by name, so the
command has to be on PATH when the agent starts it. That is why the install
advice is `pipx install roguestop` or `uv tool install roguestop`, not a
one-off `uvx` run, and why `doctor` checks PATH first.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .audit import AuditLog, home
from .integrations.registry import get as get_adapter
from .policy import load as load_policy
from .textio import read_json, read_text, write_json


@dataclass(frozen=True)
class Agent:
    key: str          # the name used by `roguestop install <key>`
    label: str
    binaries: tuple[str, ...]
    config_dir: Callable[[], Path]


def _env_dir(var: str, default: str) -> Callable[[], Path]:
    return lambda: Path(os.environ.get(var, Path.home() / default))


AGENTS: tuple[Agent, ...] = (
    Agent("claude-code", "Claude Code", ("claude",), lambda: Path.home() / ".claude"),
    Agent("codex", "Codex CLI", ("codex",), _env_dir("CODEX_HOME", ".codex")),
    Agent("gemini", "Gemini CLI", ("gemini",), lambda: Path.home() / ".gemini"),
    Agent("cursor", "Cursor", ("cursor-agent", "cursor"), lambda: Path.home() / ".cursor"),
    Agent("copilot", "GitHub Copilot CLI", ("copilot",), _env_dir("COPILOT_HOME", ".copilot")),
)

BY_KEY = {a.key: a for a in AGENTS}


def detected(agent: Agent) -> bool:
    """True if the agent's command is on PATH or its config folder exists."""
    return any(shutil.which(b) for b in agent.binaries) or agent.config_dir().is_dir()


def settings_path(agent: Agent, user: bool, cwd: Path) -> Path:
    if agent.key == "claude-code":
        return (Path.home() if user else cwd) / ".claude" / "settings.json"
    return get_adapter(agent.key).settings_path(user, cwd)


def plugin_enabled(cwd: Path) -> bool:
    """True if Claude Code has the RogueStop plugin switched on, for this user or this project."""
    enabled: dict[str, object] = {}
    for path in (Path.home() / ".claude" / "settings.json", cwd / ".claude" / "settings.json",
                 cwd / ".claude" / "settings.local.json"):  # later files win, as in Claude Code
        try:
            found = read_json(path).get("enabledPlugins")
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(found, dict):
            enabled.update(found)
    return any(name.split("@")[0] == "roguestop" and on for name, on in enabled.items())


def is_installed(agent: Agent, user: bool, cwd: Path) -> bool:
    path = settings_path(agent, user, cwd)
    try:
        return "roguestop hook" in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def install_one(agent: Agent, user: bool, cwd: Path) -> Path:
    path = settings_path(agent, user, cwd)
    if agent.key == "claude-code":
        from .integrations.claude_code import install
        return install(path)
    adapter = get_adapter(agent.key)
    return adapter.install(path)


def setup(keys: list[str] | None, user: bool, cwd: Path) -> list[tuple[Agent, str, Path | None]]:
    """Hook the named agents, or every detected one. Returns (agent, outcome, path) rows.

    Outcomes: "installed", "already installed", "protected by the plugin", "not found", "unreadable".
    """
    rows: list[tuple[Agent, str, Path | None]] = []
    chosen = [BY_KEY[k] for k in keys] if keys else list(AGENTS)
    for agent in chosen:
        path = settings_path(agent, user, cwd)
        if not keys and not detected(agent):
            rows.append((agent, "not found", None))
        elif is_installed(agent, user, cwd):
            rows.append((agent, "already installed", path))
        elif agent.key == "claude-code" and plugin_enabled(cwd):
            # Hooks on top of the plugin would check and log every call twice.
            rows.append((agent, "protected by the plugin", None))
        else:
            try:
                rows.append((agent, "installed", install_one(agent, user, cwd)))
            except (ValueError, AttributeError, TypeError):
                rows.append((agent, "unreadable", path))  # not plain JSON, e.g. it has comments
    return rows


# -- uninstall ------------------------------------------------------------------

_OURS = re.compile(r"^(roguestop|agentguard) hook ")
_GEMINI_ENV = ("ROGUESTOP_HOME", "ROGUESTOP_POLICY", "ROGUESTOP_UNATTENDED")


def _is_ours(entry: object) -> bool:
    return isinstance(entry, dict) and any(
        isinstance(entry.get(k), str) and _OURS.match(entry[k]) for k in ("command", "bash", "powershell"))


def _strip_hooks(data: dict) -> bool:
    """Remove RogueStop's entries from a hooks file, in place, leaving everyone else's. True if any were there."""
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return False
    changed = False
    for event in list(hooks):
        if not isinstance(hooks[event], list):
            continue
        kept = []
        for entry in hooks[event]:
            if _is_ours(entry):
                changed = True
                continue
            inner = entry.get("hooks") if isinstance(entry, dict) else None
            if isinstance(inner, list) and any(_is_ours(h) for h in inner):
                changed = True
                rest = [h for h in inner if not _is_ours(h)]
                if not rest:
                    continue
                entry = {**entry, "hooks": rest}
            kept.append(entry)
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if changed and not hooks:
        del data["hooks"]
    return changed


def _strip_gemini_env(data: dict) -> None:
    security = data.get("security")
    redaction = security.get("environmentVariableRedaction") if isinstance(security, dict) else None
    if not isinstance(redaction, dict) or not isinstance(redaction.get("allowed"), list):
        return
    redaction["allowed"] = [v for v in redaction["allowed"] if v not in _GEMINI_ENV]
    if not redaction["allowed"]:
        del redaction["allowed"]
    if not redaction:
        del security["environmentVariableRedaction"]
    if not security:
        del data["security"]


def uninstall(keys: list[str] | None, cwd: Path) -> list[tuple[Agent, str, Path]]:
    """Take RogueStop's hooks out of the user's settings and this folder's. Returns (agent, outcome, path) rows.

    Only files that mention RogueStop are listed. Outcomes: "removed", "unreadable".
    """
    rows: list[tuple[Agent, str, Path]] = []
    seen: set[Path] = set()
    for agent in [BY_KEY[k] for k in keys] if keys else AGENTS:
        for user in (True, False):
            path = settings_path(agent, user, cwd)
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            text = path.read_text(encoding="utf-8", errors="replace")
            if not re.search(r"\b(roguestop|agentguard) hook ", text):
                continue
            try:
                data = json.loads(read_text(path))
                removed = isinstance(data, dict) and _strip_hooks(data)
            except ValueError:
                removed = False
            if not removed:
                rows.append((agent, "unreadable", path))
                continue
            if agent.key == "gemini":
                _strip_gemini_env(data)
            if set(data) <= {"version"}:
                path.unlink()  # nothing but our hooks was in it
            else:
                write_json(path, data)
            rows.append((agent, "removed", path))
    return rows


# -- doctor -------------------------------------------------------------------

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass(frozen=True)
class Check:
    status: str
    label: str
    detail: str = ""


_SELF_TEST_EVENT = {
    "hook_event_name": "PreToolUse",
    "session_id": "roguestop-doctor",
    "tool_name": "Bash",
    "tool_input": {"command": "q chat --trust-all-tools --no-interactive 'delete cloud resources'"},
    "cwd": os.getcwd(),
}


def _self_test(exe: str) -> Check:
    """Run the real hook command on a dangerous call, in a scratch home so no log is touched."""
    with tempfile.TemporaryDirectory() as scratch:
        env = {**os.environ, "ROGUESTOP_HOME": scratch}
        try:
            proc = subprocess.run([exe, "hook", "claude-code"], input=json.dumps(_SELF_TEST_EVENT),
                                  capture_output=True, encoding="utf-8", errors="replace", timeout=30, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return Check(FAIL, "Hook self-test", f"could not run `{exe} hook claude-code`: {exc}")
    try:
        verdict = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"]
    except (ValueError, KeyError):
        return Check(FAIL, "Hook self-test", f"no decision came back. stderr: {proc.stderr.strip()[:200] or 'empty'}")
    if verdict == "deny":
        return Check(OK, "Hook self-test", "a dangerous call (agent launched with approvals off) was blocked")
    return Check(FAIL, "Hook self-test", f"a dangerous call got '{verdict}', expected 'deny'")


def path_check() -> Check:
    """Will an agent, started later from somewhere else, find the `roguestop` command?"""
    label = "`roguestop` on PATH"
    exe = shutil.which("roguestop")
    advice = "Install with `pipx install roguestop` or `uv tool install roguestop`."
    if not exe:
        return Check(FAIL, label, "agents call it by name, so hooks would not run. " + advice
                     + " If you just did, open a new terminal (after `pipx ensurepath`).")
    if "archive-v0" in Path(exe).parts:  # uvx puts its throwaway environment first on PATH
        return Check(FAIL, label, f"only as a temporary `uvx` copy ({exe}), which agents can't find. " + advice)
    venv = os.environ.get("VIRTUAL_ENV")
    if venv and Path(venv) in Path(exe).parents:
        return Check(WARN, label, f"only while this virtual environment is active ({venv}). Agents started "
                     "outside it would be unprotected. " + advice)
    return Check(OK, label, exe)


def doctor(cwd: Path) -> list[Check]:
    checks: list[Check] = []
    v = sys.version_info
    checks.append(Check(OK if v >= (3, 10) else FAIL, "Python", f"{v.major}.{v.minor}.{v.micro}"))
    on_path = path_check()

    try:
        import yaml  # noqa: F401
        checks.append(Check(OK, "PyYAML", "full policy syntax"))
    except ImportError:
        checks.append(Check(WARN, "PyYAML", "missing: custom_rules in a policy need `pip install pyyaml`"))

    try:
        pol = load_policy(search_from=str(cwd))
        problems = list(getattr(pol, "warnings", None) or [])
        checks.append(Check(OK, "Policy", f"mode: {pol.mode}"))
    except Exception as exc:  # a policy file we can't read must be reported, not crash the check
        problems = [f"could not be read: {exc}"]
    checks.extend(Check(FAIL, "Policy", " ".join(p.split())) for p in problems)

    protected = by_name = False
    for agent in AGENTS:
        plugin = agent.key == "claude-code" and plugin_enabled(cwd)
        if not (plugin or detected(agent)):
            continue
        scopes = [("user", True)] if cwd == Path.home() else [("user", True), ("project", False)]
        hooked = [scope for scope, user in scopes if is_installed(agent, user, cwd)]
        if plugin and hooked:
            protected = by_name = True
            checks.append(Check(WARN, agent.label, "hooked twice, by the plugin and by settings.json, so each call is "
                                "checked and logged twice: run `roguestop uninstall claude-code` to keep only the plugin"))
        elif plugin:
            protected = True
            checks.append(Check(OK, agent.label, "protected (plugin)"))
        elif hooked:
            protected = by_name = True
            detail = f"hooks installed ({', '.join(hooked)})"
            if agent.key == "codex":  # Codex keeps its own list of trusted hooks; an installed hook may not run
                checks.append(Check(WARN, agent.label, detail + ". Codex skips them until you approve them: run /hooks in Codex"))
            else:
                checks.append(Check(OK, agent.label, detail))
        else:
            checks.append(Check(WARN, agent.label, f"NOT protected: run `roguestop setup {agent.key}`"))
    if not protected:
        checks.append(Check(FAIL, "Agents", "no agent is protected yet: run `roguestop setup`"))

    # The plugin runs its own bundled copy, so a missing command only matters to hooks that call it by name.
    if on_path.status == FAIL and protected and not by_name:
        on_path = Check(WARN, on_path.label, on_path.detail)
    checks.insert(1, on_path)

    log = home() / "audit.jsonl"
    if log.exists():
        ok, n, msg = AuditLog(log).verify()
        checks.append(Check(OK if ok else FAIL, "Audit log", f"{n} records, chain intact" if ok else f"TAMPERED: {msg}"))
    else:
        checks.append(Check(OK, "Audit log", "none yet (created on the first tool call)"))

    exe = shutil.which("roguestop")
    if exe:
        checks.append(_self_test(exe))
    return checks
