"""`roguestop setup` and `roguestop doctor`: find installed agents, hook them, and prove it works.

Every agent hook runs the command `roguestop hook <agent>` by name, so the
command has to be on PATH when the agent starts it. That is why the install
advice is `pipx install roguestop` or `uv tool install roguestop`, not a
one-off `uvx` run, and why `doctor` checks PATH first.
"""

from __future__ import annotations

import json
import os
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


def is_installed(agent: Agent, user: bool, cwd: Path) -> bool:
    path = settings_path(agent, user, cwd)
    try:
        return "roguestop hook" in path.read_text()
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

    Outcomes: "installed", "already installed", "not found".
    """
    rows: list[tuple[Agent, str, Path | None]] = []
    chosen = [BY_KEY[k] for k in keys] if keys else list(AGENTS)
    for agent in chosen:
        if not keys and not detected(agent):
            rows.append((agent, "not found", None))
        elif is_installed(agent, user, cwd):
            rows.append((agent, "already installed", settings_path(agent, user, cwd)))
        else:
            rows.append((agent, "installed", install_one(agent, user, cwd)))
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
                                  capture_output=True, text=True, timeout=30, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return Check(FAIL, "Hook self-test", f"could not run `{exe} hook claude-code`: {exc}")
    try:
        verdict = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"]
    except (ValueError, KeyError):
        return Check(FAIL, "Hook self-test", f"no decision came back. stderr: {proc.stderr.strip()[:200] or 'empty'}")
    if verdict == "deny":
        return Check(OK, "Hook self-test", "a dangerous call (agent launched with approvals off) was blocked")
    return Check(FAIL, "Hook self-test", f"a dangerous call got '{verdict}', expected 'deny'")


def doctor(cwd: Path) -> list[Check]:
    checks: list[Check] = []
    v = sys.version_info
    checks.append(Check(OK if v >= (3, 10) else FAIL, "Python", f"{v.major}.{v.minor}.{v.micro}"))

    exe = shutil.which("roguestop")
    if exe:
        checks.append(Check(OK, "`roguestop` on PATH", exe))
    else:
        checks.append(Check(FAIL, "`roguestop` on PATH",
                            "agents call it by name, so hooks would silently do nothing. "
                            "Install with `pipx install roguestop` or `uv tool install roguestop`."))

    try:
        import yaml  # noqa: F401
        checks.append(Check(OK, "PyYAML", "full policy syntax"))
    except ImportError:
        checks.append(Check(WARN, "PyYAML", "missing: custom_rules in a policy need `pip install pyyaml`"))

    pol = load_policy(search_from=str(cwd))
    checks.append(Check(OK, "Policy", f"mode: {pol.mode}"))

    any_hooked = False
    for agent in AGENTS:
        if not detected(agent):
            continue
        hooked = [scope for scope, user in (("user", True), ("project", False)) if is_installed(agent, user, cwd)]
        if hooked:
            any_hooked = True
            checks.append(Check(OK, agent.label, "protected (" + ", ".join(hooked) + ")"))
        else:
            checks.append(Check(WARN, agent.label, f"found, but not protected: run `roguestop install {agent.key} --user`"))
    if not any_hooked:
        checks.append(Check(WARN, "Agents", "no hooked agent found: run `roguestop setup`"))

    log = home() / "audit.jsonl"
    if log.exists():
        ok, n, msg = AuditLog(log).verify()
        checks.append(Check(OK if ok else FAIL, "Audit log", f"{n} records, chain intact" if ok else f"TAMPERED: {msg}"))
    else:
        checks.append(Check(OK, "Audit log", "none yet (created on the first flagged call)"))

    if exe:
        checks.append(_self_test(exe))
    return checks
