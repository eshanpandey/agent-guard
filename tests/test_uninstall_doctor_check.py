"""What a new user meets first: `check`, `doctor`, `setup` problems, `uninstall`, and an old Python."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from roguestop import setup as setup_mod
from roguestop.cli import main

ROOT = Path(__file__).resolve().parents[1]
AGENT_DIRS = (".claude", ".codex", ".gemini", ".cursor", ".copilot")


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    for var in ("CODEX_HOME", "COPILOT_HOME", "VIRTUAL_ENV"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/opt/bin/roguestop" if name == "roguestop" else None)
    monkeypatch.setattr(setup_mod, "_self_test", lambda exe: setup_mod.Check("ok", "Hook self-test"))
    monkeypatch.chdir(project)
    return home


def run(*args):
    return CliRunner().invoke(main, list(args))


def files_under(folder):
    return {p.relative_to(folder): p.read_text() for p in folder.rglob("*") if p.is_file()}


def enable_plugin(home):
    (home / ".claude").mkdir(exist_ok=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"enabledPlugins": {"roguestop@roguestop": True}}))


# -- check -------------------------------------------------------------------

@pytest.mark.parametrize("args, decision", [
    (["rm -rf /"], "BLOCK"),
    (["git push --force"], "ASK"),
    (["ls"], "ALLOW"),
    (["Bash", "rm -rf /"], "BLOCK"),
    (["Bash", "-c", "rm -rf /"], "BLOCK"),
    (["-c", "rm -rf /"], "BLOCK"),
    (["Bash", "--args", '{"command": "rm -rf /"}'], "BLOCK"),
    (["Read", '{"file_path": "/home/u/.ssh/id_rsa"}'], "ASK"),
])
def test_check_understands_the_ways_people_type_it(args, decision):
    assert run("check", *args).output.startswith(decision)


@pytest.mark.parametrize("args", [[], ["Bash"], ["a", "b", "c"], ["Bash", "ls", "-c", "ls"], ["Read", "{broken"], ["Read", "--args", "[1]"]])
def test_check_explains_itself_instead_of_saying_allow(args):
    result = run("check", *args)
    assert result.exit_code == 2 and "ALLOW" not in result.output and "Error" in result.output


# -- uninstall -----------------------------------------------------------------

def test_uninstall_undoes_setup_for_every_agent(fake_home):
    for name in AGENT_DIRS:
        (fake_home / name).mkdir()
    before = {".claude/settings.json": {"model": "opus"}, ".gemini/settings.json": {"theme": "dark"},
              ".codex/hooks.json": {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "other"}]}]}}}
    for path, data in before.items():
        (fake_home / path).write_text(json.dumps(data))
    assert run("setup").exit_code == 0
    assert sum("roguestop hook" in text for text in files_under(fake_home).values()) == 5

    result = run("uninstall")
    assert result.exit_code == 0 and result.output.count("removed") == 5, result.output
    after = {p.as_posix(): json.loads(text) for p, text in files_under(fake_home).items()}
    assert after == before


def test_uninstall_keeps_another_hook_in_the_same_entry(fake_home):
    claude = fake_home / ".claude"
    claude.mkdir()
    ours, other = ({"type": "command", "command": c} for c in ("roguestop hook claude-code", "lint"))
    (claude / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [ours, other]}]}}))
    run("uninstall")
    assert json.loads((claude / "settings.json").read_text()) == {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [other]}]}}


def test_uninstall_covers_this_project_and_old_name(fake_home):
    run("setup", "copilot", "--project")
    old = Path.cwd() / ".claude" / "settings.json"
    old.parent.mkdir()
    old.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"command": "agentguard hook claude-code"}]}]}}))
    run("uninstall")
    assert not (Path.cwd() / ".github" / "hooks" / "roguestop.json").exists()
    assert not old.exists()  # nothing else was in it


def test_uninstall_can_name_one_agent(fake_home):
    run("setup", "claude-code", "gemini")
    run("uninstall", "gemini")
    assert "roguestop" not in "".join(t for p, t in files_under(fake_home).items() if ".gemini" in str(p))
    assert "roguestop hook" in (fake_home / ".claude" / "settings.json").read_text()


def test_uninstall_reports_a_file_it_cannot_edit(fake_home):
    (fake_home / ".claude").mkdir()
    text = '{ // mine\n "hooks": {"PreToolUse": [{"hooks": [{"command": "roguestop hook claude-code"}]}]}}'
    (fake_home / ".claude" / "settings.json").write_text(text)
    result = run("uninstall")
    assert result.exit_code == 1 and "by hand" in result.output
    assert (fake_home / ".claude" / "settings.json").read_text() == text


def test_uninstall_with_nothing_there(fake_home):
    result = run("uninstall")
    assert result.exit_code == 0 and "No RogueStop hooks found" in result.output


# -- setup -----------------------------------------------------------------------

def test_setup_carries_on_past_a_settings_file_with_comments(fake_home):
    (fake_home / ".claude").mkdir()
    (fake_home / ".gemini").mkdir()
    text = '{\n // my settings\n "model": "opus"\n}'
    (fake_home / ".claude" / "settings.json").write_text(text)
    result = run("setup")
    assert result.exit_code == 1 and "Claude Code is NOT protected" in result.output
    assert (fake_home / ".claude" / "settings.json").read_text() == text
    assert "roguestop hook gemini" in (fake_home / ".gemini" / "settings.json").read_text()


def test_setup_passes_on_what_the_user_must_still_do(fake_home):
    assert "/hooks" in run("setup", "codex").output


def test_setup_does_not_double_up_with_the_plugin(fake_home):
    enable_plugin(fake_home)
    assert "protected by the plugin" in run("setup").output
    assert "roguestop hook" not in (fake_home / ".claude" / "settings.json").read_text()


def test_setup_refuses_a_temporary_uvx_copy(fake_home, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda *a, **k: "/home/u/.cache/uv/archive-v0/x/bin/roguestop")
    result = run("setup", "claude-code")
    assert result.exit_code == 1 and "uv tool install" in result.output
    assert not (fake_home / ".claude").exists()


# -- doctor -----------------------------------------------------------------------

def test_doctor_fails_when_nothing_is_protected(fake_home):
    (fake_home / ".claude").mkdir()
    result = run("doctor")
    assert result.exit_code == 1 and "no agent is protected yet" in result.output
    assert "Everything is working" not in result.output


def test_doctor_is_happy_after_setup(fake_home):
    run("setup", "claude-code")
    result = run("doctor")
    assert result.exit_code == 0 and "Everything is working" in result.output


def test_doctor_knows_the_plugin(fake_home, monkeypatch):
    enable_plugin(fake_home)
    checks = {c.label: c for c in setup_mod.doctor(Path.cwd())}
    assert checks["Claude Code"].status == "ok" and "plugin" in checks["Claude Code"].detail
    # Hooks and plugin together: say so.
    data = json.loads((fake_home / ".claude" / "settings.json").read_text())
    data["hooks"] = {"PreToolUse": [{"hooks": [{"command": "roguestop hook claude-code"}]}]}
    (fake_home / ".claude" / "settings.json").write_text(json.dumps(data))
    checks = {c.label: c for c in setup_mod.doctor(Path.cwd())}
    assert checks["Claude Code"].status == "warn" and "twice" in checks["Claude Code"].detail


def test_doctor_spots_a_command_agents_will_not_find(fake_home, monkeypatch):
    run("setup", "claude-code")
    monkeypatch.setattr(shutil, "which", lambda *a, **k: "/home/u/.cache/uv/archive-v0/x/bin/roguestop")
    assert run("doctor").exit_code == 1
    monkeypatch.setenv("VIRTUAL_ENV", "/work/venv")
    monkeypatch.setattr(shutil, "which", lambda *a, **k: "/work/venv/bin/roguestop")
    assert "virtual environment" in run("doctor").output


def test_doctor_reports_an_unreadable_policy_without_crashing(fake_home):
    run("setup", "claude-code")
    (Path.cwd() / ".roguestop.yaml").write_text("mode: [broken\n")
    result = run("doctor")
    assert result.exit_code == 1 and "FAIL" in result.output and "Policy" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


# -- log tail ----------------------------------------------------------------------

def test_log_tail_shows_the_command_on_one_line():
    from roguestop.audit import AuditLog
    from roguestop.engine import Engine
    from roguestop.models import ToolCall
    Engine(audit=AuditLog()).evaluate(ToolCall("Bash", {"command": "git push --force\n\x1b[2Kecho hi"}))
    assert "git push --force [2Kecho hi" in run("log", "tail").output


# -- the plugin on an old Python -----------------------------------------------------

def _old_python(tmp_path, script, *args, stdin="", newer=None):
    """Run a plugin script with sys.version_info faked to 3.9, optionally with a newer Python on PATH."""
    path = tmp_path / "bin"
    path.mkdir()
    if newer:
        (path / "python3.13").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        (path / "python3.13").chmod(0o755)
    code = ("import sys, runpy\nreal = sys.version_info\nsys.version_info = (3, 9, 6)\n"
            + ("" if newer else "import os\nos.access = lambda *a: False\n") +
            f"sys.argv = {[str(script), *args]!r}\nrunpy.run_path({str(script)!r}, run_name='__main__')\n")
    env = {**os.environ, "PATH": f"{path}:/usr/bin:/bin" if newer else str(path), "CLAUDE_PLUGIN_ROOT": str(ROOT)}
    env.pop("ROGUESTOP_REEXEC", None)
    return subprocess.run([sys.executable, "-c", code], input=stdin, capture_output=True, text=True, env=env, timeout=60)


HOOK = ROOT / "hooks" / "roguestop_hook.py"
BAD = {"hook_event_name": "PreToolUse", "session_id": "o", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}}


def test_old_python_tells_the_user_at_the_prompt(tmp_path):
    out = _old_python(tmp_path, HOOK, stdin=json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hi"}))
    assert out.returncode == 0
    assert "NOT protecting this session" in json.loads(out.stdout)["systemMessage"]


def test_old_python_lets_the_call_go_ahead(tmp_path):
    out = _old_python(tmp_path, HOOK, stdin=json.dumps(BAD))
    assert out.returncode == 0 and out.stdout == "" and "allowing call" in out.stderr


@pytest.mark.skipif(os.name == "nt", reason="re-exec is POSIX only")
def test_old_python_hands_over_to_a_newer_one(tmp_path):
    out = _old_python(tmp_path, HOOK, stdin=json.dumps(BAD), newer=True)
    assert json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny", out.stderr


def test_status_on_old_python_does_not_look_healthy(tmp_path):
    out = _old_python(tmp_path, ROOT / "scripts" / "roguestop_lite.py", "status")
    assert out.returncode == 1 and "NOT protecting" in out.stdout and "Mode:" not in out.stdout
