"""`roguestop setup` and `roguestop doctor`."""

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from roguestop import setup as setup_mod
from roguestop.cli import main


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    for var in ("CODEX_HOME", "COPILOT_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)
    return home


def test_nothing_found_installs_nothing(fake_home, tmp_path):
    rows = setup_mod.setup(None, user=True, cwd=tmp_path)
    assert {outcome for _, outcome, _ in rows} == {"not found"}
    assert not (fake_home / ".claude").exists()


def test_detects_by_config_folder_and_installs_user_hooks(fake_home, tmp_path):
    (fake_home / ".claude").mkdir()
    (fake_home / ".codex").mkdir()
    rows = {a.key: (outcome, path) for a, outcome, path in setup_mod.setup(None, user=True, cwd=tmp_path)}
    assert rows["claude-code"][0] == "installed" and rows["codex"][0] == "installed"
    assert rows["gemini"][0] == "not found"
    settings = json.loads((fake_home / ".claude" / "settings.json").read_text())
    assert "roguestop hook claude-code" in json.dumps(settings)
    assert "roguestop hook codex" in (fake_home / ".codex" / "hooks.json").read_text()


def test_detects_by_binary_on_path(fake_home, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/gemini" if name == "gemini" else None)
    rows = {a.key: o for a, o, _ in setup_mod.setup(None, user=True, cwd=tmp_path)}
    assert rows["gemini"] == "installed" and rows["claude-code"] == "not found"


def test_setup_is_idempotent_and_keeps_existing_settings(fake_home, tmp_path):
    claude = fake_home / ".claude"
    claude.mkdir()
    (claude / "settings.json").write_text(json.dumps({"model": "opus", "hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool"}]}]}}))
    setup_mod.setup(["claude-code"], user=True, cwd=tmp_path)
    again = setup_mod.setup(["claude-code"], user=True, cwd=tmp_path)
    assert again[0][1] == "already installed"
    text = (claude / "settings.json").read_text()
    data = json.loads(text)
    assert data["model"] == "opus" and "other-tool" in text
    assert text.count("roguestop hook claude-code") == 3  # prompt, pre, post: once each


def test_named_agent_is_installed_even_if_not_detected(fake_home, tmp_path):
    rows = setup_mod.setup(["cursor"], user=True, cwd=tmp_path)
    assert rows[0][1] == "installed" and (fake_home / ".cursor" / "hooks.json").exists()


def test_project_scope_writes_into_the_folder(fake_home, tmp_path):
    setup_mod.setup(["claude-code"], user=False, cwd=tmp_path)
    assert (tmp_path / ".claude" / "settings.json").exists()
    assert not (fake_home / ".claude").exists()


def test_cli_setup_and_doctor_reports(fake_home, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (fake_home / ".claude").mkdir()
    out = CliRunner().invoke(main, ["setup"]).output
    assert "Claude Code" in out and "installed" in out and "Restart" in out
    checks = {c.label: c for c in setup_mod.doctor(tmp_path)}
    assert checks["Claude Code"].status == "ok" and "user" in checks["Claude Code"].detail
    assert checks["`roguestop` on PATH"].status == "fail"  # which() is stubbed to find nothing


def test_doctor_warns_about_unprotected_agent(fake_home, tmp_path):
    (fake_home / ".gemini").mkdir()
    checks = {c.label: c for c in setup_mod.doctor(tmp_path)}
    assert checks["Gemini CLI"].status == "warn"
    assert "roguestop install gemini" in checks["Gemini CLI"].detail


def test_doctor_flags_a_tampered_log(fake_home, tmp_path, monkeypatch):
    monkeypatch.setenv("ROGUESTOP_HOME", str(tmp_path / "rs"))
    (tmp_path / "rs").mkdir()
    (tmp_path / "rs" / "audit.jsonl").write_text('{"prev": "bad", "hash": "bad"}\n')
    checks = {c.label: c for c in setup_mod.doctor(tmp_path)}
    assert checks["Audit log"].status == "fail"


def test_self_test_blocks_a_dangerous_call(tmp_path):
    exe = shutil.which("roguestop")
    if not exe:
        pytest.skip("roguestop is not on PATH in this environment")
    assert setup_mod._self_test(exe).status == "ok"
