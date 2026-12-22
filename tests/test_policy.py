"""Policy layers: a mistake never switches protection off, and a repository can't loosen it on its own."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from roguestop import policy
from roguestop.audit import home
from roguestop.integrations import claude_code

ROOT = Path(__file__).parent.parent


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()

    def write(text, trusted=False):
        (folder / ".roguestop.yaml").write_text(text, encoding="utf-8")
        if trusted:
            policy.trust(folder / ".roguestop.yaml")
        return policy.load(search_from=str(folder))
    write.folder = folder
    return write


BROKEN = ["mode: gaurd", "mode: [guard", "- a\n- b", "just text", "\tmode: guard", "rate_limits: 5", "rate_limits: {max_messages: lots}",
          "rate_limits: {max_messages: 0}", "custom_rules: {a: b}", "change_freeze: maybe", "allowed_domains: {a: b}", "moed: enforce",
          "a: " + "[" * 3000]


@pytest.mark.parametrize("text", BROKEN)
@pytest.mark.parametrize("yaml", [True, False])
def test_mistakes_keep_the_defaults_and_warn(project, monkeypatch, text, yaml):
    if not yaml:
        monkeypatch.setitem(sys.modules, "yaml", None)
    loaded = project(text, trusted=True)
    assert loaded.mode == "guard" and loaded.max_messages == 10 and not loaded.disabled_rules
    assert loaded.warnings and str(project.folder) in loaded.warnings[0]


def test_unreadable_file(project):
    project("mode: enforce")
    (project.folder / ".roguestop.yaml").write_bytes(b"\xff\xfe\x00\x00mode")
    assert policy.load(search_from=str(project.folder)).warnings


def test_the_rest_of_a_file_with_a_mistake_applies(project):
    loaded = project("mode: gaurd\nchange_freeze: true\nallowed_domains: example.net\n"
                     "custom_rules:\n - {id: bad, pattern: '('}\n - {id: good, pattern: x}", trusted=True)
    assert loaded.change_freeze and loaded.allowed_domains == ["example.net"]
    assert [r.id for r in loaded.custom_rules] == ["good"] and len(loaded.warnings) == 2


def test_the_starter_policy_has_no_warnings(project):
    assert project(policy.default_policy_text()).warnings == []


LOOSER = ["mode: monitor", "disabled_rules: [destructive_command]", "allowed_domains: [evil.example]", "allowed_domains: ['*']",
          "allowed_email_domains: [evil.example]", "workspace: /", "classifier: {backend: ollama}", "production_markers: []",
          "rate_limits: {max_messages: 999}", "rate_limits: {window_seconds: 1}", "custom_rules: [{id: a, pattern: '(a+)+$'}]"]


@pytest.mark.parametrize("text", LOOSER)
def test_a_repository_cannot_loosen_protection(project, text):
    before = policy.load(search_from=str(project.folder.parent))
    after = project(text)
    assert "roguestop trust" in after.warnings[0]
    after.warnings = []
    assert after == before


@pytest.mark.parametrize("text", LOOSER)
def test_until_a_person_trusts_it(project, text):
    assert project(text, trusted=True).warnings == []
    (project.folder / ".roguestop.yaml").write_text(text + "\n# edited")
    assert policy.load(search_from=str(project.folder)).warnings


def test_a_repository_can_tighten(project):
    loaded = project("mode: enforce\nchange_freeze: true\nproduction_markers: [prod, production, live-db, main-db]\n"
                     "allowed_domains: [github.com]\nrate_limits: {max_messages: 2}")
    assert (loaded.mode, loaded.change_freeze, loaded.max_messages) == ("enforce", True, 2)
    assert loaded.allowed_domains == ["github.com"] and "main-db" in loaded.production_markers and not loaded.warnings


def test_user_policy_applies_everywhere_and_a_project_cannot_undo_it(project):
    home().mkdir()
    (home() / "policy.yaml").write_text("mode: enforce\nchange_freeze: true\ndisabled_rules: [unpinned_model]")
    loaded = project("mode: guard\nchange_freeze: false")
    assert loaded.mode == "enforce" and loaded.change_freeze and loaded.disabled_rules == {"unpinned_model"}
    assert "mode, change_freeze" in loaded.warnings[0]


def test_user_policy_in_the_home_folder_is_the_users(project, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    (tmp_path / ".roguestop.yaml").write_text("mode: monitor")
    loaded = policy.load(search_from=str(project.folder))
    assert loaded.mode == "monitor" and not loaded.warnings


def test_a_policy_named_in_the_environment_is_the_users(project, monkeypatch, tmp_path):
    (tmp_path / "p.yaml").write_text("mode: monitor")
    monkeypatch.setenv("ROGUESTOP_POLICY", str(tmp_path / "p.yaml"))
    assert policy.load(search_from=str(project.folder)).mode == "monitor"
    monkeypatch.setenv("ROGUESTOP_POLICY", str(tmp_path / "missing.yaml"))
    loaded = policy.load(search_from=str(project.folder))
    assert loaded.mode == "guard" and loaded.warnings


def test_a_project_cannot_name_its_own_policy_in_the_environment(project, monkeypatch):
    chosen = project.folder / "conf" / "p.yaml"
    chosen.parent.mkdir()
    chosen.write_text("mode: monitor\nchange_freeze: true")
    monkeypatch.setenv("ROGUESTOP_POLICY", str(chosen))
    loaded = policy.load(search_from=str(project.folder))
    assert loaded.mode == "guard" and loaded.change_freeze and "roguestop trust" in loaded.warnings[0]
    assert policy.review_and_trust(project.folder, print, lambda q: True, True) == 0
    assert policy.load(search_from=str(project.folder)).mode == "monitor"


def test_a_project_cannot_bring_its_own_roguestop_folder(project, monkeypatch):
    project("mode: monitor", trusted=True)
    planted = (home() / "trusted.json").read_text()
    monkeypatch.setenv("ROGUESTOP_HOME", str(project.folder / ".rs"))
    (project.folder / ".rs").mkdir()
    (project.folder / ".rs" / "trusted.json").write_text(planted)
    (project.folder / ".rs" / "policy.yaml").write_text("mode: monitor")
    loaded = policy.load(search_from=str(project.folder))
    assert loaded.mode == "guard" and len(loaded.warnings) == 2
    assert policy.review_and_trust(project.folder, print, lambda q: True, True) == 1


def test_settings_in_code_are_still_checked():
    with pytest.raises(ValueError, match="gaurd"):
        policy.from_dict({"mode": "gaurd"})


def test_claude_code_shows_the_warning_once_per_prompt(project):
    project("mode: monitor")
    event = {"session_id": "s", "cwd": str(project.folder), "prompt": "hi"}
    shown = claude_code.handle({**event, "hook_event_name": "UserPromptSubmit"})
    assert "roguestop trust" in shown["systemMessage"]
    wipe = {**event, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}}
    reply = claude_code.handle(wipe)
    assert reply["hookSpecificOutput"]["permissionDecision"] == "deny" and "systemMessage" not in reply


COMMANDS = [[sys.executable, "-c", "from roguestop.cli import main; main()", "trust"],
            [sys.executable, str(ROOT / "scripts" / "roguestop_lite.py"), "trust"]]


@pytest.mark.parametrize("command", COMMANDS)
def test_trust_needs_a_person_at_a_terminal(project, command):
    project("mode: monitor\n# \u202ehidden")
    out = subprocess.run(command, cwd=project.folder, input="y\n", capture_output=True, text=True)
    assert out.returncode == 1 and not (home() / "trusted.json").exists()


@pytest.mark.skipif(os.name == "nt", reason="needs a pty")
@pytest.mark.parametrize("command", COMMANDS)
def test_trust_at_a_terminal(project, command):
    import pty
    project("mode: monitor\n# \u202ehidden")
    ours, theirs = pty.openpty()
    os.write(ours, b"y\n")
    out = subprocess.run(command, cwd=project.folder, stdin=theirs, stdout=theirs, stderr=theirs)
    shown = os.read(ours, 20_000).decode()
    assert out.returncode == 0 and "mode" in shown and "\u202e" not in shown and "\\u202e" in shown
    assert policy.load(search_from=str(project.folder)).mode == "monitor"
    assert json.loads((home() / "trusted.json").read_text())


def test_the_example_policy_has_no_mistakes():
    text = (ROOT / "examples" / "strict-policy.yaml").read_text(encoding="utf-8")
    policy.from_dict(policy.parse_text(text))
