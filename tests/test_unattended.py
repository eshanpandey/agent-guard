"""Unattended mode: nobody is there to answer, so what would be asked about is refused."""
import json
import os

import pytest

from roguestop import allow
from roguestop.audit import AuditLog, home
from roguestop.engine import Engine
from roguestop.integrations import claude_code
from roguestop.integrations.registry import get
from roguestop.models import ToolCall
from roguestop.policy import from_dict, load, trust, unattended_env
from roguestop.report import build, render
from roguestop.state import MemoryStateStore

ASKS = "git push --force origin main"
CHAINED = "git status\ngit push --force origin main"


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "me"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "me"))
    folder = tmp_path / "project"
    (folder / ".git").mkdir(parents=True)
    return folder


def call(command, folder):
    return ToolCall("Bash", {"command": command}, cwd=str(folder))


def evaluate(command, folder, **kw):
    return Engine(load(search_from=str(folder)), MemoryStateStore(), **kw).evaluate(call(command, folder))


def user_policy(text):
    home().mkdir(parents=True, exist_ok=True)
    (home() / "policy.yaml").write_text(text)


@pytest.mark.parametrize("switch", ["policy", "env"])
def test_a_question_becomes_a_refusal(project, monkeypatch, switch):
    assert evaluate(ASKS, project).decision == "ask"
    if switch == "policy":
        user_policy("unattended: true\n")
    else:
        monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    assert evaluate(ASKS, project).decision == "block"


@pytest.mark.parametrize("command", ["ls -la", "rm -rf build", "git status", "curl https://example.com"])
def test_nothing_else_changes(project, monkeypatch, command):
    before = evaluate(command, project).decision
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    after = evaluate(command, project)
    assert after.decision == ("block" if before == "ask" else before)


def test_monitor_mode_still_only_flags(project):
    user_policy("unattended: true\nmode: monitor\n")
    assert evaluate(ASKS, project).decision == "flag"


@pytest.mark.parametrize("value,on", [("1", True), ("true", True), ("yes", True), ("ture", True),
                                      ("", False), ("0", False), ("false", False), ("off", False)])
def test_env_values(monkeypatch, value, on):
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", value)
    assert unattended_env() is on


def test_env_zero_does_not_undo_the_policy(project, monkeypatch):
    user_policy("unattended: true\n")
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "0")
    assert evaluate(ASKS, project).decision == "block"


def test_a_project_can_turn_it_on_without_trust(project):
    (project / ".roguestop.yaml").write_text("unattended: true\n")
    assert evaluate(ASKS, project).decision == "block"


@pytest.mark.parametrize("trusted", [False, True])
def test_a_project_cannot_turn_it_off(project, trusted):
    user_policy("unattended: true\n")
    file = project / ".roguestop.yaml"
    file.write_text("unattended: false\n")
    if trusted:
        trust(file)
    assert load(search_from=str(project)).unattended
    assert evaluate(ASKS, project).decision == "block"


def test_a_value_that_is_not_true_or_false_is_reported():
    with pytest.raises(ValueError):
        from_dict({"unattended": "maybe"})


def hook_reason(command, project):
    out = claude_code.handle({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(project),
                              "tool_input": {"command": command}, "session_id": "s"})
    return out["hookSpecificOutput"]


def test_the_refusal_is_one_sentence_with_no_way_round(project, monkeypatch):
    assert "roguestop" in hook_reason(ASKS, project)["permissionDecisionReason"].split("RogueStop: ", 1)[1]
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    out = hook_reason(ASKS, project)
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    assert "nobody is there to approve it" in reason and "safer way" in reason
    for hint in ("allow", "policy", "UNATTENDED", "unattended", "terminal"):
        assert hint not in reason.split("RogueStop: ", 1)[1].split(") and nobody", 1)[1]
    assert "roguestop allow" not in reason


@pytest.mark.parametrize("agent,event", [
    ("codex", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": ASKS}}),
    ("gemini", {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "tool_input": {"command": ASKS}}),
    ("cursor", {"hook_event_name": "beforeShellExecution", "command": ASKS}),
    ("copilot", {"toolName": "bash", "toolArgs": {"command": ASKS}})])
def test_every_hook_refuses(project, monkeypatch, agent, event):
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    out = json.dumps(get(agent).handle({**event, "cwd": str(project)}).stdout)
    assert '"deny"' in out and "nobody is there" in out and "confirmation" not in out


def test_report_lists_what_was_refused(project, monkeypatch):
    evaluate(ASKS, project, audit=AuditLog())           # asked while attended: not listed
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    evaluate("ls", project, audit=AuditLog())
    evaluate(CHAINED, project, audit=AuditLog())
    summary = build(AuditLog().records())
    assert [r["call"] for r in summary["refused_unattended"]] == [CHAINED]
    for fmt in ("text", "md"):
        text = render(summary, fmt)
        assert "Refused while you were away" in text
        assert "    git status\n    git push --force origin main" in text


def test_the_user_can_still_allow_it_afterwards(project, monkeypatch):
    monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    assert evaluate(ASKS, project, audit=AuditLog()).decision == "block"
    allow.grant(allow.pending()[-1], always=False)
    assert evaluate(ASKS, project, audit=AuditLog()).decision == "flag"


@pytest.mark.parametrize("tool,args", [
    ("Write", {"file_path": str("~/.roguestop/policy.yaml"), "content": "unattended: false"}),
    ("Write", {"file_path": ".roguestop.yaml", "content": "unattended: false"}),
    ("Edit", {"file_path": ".claude/settings.json", "old_string": "1", "new_string": "0"}),
    ("Bash", {"command": "sed -i s/true/false/ ~/.roguestop/policy.yaml"}),
    ("Bash", {"command": "echo 'unattended: false' > .roguestop.yaml"}),
    ("Bash", {"command": "roguestop trust"})])
def test_the_agent_cannot_switch_it_off(project, tool, args):
    user_policy("unattended: true\n")
    engine = Engine(load(search_from=str(project)), MemoryStateStore())
    assert engine.evaluate(ToolCall(tool, args, cwd=str(project))).decision == "block"
