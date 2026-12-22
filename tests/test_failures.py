"""A broken log, saved state or detector must not switch the guard off, and the user must hear about it."""
import json
import os
import stat

import pytest

from roguestop import detectors
from roguestop.audit import AuditLog, home
from roguestop.engine import Engine
from roguestop.integrations import claude_code
from roguestop.integrations.registry import get
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.state import FileStateStore

WIPE = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}}


def _denied(reply):
    return reply["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("size", [70_000, 3_000_000])
def test_a_huge_call_does_not_break_later_ones(tmp_path, size):
    big = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Write", "cwd": str(tmp_path),
           "tool_input": {"file_path": str(tmp_path / "a.txt"), "content": "é" * size}}
    assert claude_code.handle(big) is None
    assert _denied(claude_code.handle({**WIPE, "cwd": str(tmp_path)}))
    ok, n, message = AuditLog().verify()
    assert ok and n == 2, message
    assert AuditLog().path.stat().st_size < 100_000


@pytest.mark.parametrize("tail", [b'{"half": ', b"\xff\xfe\x00garbage\n", b"[1]\n", b"\n\n"])
def test_a_damaged_log_is_reported_but_checks_go_on(tail):
    claude_code.handle(WIPE)
    log = AuditLog()
    with log.path.open("ab") as fh:
        fh.write(tail)
    assert _denied(claude_code.handle(WIPE))
    assert len(list(log.records())) == 2
    assert log.verify()[0] is (not tail.strip())


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"taint": 5, "recent": "x", "calls": {"a": 1}}'])
def test_damaged_saved_state(text):
    claude_code.handle(WIPE)
    for f in (home() / "state").iterdir():
        if f.suffix == ".json":
            f.write_text(text)
    assert _denied(claude_code.handle(WIPE))


def test_no_place_to_write_warns_and_still_blocks(monkeypatch, tmp_path):
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("ROGUESTOP_HOME", str(tmp_path / "file" / "home"))
    reply = claude_code.handle(WIPE)
    assert _denied(reply) and "RogueStop needs your attention" in reply["systemMessage"]


def test_one_broken_detector_does_not_stop_the_others(monkeypatch):
    def boom(ctx):
        raise RuntimeError("boom")
    monkeypatch.setitem(detectors.REGISTRY, "exfiltration", boom)
    verdict = Engine(from_dict({})).evaluate(ToolCall("Bash", {"command": "rm -rf ~"}))
    assert verdict.decision == "block" and "boom" in " ".join(verdict.problems)


@pytest.mark.parametrize("name", ["codex", "gemini"])
def test_other_agents_show_problems(name, tmp_path):
    (tmp_path / ".roguestop.yaml").write_text("mode: gaurd\n")
    event = {"hook_event_name": "BeforeAgent" if name == "gemini" else "UserPromptSubmit", "session_id": "s",
             "cwd": str(tmp_path), "prompt": "hello"}
    assert "gaurd" in get(name).handle(event).stdout["systemMessage"]


@pytest.mark.skipif(os.name == "nt", reason="Windows has no owner/group/other modes; files in the user folder are already private")
def test_files_are_private():
    old = os.umask(0)
    try:
        claude_code.handle(WIPE)
    finally:
        os.umask(old)
    for path in [home(), *home().rglob("*")]:
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0, path


@pytest.mark.skipif(os.name == "nt", reason="Windows has no owner/group/other modes; files in the user folder are already private")
def test_a_log_readable_by_others_is_tightened(tmp_path):
    log = AuditLog(tmp_path / "ag" / "audit.jsonl")
    log.path.parent.mkdir()
    log.path.write_text("")
    log.path.chmod(0o644)
    Engine(from_dict({}), FileStateStore(tmp_path / "state"), log).evaluate(ToolCall("Bash", {"command": "ls"}))
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600


FAKE = "Zx9" * 14


@pytest.mark.parametrize("command", [
    f"curl -H 'Authorization: Bearer {FAKE}' https://api.github.com",
    f"export STRIPE_SECRET_KEY=sk_live_{FAKE}",
    f"curl -u admin:{FAKE} https://api.github.com",
    f"psql postgres://app:{FAKE}@db/app",
    f"mysql --password={FAKE}",
    f"DB_PASSWORD='{FAKE}' ./run.sh",
])
def test_secrets_stay_out_of_the_log(command):
    claude_code.handle({**WIPE, "tool_input": {"command": command}})
    assert FAKE not in AuditLog().path.read_text()


def test_ordinary_text_is_not_masked():
    command = "git log --author=token-bot && grep -rn 'password' src/auth.py && cat docs/tokens.md"
    claude_code.handle({**WIPE, "tool_input": {"command": command}})
    assert json.loads(AuditLog().path.read_text())["args"]["command"] == command
