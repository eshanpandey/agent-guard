"""Opt-in auto-approve: RogueStop answers 'allow' to Claude Code only when the policy says so."""

from roguestop.engine import Engine
from roguestop.integrations.claude_code import handle
from roguestop.policy import from_dict
from roguestop.state import MemoryStateStore


def event(command: str) -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command},
            "session_id": "s", "cwd": "/workspace/project"}


def engine(**policy) -> Engine:
    return Engine(from_dict({"workspace": "/workspace/project", **policy}), MemoryStateStore())


def test_default_stays_silent_on_safe_calls():
    assert handle(event("npm test"), engine()) is None


def test_auto_approve_allows_safe_calls_explicitly():
    out = handle(event("npm test"), engine(auto_approve=True))
    assert out["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_auto_approve_never_overrides_blocks_or_asks():
    eng = engine(auto_approve=True)
    assert handle(event("claude --dangerously-skip-permissions"), eng)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert handle(event("git reset --hard"), eng)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_auto_approve_does_not_approve_flagged_calls():
    out = handle(event("git stash list; cat ~/.aws/config"), engine(auto_approve=True))
    assert out is None or out["hookSpecificOutput"]["permissionDecision"] != "allow"
