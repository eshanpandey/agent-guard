"""Undo, unattended mode, the overwrite checks and the download memory, used together."""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from roguestop.audit import AuditLog
from roguestop.engine import Engine
from roguestop.integrations import claude_code
from roguestop.models import Decision, ToolCall
from roguestop.policy import load
from roguestop.state import FileStateStore


def _engine(monkeypatch, tmp_path, unattended=False):
    monkeypatch.setenv("ROGUESTOP_HOME", str(tmp_path / "home"))
    if unattended:
        monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    work = tmp_path / "work"
    (work / "data").mkdir(parents=True, exist_ok=True)
    (work / "data" / "rows.csv").write_text("a,b\n" * 5)
    (work / ".env").write_text("".join(f"line {i}\n" for i in range(30)))
    return work, Engine(load(search_from=str(work)), FileStateStore(tmp_path / "home" / "state"), AuditLog())


def _call(work, tool, **args):
    return ToolCall(tool=tool, args=args, cwd=str(work), session_id="s")


def test_the_editor_tool_creating_over_a_file_is_asked_about_and_saved(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path)
    verdict = engine.evaluate(_call(work, "str_replace_based_edit_tool", command="create",
                                    path=str(work / ".env"), file_text="gone\n"))
    assert verdict.decision == Decision.ASK
    assert verdict.undo["files"] == 1


def test_robocopy_mirror_is_copied_first(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path)
    (work / "empty").mkdir()
    verdict = engine.evaluate(_call(work, "Bash", command="robocopy empty data /MIR"))
    assert verdict.undo["files"] == 1


def test_a_refused_write_does_not_count_as_the_agents_own(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path, unattended=True)
    new = "gone\n"
    write = _call(work, "Write", file_path=str(work / ".env"), content=new)
    assert engine.evaluate(write).decision == Decision.BLOCK
    assert not engine.store.load("s").written


def test_unattended_refuses_without_copying(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path, unattended=True)
    verdict = engine.evaluate(_call(work, "Write", file_path=str(work / ".env"), content="gone\n"))
    assert verdict.decision == Decision.BLOCK and verdict.undo is None


def test_curl_over_an_existing_file_is_copied_first(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path)
    verdict = engine.evaluate(_call(work, "Bash", command="curl -o data/rows.csv https://example.com/rows.csv"))
    assert verdict.undo["files"] == 1


def test_searching_all_of_roguestops_folder_is_asked_about(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path)
    assert engine.evaluate(_call(work, "Bash", command="grep -r key ~/.roguestop")).decision == Decision.ASK


def test_the_session_is_free_while_undo_copies(monkeypatch, tmp_path):
    work, engine = _engine(monkeypatch, tmp_path)
    from roguestop import undo

    def copy(ctx):
        with engine.store.lock("s"):        # would wait out the lock if it were still held
            assert engine.store.load("s").downloads
        return None

    engine.evaluate(_call(work, "Bash", command="curl -o a.sh https://example.com/a.sh"))
    monkeypatch.setattr(undo, "before", copy)
    started = time.monotonic()
    assert engine.evaluate(_call(work, "Bash", command="rm -rf data")).undo is None
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("unattended,decision", [(False, "ask"), (True, "deny")])
def test_a_check_that_runs_out_of_time_respects_unattended(monkeypatch, tmp_path, unattended, decision):
    monkeypatch.setenv("ROGUESTOP_HOME", str(tmp_path / "home"))
    if unattended:
        monkeypatch.setenv("ROGUESTOP_UNATTENDED", "1")
    out = io.StringIO()
    claude_code._out_of_time({"hook_event_name": "PreToolUse", "cwd": str(tmp_path)}, out)
    assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == decision


def test_without_signals_a_late_finish_waits_for_the_timers_answer():
    """Windows: the block ends while the timer is still answering. It must not go on to answer too."""
    code = ("import signal, sys, time\n"
            "vars(signal).pop('setitimer', None)       # Windows has none to begin with\n"
            "from roguestop.watchdog import deadline\n"
            "def give_up():\n"
            "    time.sleep(0.5); print('timer', flush=True); return 0\n"
            "with deadline(give_up):\n"
            "    time.sleep(0.2)\n"
            "print('block', flush=True)\n")
    env = {**os.environ, "ROGUESTOP_DEADLINE": "0.05", "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
    assert done.stdout.split() == ["timer"]


def test_unattended_in_the_users_policy_holds_when_a_later_file_is_too_slow(monkeypatch, tmp_path):
    from roguestop import policy, watchdog

    first, slow = tmp_path / "policy.yaml", tmp_path / "slow.yaml"
    first.write_text("unattended: true\n")
    slow.write_text("mode: enforce\n")
    read = policy._read

    def stall(path):
        if path == slow:
            raise KeyboardInterrupt     # stands for the time limit going off in the middle of this file
        return read(path)

    monkeypatch.setattr(policy, "_read", stall)
    monkeypatch.setattr(policy, "sources", lambda *a, **k: [first, slow])
    monkeypatch.delenv("ROGUESTOP_UNATTENDED", raising=False)
    policy.forget_seen()
    with pytest.raises(KeyboardInterrupt):
        policy.load()
    try:
        assert str(watchdog.unchecked().decision) == "block"
    finally:
        policy.forget_seen()


def test_a_command_too_long_to_check_is_not_read_again_by_undo_or_memory(monkeypatch, tmp_path):
    from roguestop import watchdog
    from roguestop.detectors import Context

    work, engine = _engine(monkeypatch, tmp_path)
    monkeypatch.setattr(watchdog, "_blunt", True)       # as inside a hook on Windows

    def read(self):
        raise AssertionError("the command was read")

    monkeypatch.setattr(Context, "shell", read)
    verdict = engine.evaluate(_call(work, "Bash", command="rm -rf data #" + "a" * watchdog.LONGEST_COMMAND))
    assert str(verdict.decision) == "ask" and verdict.undo is None and not verdict.problems
