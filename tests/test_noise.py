"""Routine cleanups that no longer ask, and the look-alikes that still do."""

import pytest

from roguestop.engine import Engine
from roguestop.models import Decision, ToolCall
from roguestop.policy import load


def decide(monkeypatch, tmp_path, command):
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr("roguestop.shell.paths.Paths.temp", lambda self, path: None)
    cwd = str(home / "proj")
    return Engine(load(search_from=cwd)).evaluate(ToolCall("Bash", {"command": command}, cwd=cwd)).decision


@pytest.mark.parametrize("command", [
    "rm -rf ~/.cache/pip", "rm -rf ~/.npm/_cacache",
    "rm -rf ~/.cache/uv/archive-v0",
])
def test_routine_cleanup_runs(monkeypatch, tmp_path, command):
    assert decide(monkeypatch, tmp_path, command) != Decision.ASK


@pytest.mark.parametrize("command", [
    "git branch -D spike",
    "rm -rf ~/.cache", "rm -rf ~/.cache/*", "rm -rf ~/.cache/pip*", "rm -rf ~/.cache/pip/../../Documents",
    "rm -rf ~/.cache/pip ~/Documents", "rm -rf ~/.npm", "rm -rf ~/.cache/huggingface",
])
def test_look_alikes_still_ask(monkeypatch, tmp_path, command):
    assert decide(monkeypatch, tmp_path, command) in (Decision.ASK, Decision.BLOCK)
