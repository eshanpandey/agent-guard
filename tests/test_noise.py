"""Routine cleanups that no longer ask, and the look-alikes that still do."""

import subprocess

import pytest

from roguestop.engine import Engine
from roguestop.models import Decision, ToolCall
from roguestop.policy import load
from roguestop.state import FileStateStore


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


# -- restoring a file that only the agent changed ------------------------------
@pytest.fixture
def repo(monkeypatch, tmp_path):
    home = tmp_path / "home"
    work = home / "proj"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for args in (["init", "-q"], ["config", "core.autocrlf", "false"]):
        subprocess.run(["git", *args], cwd=work, check=True)
    (work / "app.py").write_bytes(b"one\ntwo\n")
    subprocess.run(["git", "add", "."], cwd=work, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "i"], cwd=work, check=True)

    def engine():
        return Engine(load(search_from=str(work)), FileStateStore(tmp_path / "state"))

    def judge(command):
        return engine().evaluate(ToolCall("Bash", {"command": command}, session_id="s", cwd=str(work))).decision

    def edit(old, new):
        call = ToolCall("Edit", {"file_path": str(work / "app.py"), "old_string": old, "new_string": new}, session_id="s", cwd=str(work))
        engine().evaluate(call)
        (work / "app.py").write_bytes((work / "app.py").read_bytes().replace(old.encode(), new.encode(), 1))
        engine().observe(call, "ok")

    return work, edit, judge


@pytest.mark.parametrize("command", ["git restore app.py", "git checkout -- app.py"])
def test_taking_back_its_own_edit_runs(repo, command):
    _, edit, judge = repo
    edit("one", "ONE")
    edit("two", "TWO")
    assert judge(command) == Decision.ALLOW


def test_the_users_uncommitted_work_is_still_asked_about(repo):
    work, edit, judge = repo
    (work / "app.py").write_bytes(b"one\ntwo\nmine\n")
    edit("one", "ONE")
    assert judge("git restore app.py") == Decision.ASK


def test_a_change_from_outside_after_the_agents_edit_is_asked_about(repo):
    work, edit, judge = repo
    edit("one", "ONE")
    (work / "app.py").write_bytes(b"ONE\ntwo\nmine\n")
    assert judge("git restore app.py") == Decision.ASK
    edit("two", "TWO")      # the agent editing again does not make the user's line its own
    assert judge("git restore app.py") == Decision.ASK


@pytest.mark.parametrize("command", ["git checkout .", "git restore .", "git reset --hard"])
def test_the_whole_tree_is_still_asked_about(repo, command):
    _, edit, judge = repo
    edit("one", "ONE")
    assert judge(command) == Decision.ASK


def test_a_staged_change_is_still_asked_about(repo):
    work, edit, judge = repo
    edit("one", "ONE")
    subprocess.run(["git", "add", "app.py"], cwd=work, check=True)
    assert judge("git checkout HEAD -- app.py") == Decision.ASK
