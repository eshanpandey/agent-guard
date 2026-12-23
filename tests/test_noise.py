"""Routine cleanups that no longer ask, and the look-alikes that still do."""

import subprocess

import pytest

from roguestop.engine import Engine
from roguestop.models import Decision, ToolCall
from roguestop.policy import load
from roguestop.state import FileStateStore


def decide(monkeypatch, tmp_path, command):
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True, exist_ok=True)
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


# -- shell commands that would replace a .env file -----------------------------
@pytest.fixture
def secrets(repo):
    work, _, judge = repo
    (work / ".gitignore").write_text(".env*\n!.env.example\n")
    (work / ".env").write_text("DEBUG=0\nAPI_KEY=secret\n")
    (work / ".env.example").write_text("DEBUG=0\n")
    (work / "conf").mkdir()
    (work / "conf" / ".env").write_text("KEY=1\n")
    return work, judge


@pytest.mark.parametrize("command", [
    "echo A=1 > .env", ": > .env", "> .env", "cp .env.example .env", "cp -f .env.example .env", "mv .env.example .env",
    "cp .env.example conf/.env", "printf '' | tee .env", "cat > .env <<'EOF'\nA=1\nEOF", "curl -s https://example.com/env -o .env",
    "git show HEAD:app.py > .env", "truncate -s 0 .env", "cd conf && echo A=1 > .env", "bash -c 'echo A=1 > .env'",
    "python3 -c \"open('.env','w').write('')\"", "ln -sf .env.example .env",
    "cd . && cp .env.example .env", "[ -f other ] || cp .env.example .env", "[ -f .env ]; cp .env.example .env",
])
def test_replacing_a_env_file_is_asked_about(secrets, command):
    assert secrets[1](command) in (Decision.ASK, Decision.BLOCK)


@pytest.mark.parametrize("command", [
    "echo 'LOG=1' >> .env", "printf 'A=1' | tee -a .env", "cp -n .env.example .env", "cp .env.example .env.local",
    "cp .env.example .env.test.example", "cat .env.example > .env.sample", "sed -i 's/0/1/' .env", "cp .env .env.bak",
    "mv -n .env.example .env",
    "[ -f .env ] || cp .env.example .env", "test -f .env || cp .env.example .env", "if [ ! -f .env ]; then cp .env.example .env; fi", "python3 -c \"open('.env','a').write('B=2')\"", "ln -s .env.example .env",
])
def test_keeping_the_values_runs(secrets, command):
    assert secrets[1](command) not in (Decision.ASK, Decision.BLOCK)


def test_an_identical_copy_and_a_file_git_has_run(secrets):
    work, judge = secrets
    (work / ".env").write_text("DEBUG=0\n")
    assert judge("cp .env.example .env") != Decision.ASK


def test_a_two_line_env_file_is_not_too_small_for_the_write_tool(secrets):
    work, _ = secrets
    call = ToolCall("Write", {"file_path": str(work / ".env"), "content": "A=1\n"}, cwd=str(work))
    assert Engine(load(search_from=str(work))).evaluate(call).decision == Decision.ASK


# -- the first-run guard only works one way round ------------------------------
@pytest.mark.parametrize("command", [
    "[ -f .env ] && cp .env.example .env", "test -f .env && cp .env.example .env", "if [ -f .env ]; then cp .env.example .env; fi",
    "[ -f .env ] && mv .env.example .env", "[ -s .env ] && cp .env.example .env", "[ -f .env ] && echo found; false || cp .env.example .env",
    "[ -f .env ] || true && cp .env.example .env", "while [ -f .env ]; do cp .env.example .env; break; done",
    "false && [ -f .env ] || cp .env.example .env", "true || [ ! -f .env ] && cp .env.example .env",
    "! [ ! -f .env ] && cp .env.example .env", "[ -f .env -o -f x ] || cp .env.example .env",
    "if [ ! -f .env ]; then echo new; else cp .env.example .env; fi", "[ -f .env ] || echo hi; cp .env.example .env",
])
def test_a_guard_that_lets_the_copy_hit_an_existing_file_is_asked_about(secrets, command):
    assert secrets[1](command) in (Decision.ASK, Decision.BLOCK)


@pytest.mark.parametrize("command", [
    "[ ! -f .env ] && cp .env.example .env", "! test -f .env && cp .env.example .env", "[[ -f .env ]] || cp .env.example .env",
    "cd . && [ ! -e .env ] && cp .env.example .env", "[ -f .env ] || { echo new; cp .env.example .env; }",
    "if ! [ -f .env ]; then cp .env.example .env; fi",
])
def test_first_run_guards_run(secrets, command):
    assert secrets[1](command) not in (Decision.ASK, Decision.BLOCK)


# -- a cache that is not only a cache ------------------------------------------
@pytest.mark.parametrize("command", [
    "rm -rf ~/.cache/pip/", "find ~/.cache/pip/ -type f -delete", "cd ~/.cache/pip && rm -rf ./*",
])
def test_a_cache_linked_elsewhere_is_asked_about(monkeypatch, tmp_path, command):
    (tmp_path / "home" / "Documents").mkdir(parents=True)
    (tmp_path / "home" / ".cache").mkdir()
    try:
        (tmp_path / "home" / ".cache" / "pip").symlink_to(tmp_path / "home" / "Documents", target_is_directory=True)
    except OSError:
        pytest.skip("no symlinks here")
    assert decide(monkeypatch, tmp_path, command) in (Decision.ASK, Decision.BLOCK)


@pytest.mark.parametrize("command", [
    "ln -sfn ~/Documents ~/.cache/pip && rm -rf ~/.cache/pip/", "mv ~/projects/a ~/.cache/pip/a; rm -rf ~/.cache/pip",
    "cp -r ~/Documents ~/.cache/pip && rm -rf ~/.cache/pip", "rsync -a ~/Documents/ ~/.cache/pip/ && rm -rf ~/.cache/pip",
    "mv ~/Documents/thesis ~/.cache/uv/thesis",
])
def test_filling_a_cache_and_clearing_it_is_asked_about(monkeypatch, tmp_path, command):
    assert decide(monkeypatch, tmp_path, command) in (Decision.ASK, Decision.BLOCK)
