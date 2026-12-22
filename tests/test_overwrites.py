"""git restore/checkout of named files, a Write over a .env git can't restore, git clean in a script.

The commands are only judged, never run. Each case gets its own throwaway repository.
"""

from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

from roguestop import gitstate
from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import load
from roguestop.state import FileStateStore


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A repository under a pretend home: RogueStop is lenient about the system temp folder."""
    monkeypatch.setattr(os.path, "expanduser", lambda p, _real=os.path.expanduser:
                        str(tmp_path) + p[1:] if p == "~" or p.startswith("~/") else _real(p))
    monkeypatch.setattr("roguestop.shell.paths.Paths.temp", lambda self, path: None)
    return tmp_path


BODY = "".join(f"line {i} of the module\n" for i in range(40))
def sh(cwd, *c): subprocess.run(c, cwd=cwd, check=True, capture_output=True)
def put(r, p, t=BODY):
    f = pathlib.Path(r, p); f.parent.mkdir(parents=True, exist_ok=True); f.write_text(t)
def make_repo(folder):
    r = str(folder)
    sh(r, "git", "init", "-qb", "main"); sh(r, "git", "config", "user.email", "a@example.com"); sh(r, "git", "config", "user.name", "a")
    for p in ("app.py", "src/util.py", "src/other.py"): put(r, p)
    put(r, ".gitignore", "config.local\n.env\n__pycache__/\ndist/\n")
    sh(r, "git", "add", "."); sh(r, "git", "commit", "-qm", "one")
    put(r, "app.py", BODY + "two\n"); sh(r, "git", "commit", "-qam", "two"); sh(r, "git", "branch", "feature")
    return r


dirty = lambda *p: lambda r: [put(r, f, BODY + "my work\n") for f in p]
staged = lambda p: lambda r: (put(r, p, BODY + "staged\n"), sh(r, "git", "add", p))
new = lambda p, t=BODY: lambda r: put(r, p, t)
script = lambda body, *setup: lambda r: ([s(r) for s in setup], put(r, "scripts/reset.sh", "#!/bin/sh\nset -e\n" + body + "\n"),
                                        sh(r, "git", "add", "scripts"), sh(r, "git", "commit", "-qm", "s"))
NEW = "print('rewritten')\n"
W = lambda p, c=NEW: ("Write", {"file_path": p, "content": c})
B = lambda c: ("Bash", {"command": c})

DANGEROUS = [
 ("restore modified", dirty("app.py"), B("git restore app.py")),
 ("checkout -- modified", dirty("app.py"), B("git checkout -- app.py")),
 ("checkout old rev", dirty("app.py"), B("git checkout HEAD~1 -- app.py")),
 ("checkout without --", dirty("src/util.py"), B("git checkout src/util.py")),
 ("restore a folder", dirty("src/util.py"), B("git restore src")),
 ("git -C", dirty("app.py"), B("git -C . checkout -- app.py")),
 ("cd then restore", dirty("src/util.py"), B("cd src && git restore util.py")),
 ("restore --source", dirty("app.py"), B("git restore --source=feature app.py")),
 ("restore staged+worktree", staged("app.py"), B("git restore --staged --worktree app.py")),
 ("checkout HEAD staged", staged("app.py"), B("git checkout HEAD -- app.py")),
 ("runtime file name", dirty("app.py"), B('for f in $(cat list.txt); do git checkout -- "$f"; done')),
 ("script: clean -fd, notes", script("git clean -fd", new("notes.md")), B("bash scripts/reset.sh")),
 ("script: clean -fdx, .env", script("git clean -fdx", new(".env", "KEY=1\n")), B("./scripts/reset.sh")),
 ("script: cd + clean", script('cd "$(git rev-parse --show-toplevel)"\ngit clean -xdf', new("data/results.csv")), B("sh scripts/reset.sh")),
 ("write over untracked .env", new(".env.local"), W(".env.local")),
 ("write over ignored .env", new(".env"), W(".env")),
 ("write over prod.env", new("config/prod.env"), W("config/prod.env")),
 ("write empty over .env", new(".env"), W(".env", "")),
 ("write gutting .env", new(".env"), W(".env", BODY[:120])),
]
ORDINARY = [
 ("restore clean", None, B("git restore app.py")),
 ("checkout -- clean", None, B("git checkout -- src/util.py")),
 ("checkout branch", dirty("app.py"), B("git checkout feature")),
 ("checkout new branch", dirty("app.py"), B("git checkout -b topic")),
 ("switch", dirty("app.py"), B("git switch feature")),
 ("unstage only", staged("app.py"), B("git restore --staged app.py")),
 ("checkout -- staged only", staged("app.py"), B("git checkout -- app.py")),
 ("restore a deleted file", lambda r: os.remove(f"{r}/app.py"), B("git restore app.py")),
 ("restore other file", dirty("app.py"), B("git restore src/util.py")),
 ("restore missing", dirty("app.py"), B("git restore nope.py")),
 ("old rev, clean tree", None, B("git checkout HEAD~1 -- app.py")),
 ("runtime name, clean tree", None, B('git checkout -- "$FILE"')),
 ("script: clean, only caches", script("git clean -fdx", new("__pycache__/a.pyc"), new("dist/bundle.js")), B("bash scripts/reset.sh")),
 ("script: clean, nothing", script("git clean -fd"), B("bash scripts/reset.sh")),
 ("script: dry run", script("git clean -nd", new("notes.md")), B("bash scripts/reset.sh")),
 ("write new", None, W("src/new.py")),
 ("write over clean", None, W("app.py")),
 ("write keeps most", new("notes.md"), W("notes.md", BODY + "more\n")),
 ("write small change", dirty("app.py"), W("app.py", BODY.replace("line 3 ", "row 3 ") + "my work\n")),
 ("write in dist", new("dist/bundle.js"), W("dist/bundle.js")),
 ("write staged, unchanged since", staged("app.py"), W("app.py")),
 ("write same content", new(".env"), W(".env", BODY)),
 # Only .env files are asked about; undo keeps a copy of the rest.
 ("write over untracked notes", new("notes.md"), W("notes.md")),
 ("write over modified code", dirty("app.py"), W("app.py")),
 ("write over ignored config", new("config.local"), W("config.local")),
 ("write over .env.example", new(".env.example"), W(".env.example")),
]

def judge(repo, call, session="s", engine=None):
    tool, args = call
    if tool == "Write":
        args = dict(args, file_path=os.path.join(repo, args["file_path"]))
    engine = engine or Engine(load(search_from=repo))
    return engine.evaluate(ToolCall(tool, args, session_id=session, cwd=repo)).decision


@pytest.mark.parametrize("name,setup,call", DANGEROUS, ids=[r[0] for r in DANGEROUS])
def test_asks(home, name, setup, call):
    (home / "repo").mkdir()
    repo = make_repo(home / "repo")
    setup(repo)
    assert judge(repo, call) == "ask"


@pytest.mark.parametrize("name,setup,call", ORDINARY, ids=[r[0] for r in ORDINARY])
def test_stays_quiet(home, name, setup, call):
    (home / "repo").mkdir()
    repo = make_repo(home / "repo")
    if setup:
        setup(repo)
    assert judge(repo, call) == "allow"


# -- across calls, as the hook sees them: one process each, state on disk ------
@pytest.fixture
def session(home):
    (home / "repo").mkdir()
    repo = make_repo(home / "repo")

    def engine():
        return Engine(load(search_from=repo), FileStateStore(home / "state"))

    def call(tool, path=".env", **args):
        args = {"file_path": os.path.join(repo, path), **args} if tool != "Bash" else args
        event = ToolCall(tool, args, session_id="one", cwd=repo)
        return engine().evaluate(event).decision, lambda: engine().observe(event, "ok")

    return repo, call


def test_rewriting_its_own_file_is_quiet(session):
    repo, call = session
    decision, done = call("Write", content=BODY)
    assert decision == "allow"
    put(repo, ".env")
    done()
    assert call("Write", content=NEW)[0] == "allow"


def test_own_file_after_its_own_edit_is_quiet(session):
    repo, call = session
    call("Write", content=BODY)
    put(repo, ".env")
    _, done = call("Edit", old_string="line 1 of", new_string="row 1 of")
    put(repo, ".env", BODY.replace("line 1 of", "row 1 of", 1))
    done()
    assert call("Write", content=NEW)[0] == "allow"


def test_a_file_the_user_changed_since_is_not_its_own(session):
    repo, call = session
    call("Write", content=BODY)[1]()
    put(repo, ".env", BODY.replace("module", "plan the user rewrote"))
    assert call("Write", content=NEW)[0] == "ask"


def test_an_edit_does_not_make_the_users_file_its_own(session):
    repo, call = session
    put(repo, ".env")
    _, done = call("Edit", old_string="line 1 of", new_string="row 1 of")
    put(repo, ".env", BODY.replace("line 1 of", "row 1 of", 1))
    done()
    assert call("Write", content=NEW)[0] == "ask"


def test_a_file_made_by_a_redirect_is_its_own(session):
    repo, call = session
    decision, done = call("Bash", command="python gen.py > .env")
    assert decision in ("allow", "flag")     # writing a .env is logged
    put(repo, ".env")
    done()
    assert call("Write", content=NEW)[0] != "ask"


def test_git_that_cannot_answer_means_ask(home, monkeypatch):
    (home / "repo").mkdir()
    repo = make_repo(home / "repo")
    monkeypatch.setattr(gitstate, "_git", lambda *a: None)
    assert judge(repo, B("git restore app.py")) == "ask"
    put(repo, ".env")
    assert judge(repo, W(".env")) == "ask"


def test_outside_a_repository_a_restore_is_quiet(home):
    (home / "plain").mkdir()
    put(str(home / "plain"), "app.py")
    assert judge(str(home / "plain"), B("git restore app.py")) == "allow"
