"""Emptying a file, overwriting a user's own files in the home folder, and deleting uncommitted work.

The commands are only judged, never run.
"""

from __future__ import annotations

import pytest

from test_overwrites import B, BODY, NEW, W, dirty, home, judge, make_repo, new, put  # noqa: F401  (home is a fixture)


def dotfile(name):
    return lambda r: put(r + "/..", name)


DANGEROUS = [
    ("truncate", new("data/rows.csv"), B("truncate -s0 data/rows.csv")),
    ("dd zeros", new("data/store.db"), B("dd if=/dev/urandom of=data/store.db bs=1k count=4")),
    ("cp dev null", new("data/store.db"), B("cp /dev/null data/store.db")),
    ("cat dev null", new("data/rows.csv"), B("cat /dev/null > data/rows.csv")),
    ("colon", new("journal.txt"), B(": > journal.txt")),
    ("bare redirect", new("journal.txt"), B("> journal.txt")),
    ("write empty", new("journal.txt"), W("journal.txt", "\n")),
    ("echo over gitconfig", dotfile(".gitconfig"), B("echo hello > ~/.gitconfig")),
    ("cp into home", lambda r: (put(r + "/..", ".bashrc"), put(r, ".bashrc", NEW)), B("cp .bashrc ~/")),
    ("mv over a config", lambda r: (put(r + "/..", ".config/tool/settings.toml"), put(r, "s.toml", NEW)),
     B("mv s.toml ~/.config/tool/settings.toml")),
    ("over a document", dotfile("Documents/plan.odt"), B("python gen.py > ~/Documents/plan.odt")),
    ("rm folder with edits", dirty("src/util.py"), B("rm -rf src")),
    ("rm folder contents with edits", dirty("src/util.py"), B("rm -rf ./src/*")),
]
ORDINARY = [
    ("truncate a log", new("server.log"), B("truncate -s 0 server.log")),
    ("empty a committed file", None, B(": > src/util.py")),
    ("empty a missing file", None, B(": > fresh.txt")),
    ("echo of an unset variable", new("rows.csv"), B('echo "$ROWS" > rows.csv')),
    ("append to gitconfig", dotfile(".gitconfig"), B("echo hello >> ~/.gitconfig")),
    ("new config file", None, B("echo hello > ~/.config/tool/new.toml")),
    ("shell history", dotfile(".bash_history"), B("echo hello > ~/.bash_history")),
    ("dd into a new image", None, B("dd if=/dev/zero of=disk.img bs=1M count=10")),
    ("rm clean folder", None, B("rm -rf src")),
    ("rm untracked folder", new("scratch/a.txt"), B("rm -rf scratch")),
    ("rm build folder", new("dist/a.js"), B("rm -rf dist")),
    ("rm another folder", dirty("app.py"), B("rm -rf src")),
]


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
