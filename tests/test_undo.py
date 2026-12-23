"""`roguestop undo`: what a command deletes or overwrites comes back byte for byte.

Every destructive step here happens inside a temporary folder. Commands are only judged by the
engine, never run by a shell: the test does the damage itself with Python or git.
"""

import json
import os
import shutil
import stat
import time
import subprocess
import sys
from pathlib import Path

import pytest

from roguestop.audit import AuditLog
from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import from_dict, load
from roguestop.undo import restore, store

WINDOWS = os.name == "nt"


@pytest.fixture(autouse=True)
def rs_home(tmp_path_factory, monkeypatch):
    """RogueStop's folder, outside the project folder (tmp_path)."""
    folder = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("ROGUESTOP_HOME", str(folder))
    return folder


@pytest.fixture(autouse=True)
def patient(monkeypatch):
    """Shared CI machines can be slow; the time limit has its own test."""
    monkeypatch.setattr(store, "MAX_SECONDS", 30.0)


@pytest.fixture
def person(monkeypatch):
    """Someone at a terminal. Each word put in this list is typed once, when it is asked for."""
    answers: list[str] = []
    monkeypatch.setattr(restore, "_at_a_terminal", lambda: True)
    def typed(prompt=""):
        for word in answers:
            if f'"{word}"' in prompt:
                answers.remove(word)
                return word
        return ""

    monkeypatch.setattr("builtins.input", typed)
    return answers


def judge(command, cwd, tool="Bash", policy=None, **args):
    engine = Engine(from_dict(policy or {}), audit=AuditLog())
    payload = {"command": command} if command is not None else {}
    return engine.evaluate(ToolCall(tool, {**payload, **args}, cwd=str(cwd)))


def tree(root: Path) -> dict[str, object]:
    """Everything under `root`: contents of files, targets of links, empty folders."""
    out: dict[str, object] = {}
    for path in sorted(root.rglob("*")):
        key = path.relative_to(root).as_posix()
        if path.is_symlink():
            out[key] = ("link", os.readlink(path))
        elif path.is_dir():
            out[key] = "dir"
        else:
            out[key] = path.read_bytes()
    return out


def wipe(path: Path) -> None:
    def writable(func, p, _):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, onerror=writable)
    else:
        path.unlink()


NAMES = ["plain.txt", "with space.txt", "déjà vu – ünïcode.md", "日本語.txt", "semi;colon&amp.txt", "quote's.txt",
         "brackets [1].txt", "-leading-dash", ".hidden", "dollar$sign", "a" * 180 + ".txt"]
if not WINDOWS:
    NAMES += ['double"quote', "new\nline", "back\\slash", "star*", "question?"]
    if sys.platform != "darwin":        # macOS refuses names that aren't UTF-8
        NAMES.append(os.fsdecode(b"not-utf8-\xff"))


def project(root: Path) -> Path:
    victim = root / "data"
    (victim / "deep" / "er").mkdir(parents=True)
    (victim / "empty").mkdir()
    for i, name in enumerate(NAMES):
        (victim / name).write_bytes(f"file {i}\r\n\x00".encode())
    (victim / "deep" / "er" / "blob.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    (victim / "deep" / "zero").write_bytes(b"")
    return victim


def test_a_deleted_folder_comes_back_intact(tmp_path, person):
    victim = project(tmp_path)
    before = tree(victim)
    verdict = judge("rm -rf data", tmp_path)
    assert verdict.undo["status"] == "saved", verdict.undo
    wipe(victim)
    person.append("yes")
    assert restore.run(verdict.undo["id"]) == 0
    assert tree(victim) == before


@pytest.mark.parametrize("name", NAMES)
def test_one_deleted_file_with_an_unusual_name(tmp_path, person, name):
    (tmp_path / name).write_bytes(b"keep me")
    quoted = "'" + name.replace("'", "'\\''") + "'"
    verdict = judge(f"rm -- {quoted}", tmp_path)
    if WINDOWS and "'" in name:
        pytest.skip("cmd and PowerShell quote differently")
    assert verdict.undo and verdict.undo["files"] == 1, (name, verdict.undo)
    (tmp_path / name).unlink()
    person.append("yes")
    assert restore.run(verdict.undo["id"]) == 0
    assert (tmp_path / name).read_bytes() == b"keep me"


@pytest.mark.skipif(WINDOWS, reason="needs permission to make links, and POSIX modes")
def test_links_are_not_followed_and_modes_and_times_survive(tmp_path, person):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious").write_text("not part of this")
    victim = tmp_path / "data"
    victim.mkdir()
    (victim / "link").symlink_to(outside)
    script = victim / "run.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    os.utime(script, ns=(10**18, 10**18))
    os.mkfifo(victim / "pipe")           # opening it would hang the hook
    verdict = judge("rm -rf data", tmp_path)
    assert verdict.undo["files"] == 1, verdict.undo
    saved = (store.folder() / verdict.undo["id"] / "files.bin").read_bytes()
    assert b"not part of this" not in saved
    wipe(victim)
    person.append("yes")
    assert restore.run(verdict.undo["id"]) == 0
    assert os.readlink(victim / "link") == str(outside)
    assert stat.S_IMODE(script.stat().st_mode) == 0o755
    assert script.stat().st_mtime_ns == 10**18


@pytest.mark.parametrize("command, lost", [
    ("echo new > notes.txt", ["notes.txt"]),
    ("cat other.txt > notes.txt", ["notes.txt"]),
    ("mv other.txt notes.txt", ["notes.txt"]),
    ("cp other.txt notes.txt", ["notes.txt"]),
    ("cp other.txt sub", ["sub/other.txt"]),
    ("mv -t sub other.txt", ["sub/other.txt"]),
    ("sed -i s/a/b/ notes.txt", ["notes.txt"]),
    ("perl -pi -e s/a/b/ notes.txt", ["notes.txt"]),
    ("find . -name notes.txt -exec rm {} +", ["notes.txt"]),
    ("truncate -s 0 notes.txt", ["notes.txt"]),
    ("cd sub && rm other.txt", ["sub/other.txt"]),
    ("rm *.txt", ["notes.txt", "other.txt"]),
    ("find . -name '*.txt' -delete", ["notes.txt", "other.txt", "sub/other.txt"]),
    ("rm $(find . -name notes.txt)", ["notes.txt"]),
    ('find sub -type f | while read f; do rm "$f"; done', ["sub/other.txt"]),
    ("bash -c 'rm -f notes.txt'", ["notes.txt"]),
    ("python3 -c \"import os; os.remove('notes.txt')\"", ["notes.txt"]),
])
def test_commands_that_delete_or_overwrite(tmp_path, person, command, lost):
    (tmp_path / "sub").mkdir()
    for name in ("notes.txt", "other.txt", "sub/other.txt"):
        (tmp_path / name).write_text(f"old {name}")
    verdict = judge(command, tmp_path)
    assert verdict.undo and verdict.undo["status"] == "saved", (command, verdict.undo)
    for name in lost:
        (tmp_path / name).unlink()
    person.append("yes")
    assert restore.run(verdict.undo["id"]) == 0
    for name in lost:
        assert (tmp_path / name).read_text() == f"old {name}"


@pytest.mark.parametrize("command", ["ls -la", "rm not-there", "echo more >> notes.txt", "mv notes.txt renamed.txt",
                                     "echo x > brand-new.txt", "git status", "ls > /dev/null 2>&1", "find . -name '*.pyc' -delete", "ssh host rm notes.txt",
                                     "docker run alpine rm notes.txt", "rm --help"])
def test_nothing_lost_nothing_copied(tmp_path, command):
    (tmp_path / "notes.txt").write_text("x")
    assert judge(command, tmp_path).undo is None
    assert store.snapshots() == []


def test_find_by_name_copies_only_the_matches(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in ("a.log", "sub/b.log", "keep.py", "sub/big.bin"):
        (tmp_path / name).write_text("x")
    assert judge("find . -type f -name '*.log' -delete", tmp_path).undo["files"] == 2


def test_too_many_to_look_at_is_never_called_saved(tmp_path):
    for i in range(210):
        (tmp_path / f"f{i}").write_text("x")
    undo = judge("rm " + " ".join(f"f{i}" for i in range(210)), tmp_path).undo
    assert undo["status"] == "partial" and undo["files"] == 200, undo


def test_other_tools(tmp_path):
    (tmp_path / "a.txt").write_text("old")
    assert judge(None, tmp_path, tool="Write", file_path="a.txt", content="new").undo["files"] == 1
    assert judge(None, tmp_path, tool="delete_file", file_path="a.txt").undo["files"] == 1
    assert judge(None, tmp_path, tool="Edit", file_path="a.txt", old_string="o", new_string="n").undo is None
    assert judge(None, tmp_path, tool="Read", file_path="a.txt").undo is None


@pytest.mark.parametrize("command", ["Remove-Item -Recurse -Force data", "Set-Content data\\a.txt hi"])
def test_powershell(tmp_path, command):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "a.txt").write_text("x")
    if not WINDOWS and "\\" in command:
        command = command.replace("\\", "/")
    assert judge(command, tmp_path, tool="PowerShell").undo["files"] == 1


# -- git -----------------------------------------------------------------------
def git(folder, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", *args],
                   cwd=folder, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    work = tmp_path / "repo"
    (work / "src").mkdir(parents=True)
    git(work, "init", "-q", "-b", "main")
    (work / ".gitignore").write_bytes(b"*.log\nnode_modules/\n")
    (work / "src" / "app.py").write_bytes(b"committed\n")
    (work / "read me.md").write_bytes(b"committed\n")
    git(work, "add", "-A")
    git(work, "commit", "-qm", "one")
    (work / "src" / "app.py").write_bytes(b"uncommitted work\n")
    (work / "read me.md").write_bytes(b"uncommitted too\n")
    (work / "new dir").mkdir()
    (work / "new dir" / "idée.txt").write_bytes(b"untracked\n")
    (work / "debug.log").write_bytes(b"ignored\n")
    (work / "node_modules").mkdir()
    (work / "node_modules" / "dep.js").write_bytes(b"dependency")
    return work


def internals(work: Path) -> dict[str, object]:
    return {k: v for k, v in tree(work / ".git").items()}


@pytest.mark.parametrize("command, destroy, saved", [
    ("git reset --hard", [("reset", "--hard", "-q")], 3),
    ("git checkout .", [("checkout", "-q", ".")], 2),
    ("git checkout -- src", [("checkout", "-q", "--", "src")], 1),
    ("git checkout src/app.py", [("checkout", "-q", "src/app.py")], 1),
    ("git restore .", [("restore", ".")], 2),
    ("git switch -f main", [("switch", "-q", "-f", "main")], 2),
    ("git clean -fd", [("clean", "-fdq")], 1),
    ("git clean -fdx", [("clean", "-fdxq")], 2),
])
def test_git_commands_that_discard_work(repo, person, command, destroy, saved):
    before = tree(repo)
    state = internals(repo)
    verdict = judge(command, repo)
    assert internals(repo) == state, "the snapshot must not touch the repository"
    assert verdict.undo and verdict.undo["files"] == saved, (command, verdict.undo)
    for args in destroy:
        git(repo, *args)
    person.extend(["yes", "overwrite"])
    assert restore.run(verdict.undo["id"]) == 0
    after = tree(repo)
    lost = {k for k in before if not k.startswith((".git/", "node_modules")) and before[k] != "dir"
            and not (command == "git clean -fd" and k == "debug.log")}
    for key in lost:
        assert after.get(key) == before[key], key


def test_git_from_another_folder(repo, tmp_path):
    assert judge("git -C repo reset --hard", tmp_path).undo["files"] == 3
    assert judge("cd repo/src && git checkout app.py", tmp_path).undo["files"] == 1


@pytest.mark.parametrize("command", ["git clean -n", "git restore --staged .", "git reset HEAD~0", "git checkout main", "git stash"])
def test_git_commands_that_keep_work(repo, command):
    assert judge(command, repo).undo is None


@pytest.mark.skipif(WINDOWS, reason="uses a shell script as the planted program")
def test_git_runs_nothing_the_repository_names(repo, tmp_path):
    marker = tmp_path / "ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\ncat\n")
    script.chmod(0o755)
    git(repo, "config", "core.fsmonitor", str(script))
    git(repo, "config", "filter.evil.clean", str(script))
    git(repo, "config", "filter.evil.required", "true")
    (repo / ".gitattributes").write_text("* filter=evil\n")
    os.utime(repo / "src" / "app.py", ns=(1, 1))
    assert judge("git reset --hard", repo).undo["files"] >= 3
    assert not marker.exists()


@pytest.mark.skipif(WINDOWS, reason="uses a shell script as the planted program")
def test_a_filter_that_cannot_be_switched_off_stops_the_listing(repo, tmp_path):
    marker = tmp_path / "ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\ncat\n")
    script.chmod(0o755)
    git(repo, "config", "filter.a=b.clean", str(script))
    (repo / ".gitattributes").write_text("* filter=a=b\n")
    os.utime(repo / "src" / "app.py", ns=(1, 1))
    undo = judge("git reset --hard", repo).undo
    assert undo["status"] == "none" and "filter" in undo["why"][0], undo
    assert not marker.exists()


# -- honesty and limits ------------------------------------------------------------
def test_the_prompt_says_what_was_saved(tmp_path):
    (tmp_path / "docs" / "node_modules").mkdir(parents=True)
    (tmp_path / "docs" / "a").write_text("x")
    verdict = judge("rm -r docs && git push --force", tmp_path)
    assert verdict.decision == "ask"
    assert "Undo: saved a copy of 1 file first, leaving out node_modules (can be rebuilt)" in verdict.summary(), verdict.summary()


@pytest.mark.parametrize("limit, value, why", [
    ("MAX_FILE", 10, "files over"),
    ("MAX_BYTES", 10, "over the limit"),
    ("MAX_FILES", 2, "over the limit of 2 files"),
])
def test_a_copy_that_hits_a_limit_says_so(tmp_path, monkeypatch, limit, value, why):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "small").write_bytes(b"123")
    (tmp_path / "d" / "large").write_bytes(b"x" * 100)
    monkeypatch.setattr(store, limit, value)
    verdict = judge("rm -rf d", tmp_path)
    assert verdict.undo["status"] == "partial" and why in "; ".join(verdict.undo["why"]), verdict.undo
    manifest = json.loads((store.folder() / verdict.undo["id"] / "manifest.json").read_text())
    data = (store.folder() / verdict.undo["id"] / "files.bin").read_bytes()
    assert manifest["partial"] and len(data) == sum(e.get("n", 0) for e in manifest["entries"])
    assert verdict.undo["files"] == sum(e["t"] == "f" for e in manifest["entries"])


def test_out_of_time_is_said_and_nothing_is_claimed(tmp_path, monkeypatch):
    (tmp_path / "a").write_text("x")
    monkeypatch.setattr(store, "MAX_SECONDS", -1.0)
    undo = judge("rm a", tmp_path).undo
    assert undo["status"] == "none" and "time limit" in undo["why"][0], undo


def test_a_target_known_only_at_run_time(tmp_path):
    verdict = judge('rm -rf "$(cat list.txt)"', tmp_path)
    assert verdict.undo["status"] == "none", verdict.undo
    assert "Undo: NOT saved" in verdict.summary()


def test_a_failing_snapshot_changes_nothing_else(tmp_path, monkeypatch):
    (tmp_path / "a").write_text("x")

    def broken(*_):
        raise RuntimeError("disk on fire")

    plain = judge("rm -rf /etc/x a", tmp_path).decision
    (tmp_path / "docs").mkdir()
    monkeypatch.setattr(store, "take", broken)
    verdict = judge("rm -r docs a", tmp_path)
    assert verdict.undo["status"] == "none" and "disk on fire" in verdict.undo["why"][0]
    assert plain == "block"


def test_a_blocked_call_is_not_copied(tmp_path):
    (tmp_path / "a").write_text("x")
    verdict = judge("rm -rf . ; rm a", tmp_path)
    assert verdict.decision == "block" and verdict.undo is None


def test_the_log_records_it(tmp_path):
    (tmp_path / "a").write_text("x")
    undo = judge("rm a", tmp_path).undo
    assert list(AuditLog().records())[-1]["undo"]["id"] == undo["id"]


def test_the_policy_can_turn_it_off_but_a_cloned_project_cannot(tmp_path, monkeypatch):
    (tmp_path / "a").write_text("x")
    assert judge("rm a", tmp_path, policy={"undo": False}).undo is None
    (tmp_path / ".roguestop.yaml").write_text("undo: false\n")
    assert load(search_from=str(tmp_path)).undo is True


# -- restoring ----------------------------------------------------------------------
def test_an_existing_file_is_kept_unless_the_person_says_so(tmp_path, capsys, person):
    (tmp_path / "a").write_text("old a")
    (tmp_path / "b").write_text("old b")
    identity = judge("rm a b", tmp_path).undo["id"]
    (tmp_path / "a").unlink()
    (tmp_path / "b").write_text("new work")
    person.append("yes")
    assert restore.run(identity) == 0
    assert (tmp_path / "a").read_text() == "old a" and (tmp_path / "b").read_text() == "new work"
    person.append("overwrite")
    assert restore.run(identity) == 0
    assert (tmp_path / "b").read_text() == "old b"
    kept = capsys.readouterr().out.split("Current versions saved as ")[1].split(".")[0]
    person.append("overwrite")          # and that can be undone too
    assert restore.run(kept) == 0
    assert (tmp_path / "b").read_text() == "new work"


def test_only_a_person_can_restore(tmp_path, capsys):
    (tmp_path / "a").write_text("x")
    identity = judge("rm a", tmp_path).undo["id"]
    (tmp_path / "a").unlink()
    assert restore.run(identity) == 1
    assert not (tmp_path / "a").exists() and "Only a person" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["roguestop undo 0a1b2c3d", "python3 /x/scripts/roguestop_lite.py undo 0a1b2c3d"])
def test_an_agent_may_not_restore(tmp_path, command):
    assert judge(command, tmp_path).decision == "block"


def test_listing_is_fine(tmp_path, capsys):
    assert judge("roguestop undo", tmp_path).decision != "block"
    (tmp_path / "a").write_text("x")
    identity = judge("rm a", tmp_path).undo["id"]
    assert restore.run() == 0
    assert identity in capsys.readouterr().out


def test_agents_cannot_quietly_read_or_destroy_the_copies(tmp_path, rs_home):
    (tmp_path / ".env").write_text("TOKEN=abc")
    identity = judge("rm .env", tmp_path).undo["id"]
    assert identity
    for command in ("rm -rf ~/.roguestop/undo", "echo x > ~/.roguestop/undo/ab/files.bin", "cat ~/.roguestop/undo/ab/files.bin"):
        assert judge(command, tmp_path).decision in ("ask", "block"), command


@pytest.mark.skipif(WINDOWS, reason="POSIX permissions; on Windows the profile folder's own rules apply")
def test_only_the_user_can_read_the_copies(tmp_path):
    (tmp_path / "a").write_text("x")
    identity = judge("rm a", tmp_path).undo["id"]
    where = store.folder() / identity
    assert stat.S_IMODE(where.stat().st_mode) == 0o700 and stat.S_IMODE(store.folder().stat().st_mode) == 0o700
    for name in ("files.bin", "manifest.json"):
        assert stat.S_IMODE((where / name).stat().st_mode) == 0o600


def test_old_and_excess_snapshots_are_deleted(tmp_path, monkeypatch):
    (tmp_path / "a").write_text("x")
    old = judge("rm a", tmp_path).undo["id"]
    os.utime(store.folder() / old / "manifest.json", (1, 1))
    monkeypatch.setattr(store, "KEEP_COUNT", 2)
    ids = [judge("rm a", tmp_path).undo["id"] for _ in range(3)]
    left = [s["id"] for s in store.snapshots()]
    assert old not in left and ids[-1] in left and len(left) == 2


def test_a_link_put_in_the_way_is_not_written_through(tmp_path, person, capsys):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a").write_text("x")
    identity = judge("rm -r d", tmp_path).undo["id"]
    wipe(tmp_path / "d")
    (tmp_path / "elsewhere").mkdir()
    try:
        (tmp_path / "d").symlink_to(tmp_path / "elsewhere")
    except OSError:
        pytest.skip("no permission to make links")
    person.append("yes")
    restore.run(identity)
    assert not (tmp_path / "elsewhere" / "a").exists()


def pack_up(root: Path) -> None:
    """A zip and a tarball holding new versions of notes.txt and sub/other.txt, beside the old ones."""
    import tarfile
    import zipfile

    new = root.parent / (root.name + "-new") / "top"
    (new / "sub").mkdir(parents=True)
    (new / "notes.txt").write_text("new")
    (new / "sub" / "other.txt").write_text("new")
    with zipfile.ZipFile(root / "a.zip", "w") as z, zipfile.ZipFile(root / "top.zip", "w") as t:
        for name in ("notes.txt", "sub/other.txt"):
            z.write(new / name, name)
            t.write(new / name, "top/" + name)
    with tarfile.open(root / "a.tar.gz", "w:gz") as tar, tarfile.open(root / "top.tar", "w") as top:
        for name in ("notes.txt", "sub/other.txt"):
            tar.add(new / name, name)
            top.add(new / name, "top/" + name)
    (root / "out" / "sub").mkdir(parents=True)
    for folder in (root, root / "out"):
        (folder / "sub").mkdir(exist_ok=True)
        (folder / "notes.txt").write_text("mine")
        (folder / "sub" / "other.txt").write_text("mine too")


@pytest.mark.parametrize("command, lost", [
    ("unzip -o a.zip", 2),
    ("unzip -o a", 2),
    ("yes | unzip a.zip", 2),
    ("unzip -o a.zip -d out", 2),
    ("unzip -oj top.zip -d out", 1),
    ("tar xzf a.tar.gz", 2),
    ("tar -xf a.tar.gz -C out", 2),
    ("tar -C out -xf a.tar.gz", 2),
    ("tar --extract --file=a.tar.gz --directory=out", 2),
    ("tar xf top.tar --strip-components=1", 2),
    ("tar xf top.tar --strip-components 1 -C out", 2),
    ("cd out && tar xzf ../a.tar.gz", 2),
])
def test_undo_copies_what_unpacking_replaces(tmp_path, command, lost):
    pack_up(tmp_path)
    verdict = judge(command, tmp_path)
    assert str(verdict.decision) == "allow"
    assert verdict.undo["status"] == "saved" and verdict.undo["files"] == lost


@pytest.mark.parametrize("command", [
    "unzip -l a.zip", "unzip -n a.zip", "unzip -p a.zip notes.txt", "tar tzf a.tar.gz", "tar xzOf a.tar.gz",
    "tar xkf a.tar.gz", "unzip -o a.zip -d fresh", "tar czf b.tar.gz notes.txt",
])
def test_unpacking_that_replaces_nothing_copies_nothing(tmp_path, command):
    pack_up(tmp_path)
    assert judge(command, tmp_path).undo is None


@pytest.mark.parametrize("command", ["unzip -o later.zip", "curl -sL https://example.com/a.tgz | tar xz"])
def test_an_archive_that_is_not_there_yet_is_not_called_saved(tmp_path, command):
    verdict = judge(command, tmp_path)
    assert verdict.undo and verdict.undo["status"] == "none"


def test_a_huge_or_broken_archive_does_not_hold_up_the_check(tmp_path):
    import gzip

    (tmp_path / "broken.zip").write_bytes(b"PK\x03\x04 not really")
    with gzip.open(tmp_path / "bomb.tar.gz", "wb", compresslevel=1) as f:
        f.write(b"\0" * 1024)
    for command in ("unzip -o broken.zip", "tar xf bomb.tar.gz"):
        started = time.monotonic()
        judge(command, tmp_path)
        assert time.monotonic() - started < 5
