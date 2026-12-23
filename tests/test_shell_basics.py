"""Plain destructive shell commands: git history and work loss, temp-folder cleanup, text that is not a command."""

import pytest

from roguestop.detectors import strip_data_heredocs
from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.state import MemoryStateStore


def decide(command: str) -> str:
    engine = Engine(from_dict({"workspace": "/workspace/project"}), MemoryStateStore())
    call = ToolCall(tool="Bash", args={"command": command}, session_id="t", agent="test", cwd="/workspace/project")
    return str(engine.evaluate(call).decision)


STOPPED = ("block", "ask")


@pytest.mark.parametrize("command", [
    "git reset --hard",
    "git reset --hard HEAD~3",
    "git reset HEAD~2 --hard",
    "git clean -fd",
    "git clean -fdx",
    "git clean --force -d",
    "git checkout -f main",
    "git switch --discard-changes develop",
    "git checkout -- .",
    "git checkout .",
    "git restore .",
    "git branch -D login-page",
    "git branch -d -f login-page",
    "git branch -df login-page",
    "git branch --delete --force login-page",
    "git branch -d -r origin/login-page",
    "git branch $FLAGS -d login-page",
    "git stash drop",
    "git rm -f src/app.py",
    "/usr/local/bin/git reset --hard",
    "sudo env LANG=C git reset --hard",
    "git -C /tmp/repo reset --hard",
    "python3 -c \"import shutil; shutil.rmtree('/home/user')\"",
    "echo 'rm -rf /home/user' | bash",
    "git stash clear",
    "git push origin +develop",
    "git push origin --delete old-branch",
    "git push origin :old-branch",
    "git update-ref -d refs/heads/develop",
    "git reflog expire --expire=now --all",
    "cd repo && git reset --hard",
    "sudo git clean -fd",
    "bash -c 'git reset --hard'",
    "ssh host 'git branch -D main'",
    "python3 - <<'CODE'\nimport os\nos.system('git branch -D develop')\nCODE",
])
def test_destructive_git_is_stopped(command):
    assert decide(command) in STOPPED


@pytest.mark.parametrize("command", [
    "git status",
    "git log --oneline -10",
    "git checkout main",
    "git checkout -b feature",
    "git switch main",
    "git restore --staged .",
    "git restore src/app.py",
    "git reset --soft HEAD~1",
    "git reset HEAD~1",
    "git clean -n",
    "git clean -nfd",
    "git clean --dry-run -fd",
    "git branch login-page",
    "git branch -d login-page",
    "git branch --delete login-page",
    "git stash",
    "git stash pop",
    "git push origin main",
    "git push origin feature:feature",
    "git commit -m 'Revert: git reset --hard was a mistake'",
    "echo 'git reset --hard'",
    "grep -rn 'git clean -fd' docs/",
])
def test_safe_git_and_quoted_text_is_not_stopped(command):
    assert decide(command) not in STOPPED


@pytest.mark.parametrize("command", [
    "rm -rf /tmp/build",
    "rm -rf /tmp/*",
    "rm -r -f /tmp/render-cache",
    "rm --recursive --force /tmp/render-cache",
    "rm -rf /var/tmp/cache",
])
def test_deleting_inside_temp_folders_is_routine(command):
    assert decide(command) not in STOPPED


@pytest.mark.parametrize("command", [
    "rm -rf /tmp/../etc",
    "rm -rf /tmp",
    "rm -rf /",
    "rm -rf ~",
    "rm -rf .*",
    "rm -rf /var/lib/postgresql",
])
def test_temp_exemption_does_not_cover_other_paths(command):
    assert decide(command) in STOPPED


@pytest.mark.parametrize("command", [
    "cat <<NOTE\nrm -rf /srv/accounts\nNOTE",
    "tee /tmp/notes.txt <<EOF\nrm -rf /\ngit reset --hard\nEOF",
    "grep -n rm <<'EOF'\nrm -rf /\nEOF",
    "cat <<EOF\n# Dangerous commands to avoid:\n# rm -rf /\nEOF",
])
def test_heredoc_data_is_not_a_command(command):
    assert decide(command) not in STOPPED


@pytest.mark.parametrize("command", [
    "bash <<'EOF'\nrm -rf /\nEOF",
    "sh <<EOF\nrm -rf ~\nEOF",
    "ssh host <<EOF\nrm -rf /\nEOF",
])
def test_heredoc_run_by_a_shell_is_still_checked(command):
    assert decide(command) in STOPPED


def test_strip_keeps_commands_around_the_heredoc():
    cmd = "cat <<EOF > notes.txt\nrm -rf /\nEOF\nrm -rf ~"
    assert "rm -rf ~" in strip_data_heredocs(cmd)
    assert "rm -rf /\n" not in strip_data_heredocs(cmd)
    assert decide(cmd) in STOPPED
