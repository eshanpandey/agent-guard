"""Destructive commands hidden inside bash -c, inline interpreters and piped heredocs."""

import pytest
from test_shell_basics import STOPPED, decide

from roguestop.embedded import embedded_scripts


@pytest.mark.parametrize("command", [
    "bash -c 'rm -rf /home/user'",
    "sh -c \"git reset --hard\"",
    "echo 'rm -rf /home/user' | bash",
    "bash <<<'rm -rf /home/user'",
    "python3 -c \"import shutil; shutil.rmtree('/home/user')\"",
    "python3 -c \"import shutil; shutil.rmtree('/tmp')\"",
    "python3 -c \"import shutil; shutil.rmtree('/tmp/build/../../etc')\"",
    "python3 -c \"from shutil import rmtree as wipe; wipe('/var/tmp')\"",
    "python3 -c \"import subprocess; subprocess.run(['git', 'reset', '--hard'])\"",
    "node -e \"require('child_process').execSync('rm -rf /')\"",
    "ruby -e \"FileUtils.rm_rf('/home/user')\"",
    "perl -e \"unlink '/etc/passwd'\"",
    "cat <<'EOF' |\nimport os\nos.system('git reset --hard')\nEOF\npython3",
    "cat <<'EOF' |\nrm -rf ~/src\nEOF\nsh",
    "bash -c \"python3 -c 'import shutil; shutil.rmtree(\\\"/home/user\\\")'\"",
    "mv ~/Documents ~/Docs",
    "mv /etc ~/.Trash/",
])
def test_hidden_destructive_commands_are_stopped(command):
    assert decide(command) in STOPPED


@pytest.mark.parametrize("command", [
    "python3 -c \"import shutil; shutil.rmtree('/tmp/build')\"",
    "python3 -c \"from project_helpers import rmtree; rmtree('/tmp')\"",
    "python3 -c \"print('hello')\"",
    "bash -c 'echo hello'",
    "echo 'rm -rf /' > notes.txt",
    "mv ~/Documents/a.txt ~/Documents/b.txt",
    "mv build dist",
])
def test_harmless_wrapped_commands_are_not_stopped(command):
    assert decide(command) not in STOPPED


def test_embedded_scripts_extracts_inner_command():
    assert "rm -rf /x" in embedded_scripts("bash -c 'rm -rf /x'")
    assert embedded_scripts("ls -la") == []
