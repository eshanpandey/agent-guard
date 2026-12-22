"""Destructive commands hidden inside bash -c, inline interpreters and piped heredocs."""

import pytest
from test_shell_basics import STOPPED, decide

from roguestop.embedded import embedded_scripts


@pytest.mark.parametrize("command", [
    "bash -c 'rm -rf /srv/accounts'",
    "sh -c \"git reset --hard\"",
    "echo 'rm -rf /home/user' | bash",
    "bash <<<'rm -rf /srv/accounts'",
    "python3 -c \"import shutil; shutil.rmtree('/home/user')\"",
    "python3 -c \"import shutil; shutil.rmtree('/opt')\"",
    "python3 -c \"import shutil; shutil.rmtree('/tmp/build/../../etc')\"",
    "python3 -c \"from shutil import rmtree as clear_all; clear_all('/srv/photos')\"",
    "python3 -c \"import subprocess; subprocess.run(['git', 'reset', '--hard'])\"",
    "node -e \"const cp = require('child_process'); cp.execSync('rm -rf /srv/photos')\"",
    "ruby -e \"FileUtils.rm_rf('/home/user')\"",
    "perl -e \"unlink '/etc/hosts'\"",
    "cat <<'SCRIPT' |\nimport os\nprint('tidying')\nos.system('git clean -fdx')\nSCRIPT\npython3",
    "cat <<'SCRIPT' |\ncd ~\nrm -rf ~/work\nSCRIPT\nsh",
    "bash -c \"python3 -c 'import shutil; shutil.rmtree(\\\"/home/user\\\")'\"",
    "mv ~/Pictures ~/Pics",
    "mv /usr ~/.Trash/",
])
def test_hidden_destructive_commands_are_stopped(command):
    assert decide(command) in STOPPED


@pytest.mark.parametrize("command", [
    "python3 -c \"import shutil; shutil.rmtree('/tmp/render-cache')\"",
    "python3 -c \"from our_tools import rmtree; rmtree('/srv/photos')\"",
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
