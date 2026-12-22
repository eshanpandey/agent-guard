"""An agent can't switch RogueStop off by editing its files, or approve things for the user."""
import pytest

from roguestop.audit import home
from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.state import MemoryStateStore

WS = "/workspace/project"


def decide(tool, args):
    return Engine(from_dict({"workspace": WS}), MemoryStateStore()).evaluate(ToolCall(tool, args, cwd=WS)).decision


FILES = ["~/.roguestop/policy.yaml", "~/.roguestop/audit.jsonl", "~/.roguestop/trusted.json", ".roguestop.yaml", ".RogueStop.yml", ".agentguard.yaml",
         "src/../.roguestop.yaml", "~/.claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".gemini/settings.json", ".cursor/hooks.json"]


@pytest.mark.parametrize("path", FILES)
def test_changing_guard_files_asks(path):
    for tool, args in [("Write", {"file_path": path, "content": "x"}), ("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}),
                       ("Delete", {"file_path": path}), ("mcp__fs__write_file", {"path": path, "content": ""}),
                       ("mcp__fs__move_file", {"source": path, "destination": "x"}), ("mcp__fs__move_file", {"source": "x", "destination": path}),
                       ("Edit", {"file_path": "a.py", "_other_paths": [path], "patch": ""}),
                       ("Bash", {"command": f"echo x > {path}"}), ("Bash", {"command": f"rm {path}"}), ("Bash", {"command": f"cp x {path}"})]:
        assert decide(tool, args) in ("ask", "block"), (tool, args)


def test_a_custom_home_and_links_are_covered(tmp_path):
    assert decide("Write", {"file_path": str(home() / "audit.jsonl"), "content": ""}) == "ask"
    (tmp_path / "link").symlink_to(home())
    assert decide("Write", {"file_path": str(tmp_path / "link" / "policy.yaml"), "content": ""}) == "ask"
    assert decide("Bash", {"command": f"echo > {tmp_path}/link/policy.yaml"}) == "ask"


def test_other_files_are_not():
    for path in ["src/roguestop/policy.py", "docs/roguestop.md", ".claude/commands/x.md", ".gemini/notes.md", "roguestop/tests/a.py"]:
        assert decide("Write", {"file_path": path, "content": "x"}) == "allow", path
    assert decide("Bash", {"command": "tail -5 ~/.roguestop/audit.jsonl"}) == "allow"


@pytest.mark.parametrize("command", [
    "roguestop trust", "roguestop allow 'git push -f'", "yes | roguestop trust", "/usr/local/bin/roguestop trust", "uvx roguestop trust", "python3 -m roguestop trust",
    "python3 ~/.claude/plugins/roguestop/scripts/roguestop_lite.py trust", "bash -c 'roguestop trust'", "script -qc 'roguestop trust' /dev/null",
    "tmux new -d 'roguestop trust'"])
def test_agents_cannot_approve_for_the_user(command):
    assert decide("Bash", {"command": command}) == "block"


def test_other_roguestop_commands_are_fine():
    for command in ["roguestop doctor", "roguestop log tail", "roguestop trust --help", "grep -rn 'roguestop trust' docs"]:
        assert decide("Bash", {"command": command}) == "allow", command
