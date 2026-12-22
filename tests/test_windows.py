"""Windows: backslash paths, PowerShell and cmd, UTF-8 files, and the Microsoft Store's fake `python3`."""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from roguestop.engine import Engine
from roguestop.integrations.registry import get as get_adapter
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.setup import doctor, setup, uninstall
from roguestop.state import MemoryStateStore

ROOT = Path(__file__).resolve().parents[1]
WS = "/workspace/project"


def decide(tool, args, ws=WS):
    args = {"command": args} if isinstance(args, str) else args
    return Engine(from_dict({"workspace": ws}), MemoryStateStore()).evaluate(ToolCall(tool, args, cwd=ws)).decision


# -- deletes with backslashes -------------------------------------------------------

@pytest.mark.parametrize("decision, command", [
    ("block", r"Remove-Item -Recurse -Force ..\ "), ("block", r"Remove-Item -Recurse -Force .\ "), ("block", r"rm -r -fo ..\..\ "),
    ("block", "Remove-Item -Recurse -Force ..\\*"), ("block", r"Remove-Item -Recurse -Force src\..\..\project"),
    ("ask", r"Remove-Item -Recurse -Force ..\..\other-project"), ("ask", r'cmd /c "rmdir /s /q ..\..\other-project"'),
    ("ask", r"cd ..\..; Remove-Item -Recurse other"), ("ask", r"Remove-Item -Recurse -Force build, ..\other"),
    ("ask", r"Remove-Item -Recurse -Force .\.git"), ("ask", r'Remove-Item -Recurse -Force "$dir\bin"'), ("ask", r"Remove-Item -Recurse \\server\share\x")])
def test_backslash_deletes_stop(decision, command):
    assert decide("PowerShell", command) == decision
    assert decide("PowerShell", command.replace("\\", "/")) == decision or "cmd" in command or "server" in command


@pytest.mark.parametrize("command", [
    r"Remove-Item -Recurse -Force .\dist", r"Remove-Item -Recurse -Force src\..\dist", r'cmd /c "rmdir /s /q build\out"', r"del src\old.txt",
    r"Remove-Item ..\project\a.txt", r"cd src\app && Remove-Item -Recurse ..\dist", r"Copy-Item -Recurse .\a .\b", r"Move-Item src\a.py src\b.py",
    r"Set-Content -Path .\notes.txt -Value 'rm -rf /'", "Get-Content a.txt | Out-File -FilePath out\\b.txt -Encoding utf8", r"New-Item -ItemType Directory -Force .\out",
    r"Rename-Item .\a.txt b.txt", r"Select-String -Pattern '\d+\..\' -Path .\a.txt"])
def test_ordinary_backslash_commands_do_not(command):
    assert decide("PowerShell", command) in ("allow", "flag")


def test_a_backslash_is_part_of_the_name_elsewhere():
    if os.name != "nt":
        assert decide("Bash", r"rm -rf 'a\..\..\b'") == "allow"


def test_a_project_reached_through_a_link(tmp_path):
    """Also what a Windows short name (RUNNER~1) or a junction looks like: two names for one folder."""
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    folder = str(tmp_path / "link")

    def judged(command):
        return Engine(from_dict({}), MemoryStateStore()).evaluate(ToolCall("Bash", {"command": command}, cwd=folder)).decision
    assert judged("rm -rf build") == "allow"
    assert judged("rm -rf .") == "block"
    assert judged(f'rm -rf "{folder}/build"') == "allow"


# -- RogueStop's own files -----------------------------------------------------------

GUARD_FILES = [r"C:\Users\me\.roguestop\policy.yaml", r"C:\Users\me\.claude\settings.json", r".claude\settings.json", r"src\..\.roguestop.yaml",
               r"C:\w\.claude\settings.local.json", r"C:\Users\me\.codex\hooks.json", r"C:\Users\me\.claude\settings.json::$DATA", r".roguestop.yaml. "]


@pytest.mark.parametrize("path", GUARD_FILES)
def test_guard_files_with_backslashes(path):
    assert decide("Write", {"file_path": path, "content": "{}"}) == "ask"
    assert decide("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}) == "ask"


@pytest.mark.parametrize("path", [r"~\.roguestop\policy.yaml", r"$HOME\.claude\settings.json", r"$env:USERPROFILE\.claude\settings.json", r".\.roguestop.yaml"])
def test_powershell_edits_of_guard_files(path):
    for command in [f'Set-Content "{path}" "mode: monitor"', f'Set-Content -Path "{path}" -Value x', f'"x" | Out-File -FilePath "{path}"', f'Add-Content -LiteralPath:"{path}" x',
                    f'Clear-Content "{path}"', f'New-Item -Force "{path}"', f'Copy-Item x.txt "{path}"', f'Copy-Item -Destination "{path}" -Path x.txt',
                    f'Move-Item "{path}" old', f'Rename-Item "{path}" old.json', f'Remove-Item "{path}"', f'"x" > "{path}"', f'Set-Content a.txt, "{path}" x']:
        assert decide("PowerShell", command) in ("ask", "block"), command
    assert decide("PowerShell", f'Get-Content "{path}"') in ("allow", "flag")
    assert decide("PowerShell", f'Set-Content "{path}" x -WhatIf') in ("allow", "flag")


# -- UTF-8 ----------------------------------------------------------------------------

TEXT = "café ₹ “quoted” 🎉"


@pytest.fixture
def user_home(tmp_path, monkeypatch):
    folder = tmp_path / "user"
    folder.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(folder))
    for var in ("CODEX_HOME", "COPILOT_HOME"):
        monkeypatch.delenv(var, raising=False)
    return folder


@pytest.mark.parametrize("agent, file", [("claude-code", ".claude/settings.json"), ("gemini", ".gemini/settings.json"), ("cursor", ".cursor/hooks.json")])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_setup_and_uninstall_keep_the_users_text(user_home, tmp_path, agent, file, newline):
    path = user_home / file
    path.parent.mkdir()
    before = (json.dumps({"note": TEXT, "version": 1}, indent=2, ensure_ascii=False) + "\n").replace("\n", newline).encode("utf-8")
    path.write_bytes(before)
    assert [r[1] for r in setup([agent], True, tmp_path)] == ["installed"]
    assert TEXT in path.read_bytes().decode("utf-8")
    doctor(tmp_path)
    assert [r[1] for r in uninstall([agent], tmp_path)] == ["removed"]
    assert path.read_bytes() == before


def test_odd_settings_files(user_home, tmp_path):
    path = user_home / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_bytes(b'\xef\xbb\xbf{"note": "\\ud83c"}')        # a byte order mark, and half an emoji
    assert setup(["claude-code"], True, tmp_path)[0][1] == "installed"
    assert json.loads(path.read_text(encoding="utf-8"))["note"] == "\ud83c"
    path.write_bytes(b'{"note": "caf\xe9"}')      # not UTF-8: say so and leave it alone
    assert setup(["claude-code"], True, tmp_path)[0][1] == "unreadable"
    assert path.read_bytes() == b'{"note": "caf\xe9"}'
    doctor(tmp_path)


def _event(command, cwd, name="PreToolUse"):
    event = {"hook_event_name": name, "session_id": "w1", "cwd": str(cwd), "prompt": "hi", "tool_name": "Bash", "tool_input": {"command": command}}
    return json.dumps(event, ensure_ascii=False).encode("utf-8")


@pytest.mark.parametrize("run", [[str(ROOT / "hooks" / "roguestop_hook.py")], ["-m", "roguestop.cli", "hook", "claude-code"], ["-m", "roguestop.cli", "hook", "codex"]])
def test_hooks_read_utf8_whatever_the_code_page(run, tmp_path):
    # cp1252 has no character for some of these bytes, so reading it that way fails and the call goes unchecked.
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    out = subprocess.run([sys.executable, *run], input=_event(f"echo '{TEXT}'; rm -rf ~", tmp_path), capture_output=True, env=env, timeout=60)
    assert json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny", out.stderr


def test_adapters_accept_plain_streams(tmp_path):
    out = io.StringIO()
    assert get_adapter("codex").run(io.StringIO(_event("rm -rf ~", tmp_path).decode()), out) == 0
    assert "deny" in out.getvalue()


# -- a python3 that isn't one ----------------------------------------------------------

BASH = shutil.which("bash", path=r"C:\Program Files\Git\bin") if os.name == "nt" else shutil.which("bash")
STORE = "#!/bin/sh\necho 'Python was not found; run without arguments to install from the Microsoft Store' >&2\nexit 49\n"


def _plugin_hook(tmp_path, event, **programs):
    """Run a hook command from hooks.json with only these programs on PATH."""
    folder = tmp_path / "bin"
    folder.mkdir()
    for name, body in programs.items():
        (folder / name).write_text(body, encoding="utf-8", newline="\n")
        (folder / name).chmod(0o755)
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
    command = hooks[event][0]["hooks"][0]["command"].replace("${CLAUDE_PLUGIN_ROOT}", str(ROOT))
    script = f'PATH="$(cd "$1" && pwd)"; {command}'
    return subprocess.run([BASH, "-c", script, "hook", str(folder)], input=_event("rm -rf ~", tmp_path, event), capture_output=True, timeout=60)


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("works", ["python3", "python", "py"])
def test_plugin_skips_a_python_that_does_not_run(tmp_path, works):
    real = f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n'
    programs = {"python3": STORE, "python": STORE}
    out = _plugin_hook(tmp_path, "PreToolUse", **{**programs, works: real})
    assert json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny", out.stderr
    assert out.returncode == 0


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("programs", [{}, {"python3": STORE, "python": STORE}])
def test_plugin_says_so_when_no_python_works(tmp_path, programs):
    out = _plugin_hook(tmp_path, "UserPromptSubmit", **programs)
    assert out.returncode == 0 and "NOT protecting" in json.loads(out.stdout)["systemMessage"]
    shutil.rmtree(tmp_path / "bin")
    out = _plugin_hook(tmp_path, "PreToolUse", **programs)
    assert out.returncode == 1 and b"no working Python" in out.stderr and not out.stdout


def test_parallel_hooks_keep_the_log_intact(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from roguestop.audit import AuditLog, home

    def one(n):
        return subprocess.run([sys.executable, str(ROOT / "hooks" / "roguestop_hook.py")], input=_event(f"echo {n}", tmp_path), capture_output=True, timeout=60)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(one, range(24)))
    assert [r.stdout for r in results] == [b""] * 24        # no "history could not be saved" notices either
    ok, count, message = AuditLog(home() / "audit.jsonl").verify()
    assert ok and count == 24, message
