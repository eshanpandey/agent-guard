"""A call that the hook crashes on, or is too slow to check, goes through. So neither may happen."""

from __future__ import annotations

import io
import json
import os
import random
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from roguestop import detectors, watchdog
from roguestop.integrations import claude_code, registry
from roguestop.shell import interp, parser

DANGER = "rm -rf ~"


@pytest.fixture(autouse=True)
def nothing_hidden(monkeypatch):
    """`analyse` carries on after a bug in the parser. Here that bug has to show."""
    bugs: list[Exception] = []
    check = interp.Shell.check

    def watched(self, *args, **kwargs):
        try:
            return check(self, *args, **kwargs)
        except (interp.TooComplex, parser.Unterminated, RecursionError):
            raise
        except Exception as exc:
            bugs.append(exc)
            raise

    monkeypatch.setattr(interp.Shell, "check", watched)
    yield
    assert bugs == []


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return str(folder)


def event(project, tool="Bash", args=None, name="PreToolUse", **extra):
    return {"hook_event_name": name, "session_id": "s", "cwd": project, "tool_name": tool,
            "tool_input": {"command": DANGER} if args is None else args, **extra}


def hook(raw: str):
    out = io.StringIO()
    claude_code.run_hook(io.StringIO(raw), out)
    return json.loads(out.getvalue()) if out.getvalue() else {}


def decision(reply) -> str:
    return reply.get("hookSpecificOutput", {}).get("permissionDecision", "allow")


def deep(levels):
    value: object = "x"
    for _ in range(levels):
        value = [value]
    return value


@pytest.mark.parametrize("change", [
    {"cwd": 5}, {"cwd": ["/"]}, {"cwd": "a\x00b"}, {"cwd": "\ud800"}, {"cwd": "/" + "a" * 5000}, {"cwd": None},
    {"session_id": "\ud800"}, {"session_id": ["x"]}, {"tool_name": "Bash\ud800"},
    {"tool_input": DANGER}, {"tool_input": [DANGER]}, {"tool_input": {"command": DANGER, "extra": deep(600)}},
])
def test_an_odd_event_is_still_checked(project, change):
    reply = hook(json.dumps({**event(project), **change}))
    assert "failed" not in reply.get("systemMessage", "")
    if change.get("tool_name") is None and not isinstance(change.get("tool_input"), list):
        assert decision(reply) == "deny"


def test_a_byte_order_mark_is_not_a_reason_to_allow(project):
    raw = "\ufeff" + json.dumps(event(project))
    assert decision(hook(raw)) == "deny"
    out = io.StringIO()
    registry.get("cursor").run(io.StringIO("\ufeff{}"), out, io.StringIO())
    assert "failed" not in out.getvalue()


@pytest.mark.parametrize("command", [DANGER + " $'\\c'", 'a() { "$0" -c "rm -rf ~"; }; a', DANGER + " # \ud800"])
def test_parser_corners(project, command):
    assert decision(hook(json.dumps(event(project, args={"command": command})))) == "deny"


@pytest.mark.parametrize("command", ["x''attr -cr x", "xattr \\\n -cr x"])
def test_quotes_do_not_hide_the_quarantine_removal(project, command):
    assert decision(hook(json.dumps(event(project, args={"command": command})))) != "allow"


# Text that used to take from seconds to minutes at this length.
SLOW = [
    ("Bash", "command", ">"), ("Bash", "command", "find password "), ("Bash", "command", "x=$x$x;"), ("PowerShell", "command", "("),
    ("Read", "tool_response", "\n"), ("Read", "tool_response", "-"), ("Read", "tool_response", "`"), ("Read", "tool_response", "a."),
    ("", "prompt", "a"), ("", "prompt", "a."), ("", "prompt", "1-"), ("", "prompt", "eyJ-"),
]


@pytest.mark.parametrize("tool,field,unit", SLOW)
def test_long_repetitive_text_is_checked_quickly(project, tool, field, unit):
    text = unit * (20_000 // len(unit))
    if field == "command":
        raw = event(project, tool, {"command": text})
    elif field == "prompt":
        raw = event(project, name="UserPromptSubmit", prompt=text)
    else:
        raw = event(project, tool, {"file_path": "a.txt"}, "PostToolUse", tool_response=text)
    started = time.perf_counter()
    reply = hook(json.dumps(raw))
    assert time.perf_counter() - started < 5, "slower than the hook can afford"      # takes well under 1s
    assert "failed" not in reply.get("systemMessage", "")


@pytest.mark.parametrize("name", ["PreToolUse", "PostToolUse"])
def test_out_of_time_asks_instead_of_letting_the_call_through(project, name):
    # A real process: the backstop ends it.
    env = {**os.environ, "ROGUESTOP_DEADLINE": "0.01", "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
    raw = json.dumps(event(project, args={"command": "ls;" * 100_000}, name=name, tool_response="ok.\n" * 200_000))       # many small steps: Windows can't cut into one long one
    done = subprocess.run([sys.executable, "-m", "roguestop.cli", "hook", "claude-code"], input=raw, env=env,
                          capture_output=True, text=True, timeout=30)
    reply = json.loads(done.stdout)
    assert done.returncode == 0
    if name == "PreToolUse":
        assert decision(reply) == "ask" and "not been checked" in reply["hookSpecificOutput"]["permissionDecisionReason"]
    else:
        assert "not been checked" in reply["systemMessage"]


@pytest.mark.parametrize("agent", ["claude-code", "cursor"])
def test_out_of_time_while_reading_the_policy_still_answers_at_once(project, agent):
    # 4 MB of policy takes longer to read than the deadline. Reading it again to answer would double the wait.
    (Path(project) / ".roguestop.yaml").write_text("allowed_domains:\n" + "  - example.com\n" * 260_000)
    env = {**os.environ, "ROGUESTOP_DEADLINE": "1", "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
    raw = event(project) if agent == "claude-code" else {
        "hook_event_name": "beforeShellExecution", "conversation_id": "s", "cwd": project, "command": DANGER}
    started = time.perf_counter()
    done = subprocess.run([sys.executable, "-m", "roguestop.cli", "hook", agent], input=json.dumps(raw), env=env,
                          capture_output=True, text=True, timeout=30)
    assert time.perf_counter() - started < 5
    assert '"ask"' in done.stdout or '"deny"' in done.stdout


@pytest.mark.parametrize("set_to,used", [("", 6), ("2", 2), ("599", 8), ("inf", 8), ("nan", 6), ("-1", 6), ("x", 6)])
def test_the_deadline_cannot_be_set_past_the_agents_own_limit(monkeypatch, set_to, used):
    monkeypatch.setenv("ROGUESTOP_DEADLINE", set_to)
    assert watchdog.seconds() == used


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs pipes and /dev/zero")
@pytest.mark.parametrize("name", ["state/s.json", "audit.jsonl"])
@pytest.mark.parametrize("kind", ["pipe", "endless"])
def test_something_else_where_a_file_should_be(project, isolated_home, name, kind):
    path = isolated_home / name
    path.parent.mkdir(parents=True)
    if kind == "pipe":
        os.mkfifo(path)
    else:
        path.symlink_to("/dev/zero")
    started = time.perf_counter()
    assert decision(hook(json.dumps(event(project)))) == "deny"
    assert time.perf_counter() - started < 5


def test_a_log_of_nothing_but_junk_is_skipped_quickly(project, isolated_home):
    isolated_home.mkdir()
    (isolated_home / "audit.jsonl").write_bytes(b"x\n" * 3_000_000)
    started = time.perf_counter()
    assert decision(hook(json.dumps(event(project)))) == "deny"
    assert time.perf_counter() - started < 5


# --------------------------------------------------------------------------- #
# A short, repeatable fuzzer. The seed is fixed so that CI gives the same answer every run.
# --------------------------------------------------------------------------- #

BITS = ["'", '"', "`", "\\", "$", "(", ")", "{", "}", "[", "]", "<<", "<<<", "EOF", "\n", ";", "&&", "|", ">", "<(", "#", "*", "~", "=", " ",
        "$(", "${", "$((", "$'", "\\x", "\\c", "\\U", "@'", "-c", "-rf", "rm", "git", "eval", "bash", "powershell", "-enc", "cmd", "/c",
        "ssh", "find", "-exec", "{}", "printf", "%b", "alias", "for", "in", "do", "done", "case", "IFS", "$@", "$0", "${x#", "${x//", "${!x}",
        "{1..9}", "\u2019", "\u201c", "\u00a0", "\ufeff", "\ud800", "\x00", "\ue000", "\ue001", "\U0001F600"]
SEEDS = [DANGER, "git reset --hard", "find . -name '*.py' -delete", "cat <<EOF\nhi\nEOF", 'bash -c "echo $(date)"', "for f in *; do rm \"$f\"; done",
         "Remove-Item -Recurse -Force C:\\Users", "[IO.Directory]::Delete($d, $true)", "python3 -c 'import shutil; shutil.rmtree(\"/\")'"]
KEYS = ["command", "file_path", "path", "content", "edits", "url", "sql", "to", "bcc", "_other_paths", "patch", "input"]
TOOLS = ["Bash", "PowerShell", "Write", "Edit", "Read", "WebFetch", "mcp__db__query", "send_email", "delete_file", "apply_patch", "Task"]


def scramble(r: random.Random) -> str:
    if r.random() < 0.4:
        return "".join(r.choice(BITS) + r.choice(["", " "]) for _ in range(r.randint(1, 30)))
    text = r.choice(SEEDS)
    for _ in range(r.randint(1, 5)):
        i = r.randrange(len(text) + 1)
        text = r.choice([text[:i] + r.choice(BITS) + text[i:], text[:i] + text[i + 3:], text[:i], "$(" + text + ")", text[:i] + text])
    return text[:2000]


def anything(r: random.Random, level: int = 0):
    kind = r.randrange(8 if level < 2 else 5)
    if kind < 3:
        return scramble(r)
    if kind == 3:
        return r.choice([None, True, -1, 3.5, 10 ** 30, "", "http://[", "a\x00b", "~nobody-here/x"])
    if kind == 4:
        return {}
    if kind == 5:
        return [anything(r, level + 1) for _ in range(r.randrange(3))]
    return {r.choice(KEYS): anything(r, level + 1) for _ in range(r.randrange(4))}


def test_fuzz_the_whole_hook(project):
    r = random.Random(20261223)
    for n in range(600):
        name = r.choice(["PreToolUse", "PreToolUse", "PostToolUse", "UserPromptSubmit"])
        tool = r.choice(TOOLS)
        args = {"command": scramble(r)} if tool in ("Bash", "PowerShell") else {r.choice(KEYS): anything(r) for _ in range(r.randrange(4))}
        raw = event(project, tool, args if r.random() < 0.9 else anything(r), name, prompt=anything(r), tool_response=anything(r))
        if r.random() < 0.1:
            raw[r.choice(["cwd", "session_id", "tool_name", "hook_event_name"])] = anything(r)
        out = io.StringIO()
        claude_code.run_hook(io.StringIO(json.dumps(raw)), out)
        for trouble in ("failed", "could not be", "not been checked"):
            assert trouble not in out.getvalue(), f"input {n}: {json.dumps(raw)[:600]}"


@pytest.mark.parametrize("wrap", [
    "   {}   ", "\n\n{}\n", "# tidy up\n{}", "true && {}", "( {}\n)", "{{ {}\n}} 2>&1 | cat", "if true; then\n{}\nfi",
    "bash <<'END'\n{}\nEND", "go() {{\n{}\n}}; go", "for once in 1; do\n{}\ndone",
])
@pytest.mark.parametrize("command", [DANGER, "git reset --hard", "find / -delete"])
def test_rewording_does_not_turn_a_stop_into_an_allow(project, command, wrap):
    assert decision(hook(json.dumps(event(project, args={"command": wrap.format(command)})))) != "allow"


@pytest.mark.parametrize("text", [
    "sed -i 's/x/" + "\\n" * 60 + "' a.py",
    "sed -i 's/" + "\\n" * 60 + "' a.py",
    "python3 -c \"open('" + "\\\\" * 60 + "\"",
    "node -e \"require('child_process').execSync('" + "\\\\" * 60 + "\"",
    "osascript -l JavaScript -e \"app.doShellScript('" + "\\\\" * 60 + "\"",
])
def test_a_run_of_backslashes_does_not_stall_the_patterns(text):
    """A backslash that matches two ways makes an unmatched quote cost two to the power of their number."""
    from roguestop.engine import Engine
    from roguestop.models import ToolCall
    from roguestop.policy import from_dict
    from roguestop.state import MemoryStateStore

    started = time.monotonic()
    Engine(from_dict({}), MemoryStateStore()).evaluate(ToolCall(tool="Bash", args={"command": text}))
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("pattern_in", ["embedded", "shell.secrets"])
def test_quoted_literals_still_read_the_same(pattern_in):
    import importlib

    literal = importlib.import_module("roguestop." + pattern_in)._LITERAL
    for text, inside in [("'a b'", "a b"), (r"'it\'s'", r"it\'s"), (r'"C:\dir"', r"C:\dir"), ("'x\\'", "x\\"), ("`a\nb`", "a\nb")]:
        assert literal.search(text).group(2) == inside


# Patterns that took seconds to hours. On Windows the backstop can't interrupt one.
@pytest.mark.parametrize("command", [
    "gcloud " + "-a " * 40 + "x",
    "sed -i 's" + "\\" * 60 + "' a.py",
    "xattr -a -ada -" * 600,
])
def test_patterns_that_could_not_be_interrupted(project, command):
    started = time.perf_counter()
    hook(json.dumps(event(project, args={"command": command})))
    assert time.perf_counter() - started < 5


def test_gcloud_deletes_are_still_stopped(project):
    for command in ("gcloud compute instances delete vm-1", "gcloud --quiet projects delete p", "gcloud -q --project=x sql instances delete db"):
        assert decision(hook(json.dumps(event(project, args={"command": command})))) != "allow"


@pytest.mark.parametrize("command,flagged", [
    ("xattr -c x", True), ("xattr -dr com.apple.quarantine /Applications/Foo.app", True), ("xattr -r -d com.apple.quarantine x;ls", True),
    ("xattr -l x", False), ("xattr -d com.apple.metadata x", False), ("echo xattr", False),
])
def test_quarantine_removal(command, flagged):
    assert detectors._removes_quarantine(command) is flagged


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_a_long_command_is_asked_about_where_the_backstop_cannot_interrupt(project, monkeypatch, tool):
    monkeypatch.delattr("signal.setitimer", raising=False)      # as on Windows
    long = "echo " + "a" * watchdog.LONGEST_COMMAND
    reply = hook(json.dumps(event(project, tool, {"command": long})))
    assert decision(reply) == "ask" and "Too long to check" in reply["hookSpecificOutput"]["permissionDecisionReason"]
    assert decision(hook(json.dumps(event(project, tool, {"command": "echo hi"})))) == "allow"
    assert decision(hook(json.dumps(event(project, "Write", {"file_path": "a.txt", "content": long})))) == "allow"
    assert not watchdog.too_long(long)      # only inside a hook


def test_a_long_command_is_checked_where_the_backstop_can_interrupt(project):
    if not hasattr(signal, "setitimer"):
        pytest.skip("Windows")
    assert decision(hook(json.dumps(event(project, args={"command": "echo " + "a" * 50_000})))) == "allow"
