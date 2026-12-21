"""Which calls RogueStop may approve on its own (opt-in `auto_approve`, Claude Code only).

"No findings" is not enough to skip a person: a command can be dangerous and still match no rule.
So auto-approval is an allow-list: read/edit tools inside the workspace, and a short list of
well-known routine shell commands. Everything else is left to the agent's normal permission prompt.
"""

from __future__ import annotations

import os
import re
import shlex

from .models import ToolCall

READ_TOOLS = {"read", "glob", "grep", "ls", "notebookread", "todowrite"}
EDIT_TOOLS = {"edit", "write", "multiedit", "notebookedit"}

# Files that decide what the agent or RogueStop may do next: changing them always needs a person.
_PROTECTED = re.compile(
    r"(?:^|/)(?:\.roguestop[^/]*|roguestop\.ya?ml|\.agentguard[^/]*|\.mcp\.json|\.claude/.*|\.codex/.*|\.gemini/.*"
    r"|\.cursor/.*|\.git/.*|\.github/workflows/.*|CLAUDE\.md|AGENTS\.md|\.env[^/]*)$"
)

_SIMPLE = {
    "ls", "cat", "head", "tail", "wc", "pwd", "echo", "grep", "rg", "diff", "sort", "uniq", "which", "date", "whoami",
    "true", "false", "test", "tree", "file", "stat", "du", "df", "basename", "dirname", "cd",
    "pytest", "ruff", "mypy", "black", "flake8", "eslint", "prettier", "tsc", "jest", "vitest",
}
_SUBCOMMANDS = {
    "git": {"status", "diff", "log", "show", "add", "commit", "branch", "stash", "blame", "ls-files", "rev-parse", "remote", "fetch"},
    "npm": {"test", "t", "run", "ls", "list"},
    "pnpm": {"test", "run", "ls", "list"},
    "yarn": {"test", "run", "list"},
    "cargo": {"test", "build", "check", "fmt", "clippy", "doc"},
    "go": {"test", "build", "vet", "fmt", "list"},
    "make": {"test", "lint", "build", "check", "fmt", "format"},
    "pip": {"list", "show", "freeze"},
    "uv": {"run", "pip"},
}
_NPM_SCRIPTS = {"test", "lint", "build", "format", "fmt", "typecheck", "check", "dev"}
_GIT_UNSAFE = re.compile(r"(?:^|\s)(?:-D|-d|-f|--force|--delete|--hard|-C|-c|clear|drop|pop|apply|--exec)(?:\s|$)")
_UNSAFE_SYNTAX = re.compile(r"\$\(|`|<\(|<<|\$\{|\\\n")
_SEGMENTS = re.compile(r"&&|\|\||;|\||\n")


def _inside(path: str, cwd: str) -> bool:
    p = os.path.realpath(os.path.join(cwd, os.path.expanduser(path)))
    root = os.path.realpath(cwd)
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


def _routine(segment: str) -> bool:
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return False
    if not tokens:
        return True
    prog = os.path.basename(tokens[0])
    if prog == "find":
        return not re.search(r"-(?:delete|exec|execdir|ok|fprint|fls)\b", segment)
    if prog in ("python", "python3"):
        return tokens[1:3] in (["-m", "pytest"], ["-m", "ruff"], ["-m", "mypy"], ["-m", "unittest"])
    if prog in _SIMPLE:
        return not (prog == "cat" and any(t.startswith(("/", "~")) for t in tokens[1:]))
    subs = _SUBCOMMANDS.get(prog)
    if subs is None:
        return False
    rest = [t for t in tokens[1:] if not t.startswith("-")]
    if not rest or rest[0] not in subs:
        return False
    if prog == "git":
        return not _GIT_UNSAFE.search(" ".join(tokens[1:])) and not (rest[0] == "remote" and len(rest) > 1) \
            and not (rest[0] == "stash" and (len(rest) > 1 and rest[1] != "list")) and not (rest[0] == "branch" and len(rest) > 1)
    if prog in ("npm", "pnpm", "yarn") and rest[0] == "run":
        return len(rest) > 1 and rest[1] in _NPM_SCRIPTS
    if prog == "uv":
        return rest[0] == "run" and len(rest) > 1 and rest[1] in ("pytest", "ruff", "mypy")
    if prog == "pip":
        return True
    return True


def routine_command(command: str) -> bool:
    cmd = re.sub(r"\s2>&1|\s[12]?>\s*/dev/null", "", command.strip())
    if not cmd or _UNSAFE_SYNTAX.search(cmd) or ">" in cmd or "<" in cmd:
        return False
    return all(_routine(seg.strip()) for seg in _SEGMENTS.split(cmd))


def protected_path(path: str) -> bool:
    return bool(_PROTECTED.search(path.replace(os.sep, "/")))


def judge(call: ToolCall) -> str | None:
    """'allow' for a routine call, 'ask' for a protected-file edit, None for anything else (leave it to the agent)."""
    cwd = call.cwd or os.getcwd()
    tool = call.tool.lower()
    path = next((call.args[k] for k in ("file_path", "path", "notebook_path") if isinstance(call.args.get(k), str)), None)
    if tool in EDIT_TOOLS:
        if path is None:
            return None
        if protected_path(os.path.realpath(os.path.join(cwd, os.path.expanduser(path)))):
            return "ask"
        return "allow" if _inside(path, cwd) else None
    if tool in READ_TOOLS:
        return "allow" if path is None or _inside(path, cwd) else None
    if tool == "bash":
        cmd = call.args.get("command")
        return "allow" if isinstance(cmd, str) and routine_command(cmd) else None
    return None
