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
    r"|\.cursor/.*|\.git/.*|\.github/.*|\.husky/.*|\.vscode/.*|\.idea/.*|\.devcontainer/.*|\.pre-commit-config\.ya?ml"
    r"|claude(?:\.local)?\.md|agents\.md|gemini\.md|\.env[^/]*)$",
    re.IGNORECASE,
)

# Flag allow-lists: a flag not listed here (an unknown one, or one that runs a program or writes a file such as
# `find -okdir`, `rg --pre`, `sort -o`, `git diff --output`, `go test -exec`) means "leave it to the agent's prompt".
# Each entry: (allowed short flags, flags that take a value, allowed long flags)
_Spec = tuple[str, str, frozenset[str]]
_NONE: _Spec = ("", "", frozenset())
_SIMPLE: dict[str, _Spec] = {
    "ls": ("alhR1trSdF", "", frozenset({"--color", "--all", "--human-readable"})),
    "cat": ("nbsAET", "", frozenset({"--number"})),
    "head": ("nc", "nc", frozenset()),
    "tail": ("nc", "nc", frozenset()),
    "wc": ("lwcm", "", frozenset()),
    "pwd": _NONE,
    "echo": ("n", "", frozenset()),
    "grep": ("inrRlvwcEFHhoqsABCm", "ABCm", frozenset({"--include", "--exclude", "--exclude-dir", "--color", "--line-number"})),
    "rg": ("inlvwcFSsgtTABCm", "gtTABCm", frozenset({"--glob", "--type", "--color", "--line-number", "--hidden", "--files"})),
    "diff": ("ucqrNU", "U", frozenset({"--brief", "--unified"})),
    "sort": ("nrufbk", "k", frozenset()),
    "uniq": ("cdu", "", frozenset()),
    "which": _NONE,
    "whoami": _NONE,
    "true": _NONE,
    "false": _NONE,
    "tree": ("aLdI", "LI", frozenset()),
    "file": ("bi", "", frozenset()),
    "stat": _NONE,
    "du": ("hscad", "d", frozenset()),
    "df": ("h", "", frozenset()),
    "basename": _NONE,
    "dirname": _NONE,
    "pytest": ("qvxsrk", "k", frozenset({"--tb", "--maxfail", "--no-header", "--co", "--collect-only", "--lf"})),
    "ruff": ("", "", frozenset({"--output-format"})),
    "mypy": ("", "", frozenset({"--strict"})),
    "black": ("", "", frozenset({"--check", "--diff"})),
    "flake8": ("", "", frozenset()),
    "eslint": ("", "", frozenset({"--max-warnings"})),
    "prettier": ("", "", frozenset({"--check"})),
    "tsc": ("", "", frozenset({"--noEmit"})),
    "jest": ("", "", frozenset({"--ci"})),
    "vitest": ("", "", frozenset({"run"})),
}
_GIT: dict[str, _Spec] = {
    "status": ("sb", "", frozenset({"--short", "--branch", "--porcelain"})),
    "diff": ("wU", "U", frozenset({"--stat", "--name-only", "--name-status", "--cached", "--staged", "--no-color", "--shortstat"})),
    "log": ("n", "n", frozenset({"--oneline", "--stat", "--graph", "--decorate", "--no-color", "--name-only", "--all", "--max-count"})),
    "show": ("", "", frozenset({"--stat", "--name-only", "--no-color", "--oneline"})),
    "add": ("Au", "", frozenset({"--all", "--update"})),
    "commit": ("amq", "m", frozenset({"--message", "--quiet"})),
    "blame": ("w", "", frozenset()),
    "ls-files": ("", "", frozenset()),
    "rev-parse": ("", "", frozenset({"--show-toplevel", "--abbrev-ref", "--short", "--is-inside-work-tree"})),
}
_SUBCOMMANDS: dict[str, dict[str, _Spec]] = {
    "npm": {"test": _NONE, "t": _NONE, "ls": _NONE, "list": _NONE},
    "pnpm": {"test": _NONE, "ls": _NONE, "list": _NONE},
    "yarn": {"test": _NONE, "list": _NONE},
    "cargo": {c: ("q", "", frozenset({"--release", "--workspace", "--all-targets", "--quiet", "--all"})) for c in ("test", "build", "check", "clippy")},
    "go": {c: ("v", "", frozenset({"-race", "-short"})) for c in ("test", "build", "vet", "list")},
    "make": {c: _NONE for c in ("test", "lint", "build", "check", "fmt", "format")},
    "pip": {"list": _NONE, "freeze": _NONE, "show": _NONE},
}
_NPM_SCRIPTS = {"test", "lint", "build", "format", "fmt", "typecheck", "check"}
_FIND_FLAGS = {"-name", "-iname", "-type", "-maxdepth", "-mindepth", "-path", "-ipath", "-print", "-not"}
_FIND_VALUED = {"-name", "-iname", "-type", "-maxdepth", "-mindepth", "-path", "-ipath"}
_PY_MODULES = {"pytest", "ruff", "mypy"}
_SEPARATORS = re.compile(r"&&|;|\|")
_FORBIDDEN = re.compile(r"[$`<>&\n\\]|\|\|")


def _inside(path: str, cwd: str) -> bool:
    p = os.path.realpath(os.path.join(cwd, os.path.expanduser(path)))
    root = os.path.realpath(cwd)
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


def _arg_safe(tok: str) -> bool:
    """A plain relative path or word: no `$`, `~`, absolute path or `..` that could reach outside the project."""
    return not (tok.startswith(("/", "~", "..")) or ".." in tok.split("/") or "$" in tok)


def _flags_ok(tokens: list[str], spec: _Spec) -> bool:
    shorts, valued, longs = spec
    skip = False
    for tok in tokens:
        if skip:
            skip = False
            continue
        if tok.startswith("--"):
            if tok.split("=")[0] not in longs or not _arg_safe(tok.partition("=")[2]):
                return False
        elif tok.startswith("-") and len(tok) > 1:
            if tok[1:].isdigit() and "n" in shorts:
                continue
            body = tok[1:]
            if not all(ch in shorts for ch in body):
                return False
            if body[-1] in valued:
                skip = True
        elif not _arg_safe(tok):
            return False
    return True


def _find_ok(tokens: list[str]) -> bool:
    i = 0
    while i < len(tokens) and not tokens[i].startswith("-"):
        if not _arg_safe(tokens[i]):
            return False
        i += 1
    while i < len(tokens):
        tok = tokens[i]
        if tok not in _FIND_FLAGS:
            return False
        i += 2 if tok in _FIND_VALUED else 1
    return True


def _routine(segment: str) -> bool:
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return False
    if not tokens:
        return False
    prog, args = tokens[0], tokens[1:]
    if "/" in prog or "=" in prog:  # bare program names only: ./bin/ls and FOO=1 ls are not the real thing
        return False
    if prog == "find":
        return _find_ok(args)
    if prog in ("python", "python3"):
        if len(args) < 2 or args[0] != "-m" or args[1] not in _PY_MODULES:
            return False
        return _routine(shlex.join(args[1:]))
    if prog == "uv":
        if len(args) < 2 or args[0] != "run" or args[1] not in _PY_MODULES:
            return False
        return _routine(shlex.join(args[1:]))
    if prog in _SIMPLE:
        if prog == "ruff" and args[:1] != ["check"]:
            return False
        return _flags_ok(args[1:] if prog == "ruff" else args, _SIMPLE[prog])
    if prog == "git":
        if not args or args[0] not in _GIT_ALL:
            return args[:1] == ["stash"] and args[1:] == ["list"] or args in (["branch"], ["branch", "--show-current"], ["remote", "-v"])
        return _flags_ok(args[1:], _GIT[args[0]])
    subs = _SUBCOMMANDS.get(prog)
    if subs is None:
        return False
    if prog in ("npm", "pnpm", "yarn") and args[:1] == ["run"]:
        return len(args) == 2 and args[1] in _NPM_SCRIPTS
    if not args or args[0] not in subs:
        return False
    if prog == "make":  # extra words such as SHELL=sh would override the makefile
        return len(args) == 1
    return _flags_ok(args[1:], subs[args[0]])


_GIT_ALL = set(_GIT)


def routine_command(command: str) -> bool:
    cmd = re.sub(r"\s2>&1|\s[12]?>\s*/dev/null", "", command.strip())
    cmd = cmd.replace("&&", ";")
    if not cmd or _FORBIDDEN.search(cmd):
        return False
    return all(_routine(seg.strip()) for seg in _SEPARATORS.split(cmd))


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
