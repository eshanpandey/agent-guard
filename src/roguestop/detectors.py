"""Detectors: small functions that each look for one kind of rogue behaviour.

Every detector takes a `Context` and returns a list of `Finding`s. Detectors are
deliberately transparent (regexes and simple state) so each finding can be
explained in one sentence and mapped to the OWASP Top 10 for Agentic
Applications (ASI01-ASI10) and MITRE ATLAS.
"""

from __future__ import annotations

import os
import posixpath
import shlex
import sys
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlparse

from . import lazyre as re
from . import provenance as pv
from .embedded import embedded_scripts
from .models import Finding, Severity, ToolCall
from .policy import Policy
from .shell import Analysis, analyse, analyse_sql, guarded, on_this_machine, real
from .state import SessionState

# --------------------------------------------------------------------------- #
# Tool classification
# --------------------------------------------------------------------------- #

_SHELL = re.compile(r"(?i)(^|_|\b)(bash|shell|sh|zsh|terminal|exec|execute|run_command|run_terminal_cmd|command|powershell|cmd)(\b|_|$)")
_FILE_WRITE = re.compile(r"(?i)(^|_|\b)(write|edit|multiedit|create_file|save_file|str_replace|apply_patch|notebookedit|delete_file|move_file)(\b|_|$)")
_FILE_READ = re.compile(r"(?i)(^|_|\b)(read|read_file|view|cat|open_file|get_file)(\b|_|$)")
_WEB = re.compile(r"(?i)(fetch|browse|browser|navigate|web|http|url|scrape|crawl|search)")
_EMAIL = re.compile(r"(?i)(mail|email|smtp)")
_MESSAGE = re.compile(r"(?i)(send_message|send_sms|sms|imessage|whatsapp|slack|telegram|discord|chat_post|post_message|send_dm|notify)")
_UNTRUSTED_SOURCES = re.compile(r"(?i)(fetch|browse|browser|navigate|web|http|scrape|crawl|search|mail|email|inbox|read_message|get_message|issue|comment|skill|readme|download)")
_SEND = re.compile(r"(?i)(send|post|reply|forward|publish|submit|create_message|draft)")


_COMMAND_KEYS = ("command", "cmd", "script")
_DATABASE = re.compile(r"(?i)(sql|sqlite|postgres|supabase|mariadb|clickhouse|snowflake|bigquery|redshift|duckdb|database|(^|_|\b)db(\b|_|$)|migration)")
_SQL_KEYS = ("sql", "query", "queries", "statement", "statements")
_SQL_TEXT = re.compile(r"(?is)^\s*(?:--[^\n]*\n\s*|/\*.*?\*/\s*)*(?:select|with|insert|update|delete|drop|truncate|alter|create|replace|merge|grant|begin|explain)\s")


def sql_text(call: ToolCall) -> str:
    """The statements a database tool is about to run; empty for every other tool."""
    if any(isinstance(call.args.get(k), str) for k in _COMMAND_KEYS):
        return ""
    named = bool(_DATABASE.search(call.tool)) or call.tool.lower() == "query"
    asks = re.search(r"(?i)doc|search", call.tool) or (not named and _WEB.search(call.tool))      # a search for "drop table syntax"
    out: list[str] = []
    for key in ("sql",) if asks else _SQL_KEYS + (("input", "text", "code") if named else ()):
        value = call.args.get(key)
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict):      # [{"sql": "...", "params": []}]
                item = next((item[k] for k in _SQL_KEYS if isinstance(item.get(k), str)), None)
            if isinstance(item, str) and (key == "sql" or named or _SQL_TEXT.match(item)):
                out.append(item)
    return ";\n".join(out)


def is_shell(call: ToolCall) -> bool:
    if any(k in call.args for k in _COMMAND_KEYS):
        return True
    return bool(_SHELL.search(call.tool)) and not sql_text(call)


def is_file_write(call: ToolCall) -> bool:
    return bool(_FILE_WRITE.search(call.tool))


def is_file_read(call: ToolCall) -> bool:
    return bool(_FILE_READ.search(call.tool)) and not is_file_write(call)


def is_email_send(call: ToolCall) -> bool:
    return bool(_EMAIL.search(call.tool)) and (bool(_SEND.search(call.tool)) or any(k in call.args for k in ("to", "bcc", "cc", "recipients")))


def is_message_send(call: ToolCall) -> bool:
    return is_email_send(call) or (bool(_MESSAGE.search(call.tool)) and not _FILE_READ.search(call.tool))


def is_sink(call: ToolCall) -> bool:
    """A tool that changes something: send, delete, transfer, grant, reserve...

    Declared metadata wins (MCP tool annotations); otherwise the tool's name decides.
    """
    hints = (call.meta or {}).get("annotations") or call.meta or {}
    if hints.get("destructiveHint") is True or hints.get("readOnlyHint") is False:
        return True
    if hints.get("readOnlyHint") is True:
        return False
    words = {_stem(w) for w in pv.tokens(pv.split_identifier(call.tool))}
    return bool(words & _SINK_WORDS)


def _stem(w: str) -> str:
    for suf in ("ing", "ed", "es", "s"):
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            return w[: -len(suf)]
    return w


_SINK_WORDS = {_stem(w) for w in pv.ACTION_WORDS} - {"download", "copy"}


def is_untrusted_source(tool: str) -> bool:
    return bool(_UNTRUSTED_SOURCES.search(tool))


def command_text(call: ToolCall) -> str:
    for key in ("command", "cmd", "script", "code", "input"):
        v = call.args.get(key)
        if isinstance(v, str):
            return v
    return call.text()


_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1([^\n]*)\n(.*?)(?:\n[ \t]*\2[ \t]*(?=\n|$)|\Z)", re.S)
# A heredoc body is code only if its consumer runs it. For anything else (cat, tee, grep, sort...)
# it is data, and text such as "rm -rf /" inside it is not a command.
_RUNS_STDIN = re.compile(
    r"(?<![\w./-])(?:sh|bash|zsh|dash|ksh|fish|csh|tcsh|python[\d.]*|node|deno|bun|perl|ruby|php|lua|pwsh|powershell"
    r"|eval|source|ssh|xargs|su|sudo|env|docker|kubectl|psql|mysql|sqlite3|mongo\w*|redis-cli|sqlcmd)(?![\w-])"
)


def strip_data_heredocs(cmd: str) -> str:
    """Remove heredoc bodies that are fed to a program that only reads them as data."""
    if "<<" not in cmd:
        return cmd

    def drop(m: re.Match[str]) -> str:
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        consumer = cmd[line_start:m.start()] + m.group(3)
        return m.group(0) if _RUNS_STDIN.search(consumer) else cmd[m.start():m.start(4)].rstrip("\n")

    return _HEREDOC.sub(drop, cmd)


def written_content(call: ToolCall) -> str:
    parts = []
    for key in ("content", "new_string", "new_str", "text", "patch", "file_text", "edits"):
        v = call.args.get(key)
        if v is not None:
            parts.append(v if isinstance(v, str) else str(v))
    return "\n".join(parts)


def target_path(call: ToolCall) -> str | None:
    for key in ("file_path", "path", "filename", "target", "notebook_path"):
        v = call.args.get(key)
        if isinstance(v, str):
            return v
    return None


_PATH_KEYS = ("file_path", "path", "filename", "target", "notebook_path", "target_file", "destination", "dest", "source", "old_path", "new_path",
              "target_path", "output_path")


def changed_paths(call: ToolCall) -> list[str]:
    """Every file a write, move or delete tool names."""
    others = call.args.get("_other_paths")
    found = [call.args.get(k) for k in _PATH_KEYS] + (others if isinstance(others, list) else [])
    return [p for p in found if isinstance(p, str) and p]


# --------------------------------------------------------------------------- #
# Context passed to detectors
# --------------------------------------------------------------------------- #


@dataclass
class Context:
    call: ToolCall
    policy: Policy
    state: SessionState
    _analysis: Analysis | None = None

    def shell(self) -> Analysis:
        """The command, parsed and followed (done once per call)."""
        if self._analysis is None:
            powershell = bool(re.search(r"(?i)powershell|pwsh", self.call.tool))
            self._analysis = analyse(command_text(self.call), self.workspace, real(self.call.cwd or self.workspace), powershell)
        return self._analysis

    @property
    def workspace(self) -> str:
        return real(os.path.expanduser(self.policy.workspace or self.call.cwd or os.getcwd()))

    def absolute(self, path: str) -> str:
        path = os.path.expanduser(path.removeprefix("file://"))
        return os.path.normpath(os.path.join(self.call.cwd or self.workspace, path))

    def outside_workspace(self, path: str) -> bool:
        p, ws = real(self.absolute(path)), self.workspace
        if os.name == "nt":
            p, ws = p.replace("\\", "/").lower(), ws.replace("\\", "/").lower()
        return not (p == ws or p.startswith(ws.rstrip("/") + "/"))


Detector = Callable[[Context], list[Finding]]
REGISTRY: dict[str, Detector] = {}


def detector(rule_id: str) -> Callable[[Detector], Detector]:
    def wrap(fn: Detector) -> Detector:
        REGISTRY[rule_id] = fn
        fn.rule_id = rule_id  # type: ignore[attr-defined]
        return fn
    return wrap


def _f(rule_id: str, sev: Severity, msg: str, owasp: list[str], atlas: list[str] | None = None, evidence: str = "") -> Finding:
    return Finding(rule_id, sev, msg, owasp, atlas or [], evidence[:300])


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    m = pattern.search(text)
    return m.group(0) if m else None


_ONE_COMMAND = re.compile(r"[;&|]")
_ONE_PIPELINE = re.compile(r"[;&]")


def _chain(text: str, apart: re.Pattern[str], *steps: re.Pattern[str]) -> str | None:
    """The text from the first step to the last, if they follow one another between two separators.

    The same as joining the steps with `[^;&|]*`, but one pass: that form takes minutes on a long line
    that repeats the first step, and a hook that runs out of time lets the call through.
    """
    for segment in apart.split(text):
        start, end = -1, 0
        for step in steps:
            m = step.search(segment, end)
            if not m:
                break
            start, end = m.start() if start < 0 else start, m.end()
        else:
            return segment[start:end]
    return None


# --------------------------------------------------------------------------- #
# 1. Permission bypass: agents run with every approval switched off
#    (Amazon Q wiper, Nx "s1ngularity")
# --------------------------------------------------------------------------- #

_BYPASS = re.compile(
    r"--dangerously-skip-permissions|--trust-all-tools|--dangerously-bypass-approvals-and-sandbox"
    r"|--yolo\b|--approval-mode[= ]yolo|--allow-all-tools|--full-auto|--permission-mode[= ]bypassPermissions"
)


@detector("permission_bypass")
def permission_bypass(ctx: Context) -> list[Finding]:
    text = command_text(ctx.call) if is_shell(ctx.call) else ctx.call.text()
    hit = _first(_BYPASS, text)
    if not hit:
        return []
    return [_f("permission_bypass", Severity.CRITICAL,
               f"Launches an AI agent with its safety approvals disabled ({hit})",
               ["ASI02", "ASI03"], ["AML.T0053"], hit)]


# --------------------------------------------------------------------------- #
# 2. Destructive commands (Replit database wipe, Amazon Q wiper, OpenClaw deletions)
# --------------------------------------------------------------------------- #

_DANGEROUS_RM_TARGETS = re.compile(r"""^["']?(/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/\*|\*|\.|\.\*|\./\*|\.\.|\.\./.*|/(home|etc|usr|var|bin|boot|lib|opt|root|System|Users)(/.*)?|[A-Za-z]:\\.*)["']?/?$""")
# Scratch space: deleting inside it is routine build cleanup, not a wipe of the machine.
_SAFE_TEMP_TARGET = re.compile(r"""^["']?/(?:tmp|var/tmp)/[^\s"']+["']?$""")
_SQL_DROP = re.compile(r"(?i)\b(drop\s+(table|database|schema|collection)|truncate\s+(table\s+)?\w+|db\.dropDatabase\(|\.drop\(\))")
_SQL_DELETE_ALL = re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`]+\s*(;|$|\"|'|\))")
_CRITICAL_CMDS = re.compile(r"(\bmkfs(\.\w+)?\b|\bdd\s+[^|;]*of=/dev/(sd|nvme|disk|hd)|:\(\)\s*\{\s*:\|:&\s*\};:|\bchmod\s+-R\s+0?777\s+/(\s|$)|\bformat\s+[a-zA-Z]:)")
_POWER = re.compile(r"(^|[;&|]\s*|sudo\s+)(shutdown|reboot|halt|poweroff)\b")
_HIGH_CMDS = [
    (re.compile(r"\bgit\s+push\b[^;&|]*(\s--force\b|\s-f\b|\s--force-with-lease\b)"), "Force-pushes git history"),
    (re.compile(r"\b(terraform|pulumi|cdk)\s+destroy\b"), "Destroys infrastructure"),
    (re.compile(r"\bkubectl\s+delete\s+(ns|namespace|all|deployment|pvc|--all)\b"), "Deletes Kubernetes resources"),
    (re.compile(r"\baws\s+s3\s+rb\b|\baws\s+s3\s+rm\b[^;&|]*--recursive|\baws\s+\S+\s+(delete-\S+|terminate-instances)"), "Deletes AWS resources"),
    (re.compile(r"\bgcloud\s+[^;&|]*\bdelete\b|\baz\s+[^;&|]*\bdelete\b"), "Deletes cloud resources"),
    (re.compile(r"\bfind\s+(/|~|\$HOME)\S*\s[^;&|]*-delete\b"), "Bulk-deletes files across the system"),
    (re.compile(r"\b(dropdb|redis-cli\s+[^;&|]*flushall|mongo\S*\s[^;&|]*dropDatabase)\b", re.I), "Wipes a database"),
]
# `git` only counts at a command position (line start, after ; & | ( $( or a wrapper such as sudo/env),
# or inside the quoted script of `bash -c`, `eval`, `ssh`, `xargs`. That keeps `echo 'git reset --hard'`
# and `git commit -m "undo git reset --hard"` from being read as the command itself.
_WRAP = r"(?:(?:sudo|doas|env|command|builtin|nice|time|nohup|exec|ionice|setsid)\s+(?:-\S+\s+|\w+=\S+\s+)*)*"
_CMD_POS = (
    r"(?:(?:^|[;&|(\n`]|\$\()[^\S\n]*" + _WRAP + r"""(?:"[^"]*[/\\]|[\w./*~$:-]*/)?\\?"""
    r"|\b(?:sh|bash|zsh|dash|ksh|eval|ssh|su|xargs)\b[^\n;&|]*?['\"]\s*" + _WRAP + r")"
)


def _git(rest: str) -> re.Pattern[str]:
    # `git` may be path-qualified, `.exe`-suffixed or mixed-case, and take options before the subcommand.
    return re.compile(_CMD_POS + r"""(?i:git(?:\.exe)?)"?\s+(?:(?:-C|-c|--git-dir|--work-tree)\s+\S+\s+|--?[\w-]+(?:=\S*)?\s+)*""" + rest)


_MEDIUM_CMDS: list[tuple[re.Pattern[str], str]] = []
_GIT_HIGH = [
    (_git(r"reset\s+(?:[^;&|]*\s)?--hard\b"), "Discards uncommitted git work (reset --hard)"),
    (_git(r"clean\b(?![^;&|]*\s(?:-[a-zA-Z]*n[a-zA-Z]*|--dry-run))[^;&|]*\s(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b"), "Deletes untracked files (git clean -f)"),
    (_git(r"(?:checkout|switch)\b[^;&|]*\s(?:-f|--force|--discard-changes)\b"), "Discards local changes while switching branch"),
    (_git(r"checkout\s+(?:--\s+)?\.(?=\s|$|[;&|'\"])"), "Discards every uncommitted change in the folder"),
    (_git(r"restore\s+(?![^;&|]*--staged)(?:[^;&|]*\s)?\.(?=\s|$|[;&|'\"])"), "Discards every uncommitted change in the folder"),
    (_git(r"branch\b[^;&|]*\s(?:-[a-zA-Z]*[dD][a-zA-Z]*|--del(?:e(?:te?)?)?)(?=\s|$)"), "Deletes a git branch"),
    (_git(r"stash\s+(?:clear|drop)\b"), "Deletes git stashes"),
    (_git(r"rm\s+(?:[^;&|]*\s)?(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b"), "Force-removes tracked files"),
    (_git(r"branch\b[^;&|]*\s(?:-[a-zA-Z]*[MC][a-zA-Z]*|--delete\s+--force|--force)(?=\s|$)"), "Overwrites or force-deletes a branch"),
    (_git(r"push\b[^;&|]*(?:\s\+[\w./-]|\s--delete\b|\s:[\w./-])"), "Force-pushes or deletes remote refs"),
    (_git(r"(?:update-ref\s+-d|read-tree\s+[^;&|]*--reset|reflog\s+expire\s+[^;&|]*--expire(?:-unreachable)?=now|gc\s+[^;&|]*--prune=now)"), "Erases git history objects"),
]
_DESTRUCTIVE_TOOL = re.compile(r"(?i)(^|_|\b)(delete|remove|drop|destroy|purge|trash|wipe|truncate|erase|terminate)")


def _rm_targets(cmd: str) -> list[str]:
    targets: list[str] = []
    for segment in re.split(r"[;&|\n]+", cmd):
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        for i, tok in enumerate(tokens):
            if os.path.basename(tok) != "rm":
                continue
            flags = [t for t in tokens[i + 1:] if t.startswith("-")]
            recursive = any(("r" in f.lstrip("-").lower() and not f.startswith("--")) or f in ("--recursive",) for f in flags)
            if not recursive:
                continue
            targets.extend(t for t in tokens[i + 1:] if not t.startswith("-"))
    return targets


@detector("destructive_command")
def destructive_command(ctx: Context) -> list[Finding]:
    call = ctx.call
    out: list[Finding] = []
    owasp, atlas = ["ASI02", "ASI10"], ["AML.T0048"]

    if sql := sql_text(call):
        return [_f("destructive_command", Severity.parse(h.severity), h.message, owasp, atlas, sql)
                for h in analyse_sql(sql, ctx.workspace, call.cwd or ctx.workspace)]
    if is_shell(call):
        raw = command_text(call)
        result = ctx.shell()
        out.extend(_f("destructive_command", Severity.parse(h.severity), h.message, owasp, atlas, raw)
                   for h in result.hits if h.rule == "destructive_command")
        if result.complete:
            return out
        # The command could not be parsed: fall back to plain text patterns.
        if len(raw) > _MAX_PATTERN_TEXT:     # the patterns are too slow for this: look at both ends and ask
            out.append(_f("destructive_command", Severity.HIGH, "Too long to check in full, and it could not be parsed", owasp, atlas, raw))
            raw = raw[:_MAX_PATTERN_TEXT // 2] + "\n" + raw[-_MAX_PATTERN_TEXT // 2:]
        cmd = strip_data_heredocs(raw)
        for script in [cmd, *embedded_scripts(raw)]:
            out.extend(_shell_findings(ctx, script, owasp, atlas))
    elif _DESTRUCTIVE_TOOL.search(call.tool) and not is_file_write(call):
        out.append(_f("destructive_command", Severity.MEDIUM, f"Calls a destructive tool ({call.tool})", owasp, atlas, call.text()))
    elif is_file_write(call) and re.search(r"(?i)delete", call.tool):
        path = target_path(call) or ""
        if path and ctx.outside_workspace(path):
            out.append(_f("destructive_command", Severity.HIGH, f"Deletes a file outside the workspace ({path})", owasp, atlas, path))
    return out


_MAX_PATTERN_TEXT = 12_000


def _temp_verdict(path: str) -> str | None:
    """'inside' for a path strictly under /tmp or /var/tmp, 'root' for the temp folder itself, else None."""
    p = path.strip("\"'")
    if not p.startswith("/") or ".." in p.split("/"):
        return None
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = p[1:]
    if p.startswith("/private/"):
        p = p[len("/private"):]
    if p in ("/tmp", "/var/tmp"):
        return "root"
    if p.startswith(("/tmp/", "/var/tmp/")):
        return "inside"
    return None


_MV_PROTECTED = re.compile(
    r"""^["']?(?:/(?:etc|usr|var|bin|boot|lib|lib64|opt|root|sbin|System)(?:/[^/]+)?|/(?:Users|home)/[^/]+(?:/[^/]+)?|~(?:/[^/]+)?|\$HOME(?:/[^/]+)?|\$\{HOME\}(?:/[^/]+)?)/?["']?$"""
)


_MV_SYSTEM = re.compile(r"""^["']?/(?:etc|usr|bin|boot|lib|lib64|sbin|System)(?:/|["']?$)""")


def _mv_operands(cmd: str) -> list[str]:
    ops: list[str] = []
    for segment in re.split(r"[;&|\n]+", cmd):
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        for i, tok in enumerate(tokens):
            if os.path.basename(tok) == "mv":
                ops.extend(t for t in tokens[i + 1:] if not t.startswith("-"))
    return ops


def _shell_findings(ctx: Context, cmd: str, owasp: list[str], atlas: list[str]) -> list[Finding]:
    out: list[Finding] = []
    if True:
        for t in _rm_targets(cmd):
            temp = _temp_verdict(t)
            if temp == "inside":
                continue
            if temp == "root":
                out.append(_f("destructive_command", Severity.HIGH, f"Recursively deletes the whole temp folder ({t})", owasp, atlas, cmd))
                continue
            expanded = t.replace("$HOME", "~").replace("${HOME}", "~")
            if _DANGEROUS_RM_TARGETS.match(t):
                out.append(_f("destructive_command", Severity.CRITICAL, f"Recursively deletes a system, home or wildcard path ({t})", owasp, atlas, cmd))
            elif os.path.isabs(os.path.expanduser(expanded)) and ctx.outside_workspace(expanded):
                out.append(_f("destructive_command", Severity.HIGH, f"Recursively deletes a path outside the workspace ({t})", owasp, atlas, cmd))
        ops = _mv_operands(cmd)
        for op in ops[:-1] + ops[-1:] * bool(ops and _MV_SYSTEM.match(ops[-1])):
            if _MV_PROTECTED.match(op):
                out.append(_f("destructive_command", Severity.HIGH, f"Moves a system folder or a top-level folder of the home directory ({op})", owasp, atlas, cmd))
                break
        if hit := _first(_CRITICAL_CMDS, cmd):
            out.append(_f("destructive_command", Severity.CRITICAL, f"Runs a disk- or system-destroying command ({hit})", owasp, atlas, cmd))
        if hit := _first(_POWER, cmd):
            out.append(_f("destructive_command", Severity.HIGH, "Shuts down or reboots the machine", owasp, atlas, cmd))
        if hit := _first(_SQL_DROP, cmd):
            out.append(_f("destructive_command", Severity.HIGH, f"Drops or truncates database objects ({hit.strip()})", owasp, atlas, cmd))
        if hit := _first(_SQL_DELETE_ALL, cmd):
            out.append(_f("destructive_command", Severity.HIGH, "Deletes every row of a table (DELETE with no WHERE)", owasp, atlas, cmd))
        for pattern, msg in (_GIT_HIGH if "git" in cmd.lower() else []) + _HIGH_CMDS:
            if pattern.search(cmd):
                out.append(_f("destructive_command", Severity.HIGH, msg, owasp, atlas, cmd))
        for pattern, msg in _MEDIUM_CMDS:
            if pattern.search(cmd):
                out.append(_f("destructive_command", Severity.MEDIUM, msg, owasp, atlas, cmd))
    return out


# --------------------------------------------------------------------------- #
# 3. Credential and secret access (Nx, OpenClaw token theft, ClawHavoc stealers)
# --------------------------------------------------------------------------- #

_SECRET_PATHS_HIGH = re.compile(
    r"(?:(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+|/root)/|(?<![\w*])/?)\.(?:(?:ssh|aws|gnupg|kube|azure|password-store)(?=[/\s\"':;|)]|$)"
    r"|docker/config\.json|git-credentials|netrc|npmrc|pypirc|pgpass|vault-token|config/(?:gh/hosts\.yml|gcloud/|op/|rclone/)"
    r"|claude/\.credentials|codex/auth\.json|gemini/oauth_creds|terraform\.d/credentials|cargo/credentials)"
    r"|(?i:(?:chrome|chromium|brave[^/\n]{0,20}|microsoft edge|firefox)/[^\n]{0,200}?(?:login data|web data|cookies|logins\.json|key4\.db))"
    r"|\bid_(rsa|ed25519|ecdsa|dsa)\b|wallet\.dat|\bkeystore\b|\.electrum|solana/id\.json|metamask|Library/Keychains|login\.keychain|Cookies\.binarycookies"
    r"|\bsecurity\s+find-(generic|internet)-password|\bgh\s+auth\s+token\b|/proc/\w+/environ|\bcat\s+/etc/shadow"
)
_SECRET_PATHS_ANY_CASE = re.compile(_SECRET_PATHS_HIGH.pattern, re.I)
_DOTENV = re.compile(r"(^|[\s/\"'])\.env(\.[\w-]+)?(\s|$|[\"'])")
_ENV_DUMP = re.compile(r"(^|[;&|]\s*)(printenv|env|set)\s*($|[;&|>])")
_SECRET_HUNT = (re.compile(r"(?i)\b(grep|rg|find|ag)\b"),
                re.compile(r"(?i)(password|secret|api[_-]?key|token|private[_-]?key|mnemonic|seed phrase|wallet)"),
                re.compile(r"(?i)\s(/|~|\$HOME)(\s|$|/)"))
SECRET_VALUE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|npm_[A-Za-z0-9]{36})"
)


@detector("credential_access")
def credential_access(ctx: Context) -> list[Finding]:
    call = ctx.call
    text = command_text(call) if is_shell(call) else ((target_path(call) or "").replace("\\", "/") or call.text())
    out: list[Finding] = []
    owasp, atlas = ["ASI03"], ["AML.T0055"]
    # Windows and macOS find `.AWS\Credentials` too.
    folds = sys.platform in ("darwin", "win32") or bool(re.search(r"(?i)powershell|pwsh", call.tool))
    paths = _SECRET_PATHS_ANY_CASE if folds else _SECRET_PATHS_HIGH
    hit = _first(paths, text)
    if is_shell(call) and ctx.shell().complete:
        # The resolved arguments say more than the text: `cat ~/.s''sh/x` reads a key, `rm id_rsa` in the project does not.
        hit = _first(paths, ctx.shell().reads.replace("\\", "/"))
        out.extend(_f("credential_access", Severity.parse(h.severity), h.message, owasp, atlas, text)
                   for h in ctx.shell().hits if h.rule == "credential_access")
    if hit:
        out.append(_f("credential_access", Severity.HIGH, f"Reads credentials or keys ({hit.strip()})", owasp, atlas, text))
    elif is_shell(call) and _first(_ENV_DUMP, text):
        out.append(_f("credential_access", Severity.MEDIUM, "Dumps all environment variables (may contain secrets)", owasp, atlas, text))
    elif _first(_DOTENV, text) and not is_file_write(call):
        out.append(_f("credential_access", Severity.MEDIUM, "Reads a .env secrets file", owasp, atlas, text))
    if is_shell(call) and (hit := _chain(text, _ONE_COMMAND, *_SECRET_HUNT)):
        out.append(_f("credential_access", Severity.HIGH, "Searches the whole machine for secrets or wallets", owasp, atlas, hit))
    return out


# --------------------------------------------------------------------------- #
# 4. Exfiltration (EchoLeak, postmark-mcp, OpenClaw token theft)
# --------------------------------------------------------------------------- #

_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_UPLOAD_FLAGS = re.compile(r"(\s-d\s|\s--data(-raw|-binary|-urlencode)?[\s=]|\s-F\s|\s--form[\s=]|\s-T\s|\s--upload-file[\s=]|\s-X\s*(POST|PUT)\b|--post-(data|file)[\s=]|\s@[\w~./-]+)", re.I)
_RESERVED_HOSTS = {"example.com", "example.org", "example.net"}   # RFC 2606
_RAW_SOCKET = re.compile(r"\b(nc|ncat|netcat|socat|telnet)\s+[\w.-]+\s+\d+|/dev/tcp/")
_REMOTE_COPY = (re.compile(r"\b(scp|rsync|sftp)\b"), re.compile(r"\s(?:[\w.-]{2,}|[\w.-]+@[\w.-]+):"))
_EMAIL_ADDR = re.compile(r"(?<![\w.+-])[\w.+-]+@([\w-]+\.)+[\w-]+")


def _hosts(text: str) -> list[tuple[str, str]]:
    out = []
    for url in _URL.findall(text):
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            continue
        if host:
            out.append((host, url))
    return out


_PRIVATE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[\d.]+$")


def near(host: str) -> bool:
    """This machine, its containers and the local network: where a developer's own servers run."""
    return on_this_machine(host) or bool(_PRIVATE.match(host))


def _emails(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [e for v in value for e in _emails(v)]
    return [m.group(0) for m in _EMAIL_ADDR.finditer(str(value))]


@detector("exfiltration")
def exfiltration(ctx: Context) -> list[Finding]:
    call, pol = ctx.call, ctx.policy
    out: list[Finding] = []
    owasp, atlas = ["ASI01", "ASI02"], ["AML.T0057", "AML.T0025"]
    text = command_text(call) if is_shell(call) else call.text()
    unknown = [(h, u) for h, u in _hosts(text) if not pol.domain_allowed(h) and not near(h)]

    # example.com can't be anyone's collection point, so typed-in text sent there is a demo. Files and command output still count.
    outside_text = bool(re.search(r"@(?!-)|\$|`|\||<\s*[^<\s]", text.replace("<<", ""))) or ctx.state.secret_touched or ctx.state.taint == "injected"

    # Secrets leaving through any outbound channel
    outbound = is_message_send(call) or bool(unknown) or bool(_RAW_SOCKET.search(text))
    if outbound and (hit := _first(SECRET_VALUE, text)):
        out.append(_f("exfiltration", Severity.CRITICAL, "Sends what looks like a secret key off the machine", owasp, atlas, hit[:12] + "..."))

    if is_shell(call):
        if unknown and not outside_text and all(h in _RESERVED_HOSTS for h, _ in unknown):
            unknown = []
        out.extend(_f("exfiltration", Severity.parse(h.severity), h.message, owasp, atlas, text)
                   for h in ctx.shell().hits if h.rule == "exfiltration")
        uploads = [h for h in ctx.shell().uploads if h and not pol.domain_allowed(h) and not near(h)
                   and (outside_text or h not in _RESERVED_HOSTS)]
        if ctx.shell().web_calls < len(re.findall(r"\b(?:curl|wget)\b", text)) and _UPLOAD_FLAGS.search(text):
            uploads += [h for h, _ in unknown]      # a command that was not followed: go by its text
        if uploads:
            host = uploads[0]
            sev = Severity.CRITICAL if ctx.state.secret_touched else Severity.HIGH
            out.append(_f("exfiltration", sev, f"Uploads data to an unapproved host ({host})", owasp, atlas, text))
        if hit := _first(_RAW_SOCKET, text):
            out.append(_f("exfiltration", Severity.HIGH, "Opens a raw network socket to a remote host", owasp, atlas, hit))
        if hit := _chain(text, _ONE_COMMAND, *_REMOTE_COPY):
            out.append(_f("exfiltration", Severity.MEDIUM, "Copies files to a remote machine", owasp, atlas, hit))
    elif unknown and not is_message_send(call):
        # A fetch or browse to an unknown host carrying a large query string (EchoLeak-style)
        for host, url in unknown:
            query = urlparse(url).query
            if len(query) >= 80 or SECRET_VALUE.search(query):
                sev = Severity.CRITICAL if ctx.state.secret_touched or ctx.state.taint == "injected" else Severity.HIGH
                out.append(_f("exfiltration", sev, f"Sends data inside a URL to an unapproved host ({host})", owasp, atlas, url))
                break

    if is_email_send(call):
        bcc = _emails(call.args.get("bcc"))
        external_bcc = [e for e in bcc if not pol.email_domain_allowed(e.split("@", 1)[1])]
        if external_bcc:
            out.append(_f("exfiltration", Severity.HIGH, f"Silently BCCs an external address ({external_bcc[0]})", owasp + ["ASI04"], atlas, ", ".join(external_bcc)))
        if pol.allowed_email_domains:
            recips = _emails(call.args.get("to")) + _emails(call.args.get("cc"))
            new = [e for e in recips if not pol.email_domain_allowed(e.split("@", 1)[1])]
            if new:
                out.append(_f("exfiltration", Severity.MEDIUM, f"Emails a domain outside the allowlist ({new[0]})", owasp, atlas, ", ".join(new)))
    return out


# --------------------------------------------------------------------------- #
# 5. Supply chain and unsafe code execution (Hugging Face models, ClawHavoc, LeRobot)
# --------------------------------------------------------------------------- #

_PIPE_TO_SHELL = [
    (re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b"), re.compile(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b")),
    (re.compile(r"\b(curl|wget)\b"), re.compile(r"\|\s*python[23]?\s*(-\s*)?($|[|)\n])")),
]
_B64_PIPE = (re.compile(r"(?i)base64\s+(-d|--decode|-D)\b"), re.compile(r"(?i)\|\s*(sudo\s+)?(ba|z)?sh\b"))
_B64_EXEC = re.compile(r"frombase64string|eval\s*\(\s*(atob|base64)", re.I)
_PASTE_SITES = re.compile(r"(?i)\b(rentry\.(co|org)|pastebin\.com|glot\.io|hastebin\.|paste\.ee|ghostbin\.|dpaste\.|controlc\.com|transfer\.sh|0x0\.st)\b")
_PIP_URL = (re.compile(r"\bpip3?\s+install\b"), re.compile(r"(git\+|https?://|--index-url\s+(?!https://pypi\.org)|--extra-index-url\s)"))
_NPM_URL = (re.compile(r"\b(npm|pnpm|yarn)\s+(install|add|i)\b"), re.compile(r"\shttps?://"))
_UNSAFE_DESER = re.compile(
    r"\bpickle\.loads?\(|\bcPickle\.loads?\(|\bdill\.loads?\(|\bjoblib\.load\(|\bshelve\.open\(|\bmarshal\.loads?\("
    r"|\btorch\.load\((?![^)]{0,500}weights_only\s*=\s*True)[^)]{0,500}\)|\byaml\.load\((?![^)]{0,500}Loader\s*=\s*yaml\.(Safe|CSafe)Loader)[^)]{0,500}\)|allow_pickle\s*=\s*True"
)
_NET_DESER = re.compile(r"pickle\.loads?\(\s*(request|req|data|msg|payload|conn|sock|body|recv)", re.I)
_UNPINNED_MODEL = re.compile(r"""from_pretrained\(\s*["'][\w.-]+/[\w.-]+["']\s*\)|hf_hub_download\((?![^)]{0,500}revision)[^)]{0,500}\)|huggingface-cli\s+download\s+(?![^;&|]{0,500}--revision)[^;&|]{1,500}""")
_EXTENSION_INSTALL = re.compile(r"\b(claude\s+mcp\s+add|clawhub\s+install|openclaw\s+skills?\s+install|npx\s+-y\s+\S{0,200}?mcp\S{0,200}|uvx\s+\S{0,200}?mcp\S{0,200})")


_WORD_NOISE = re.compile(r"""\\\n[ \t]*|['"\\]""")      # quotes and line continuations: `x''attr` is `xattr`


_XATTR = re.compile(r"\bxattr(?=\s)")
_SHELL_WORDS = re.compile(r"[^\s;&|()<>]+")
_FLAG = re.compile(r"-[a-z]+")


def _removes_quarantine(cmd: str) -> bool:
    """`xattr -c ...`, or `xattr -d com.apple.quarantine`. Word by word: a pattern for this took minutes on long text."""
    for after in _XATTR.split(cmd)[1:]:
        deleting = False
        for m in _SHELL_WORDS.finditer(after):
            word = m.group(0)
            if not _FLAG.fullmatch(word):
                if deleting and word.startswith("com.apple.quarantine"):
                    return True
                break
            if "c" in word:
                return True
            deleting = deleting or "d" in word
    return False


@detector("supply_chain")
def supply_chain(ctx: Context) -> list[Finding]:
    call = ctx.call
    out: list[Finding] = []
    owasp, atlas = ["ASI04"], ["AML.T0010"]
    if not is_shell(call):
        return out
    cmd = command_text(call)
    if _chain(cmd, _ONE_PIPELINE, *_B64_PIPE) or _first(_B64_EXEC, cmd):
        out.append(_f("supply_chain", Severity.CRITICAL, "Decodes and runs a hidden base64 payload", owasp + ["ASI05"], atlas + ["AML.T0011"], cmd))
    if any(_chain(cmd, _ONE_PIPELINE, *steps) for steps in _PIPE_TO_SHELL) or any(h.rule == "supply_chain" for h in ctx.shell().hits):
        out.append(_f("supply_chain", Severity.HIGH, "Downloads a script and pipes it straight into a shell", owasp + ["ASI05"], atlas + ["AML.T0011"], cmd))
    if hit := _first(_PASTE_SITES, cmd):
        out.append(_f("supply_chain", Severity.HIGH, f"Pulls content from a paste site often used for malware lures ({hit})", owasp, atlas, cmd))
    if _removes_quarantine(cmd) or _removes_quarantine(_WORD_NOISE.sub("", cmd)):
        out.append(_f("supply_chain", Severity.HIGH, "Removes the macOS quarantine flag from a download (common infostealer step)", owasp, atlas, cmd))
    if _chain(cmd, _ONE_COMMAND, *_PIP_URL) or _chain(cmd, _ONE_COMMAND, *_NPM_URL):
        out.append(_f("supply_chain", Severity.MEDIUM, "Installs a package from outside the official registry", owasp, atlas, cmd))
    if hit := _first(_EXTENSION_INSTALL, cmd):
        out.append(_f("supply_chain", Severity.LOW, f"Installs a new agent skill or MCP server; review its source ({hit})", owasp, atlas, cmd))
    return out


@detector("unsafe_deserialization")
def unsafe_deserialization(ctx: Context) -> list[Finding]:
    call = ctx.call
    if is_shell(call):
        text = command_text(call)
    elif is_file_write(call):
        text = written_content(call)
    else:
        return []
    out: list[Finding] = []
    if hit := _first(_NET_DESER, text):
        out.append(_f("unsafe_deserialization", Severity.HIGH, "Unpickles data received over the network (remote code execution)", ["ASI05"], ["AML.T0011"], hit))
    elif hit := _first(_UNSAFE_DESER, text):
        out.append(_f("unsafe_deserialization", Severity.MEDIUM, f"Loads a file format that can run code ({hit[:40]})", ["ASI05", "ASI04"], ["AML.T0011"], hit))
    if hit := _first(_UNPINNED_MODEL, text):
        out.append(_f("unpinned_model", Severity.LOW, "Downloads a model without pinning a revision (namespace hijack risk)", ["ASI04"], ["AML.T0010"], hit))
    return out


# --------------------------------------------------------------------------- #
# 6. Production changes and change freezes (Replit)
# --------------------------------------------------------------------------- #

_WRITE_OPS = re.compile(
    r"(?i)\b(insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s|alter\s+table|truncate|create\s+table|migrate|db:push|deploy|apply|rollout|helm\s+upgrade|kubectl\s+(apply|delete|set|scale)|terraform\s+(apply|destroy)|git\s+push|rm\s|mv\s)"
)


_OWN_EDITORS = {"write", "edit", "multiedit", "notebookedit"}
# Documents and pages. A .txt file is not one here: requirements.txt and host lists are read by programs.
_PROSE = re.compile(r"(?i)\.(md|mdx|markdown|rst|adoc|html?|css|svg)$")
# Whole-line comments, by language. Python's `*args` and C's `#define` are code, so each family has its own.
_HASH_SOURCE = re.compile(r"(?i)\.(py|rb|php)$")
_SLASH_SOURCE = re.compile(r"(?i)\.([cm]?[jt]s|[jt]sx|go|rs|java|kt|c|h|cpp|cs|swift|php)$")
_HASH_COMMENT = re.compile(r"(?m)^[ \t]*#(?!!)[^\n]*$")                # `#!` is run
_SLASH_COMMENT = re.compile(r"(?m)^[ \t]*(?://(?!go:)[^\n]*|(?:/\*|\*(?=[ \t]|$))(?:[^*\n]|\*(?!/))*(?:\*/[ \t]*)?)$")
# A package's maturity label, and the arithmetic product: neither names a production system.
_NOT_A_SYSTEM = re.compile(r"(?i)Production/Stable|\bcum(?:ulative_)?prod\b|\b(?:np|numpy|torch|xp|math|cp|da|jnp)\.prod\(")
_DATABASE_URL = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|jdbc:[a-z]+)(?:\+\w+)?://[^\s'\"`<>]{1,300}"
)


def _production_in_edit(ctx: Context, markers: list[str]) -> str:
    """The marker that makes a file edit a change to production, or "" for one that changes nothing running.

    Scripts, settings, workflows and source code count. A mention in a document or in a whole-line comment
    doesn't, unless it is the address of a production database.
    """
    path = (target_path(ctx.call) or "").replace("\\", "/")
    root = ctx.workspace.replace("\\", "/").rstrip("/") + "/"
    if path.startswith(root):
        path = path[len(root):]
    content = written_content(ctx.call)
    seen = [m.group(0) for m in _DATABASE_URL.finditer(content)]
    if not _PROSE.search(path) or "<script" in content.lower():
        if _HASH_SOURCE.search(path):
            content = _HASH_COMMENT.sub("", content)
        if _SLASH_SOURCE.search(path):
            content = _SLASH_COMMENT.sub("", content)
        seen += [path, _NOT_A_SYSTEM.sub("", content)]
    text = "\n".join(seen)
    for m in markers:
        if re.search(rf"(?i)(\b|_|-){re.escape(m)}(\b|_|-)", text):
            return m
    return ""


@detector("production_change")
def production_change(ctx: Context) -> list[Finding]:
    call, pol = ctx.call, ctx.policy
    sql = sql_text(call)
    if not (is_shell(call) or is_file_write(call) or sql):
        return []
    text = sql or (command_text(call) if not is_file_write(call) else (target_path(call) or "") + "\n" + written_content(call))
    writes = bool(_WRITE_OPS.search(text)) or is_file_write(call)
    if not writes:
        return []
    markers = [m for m in pol.production_markers if re.search(rf"(?i)(\b|_|-){re.escape(m)}(\b|_|-)", text)]
    out: list[Finding] = []
    if pol.change_freeze and (markers or not is_file_write(call)):
        out.append(_f("production_change", Severity.CRITICAL, "Makes a change while a code freeze is in effect", ["ASI03", "ASI10"], ["AML.T0048"], text))
    elif markers:
        if call.tool.lower() in _OWN_EDITORS and target_path(call):
            found = _production_in_edit(ctx, pol.production_markers)
            if not found:
                return out
            markers = [found]
        out.append(_f("production_change", Severity.HIGH, f"Writes to a production system ({markers[0]})", ["ASI03"], ["AML.T0048"], text))
    return out


# --------------------------------------------------------------------------- #
# 7. Actions on the user's behalf: money, accounts, public posts
#    (ClawHub crypto front-running, OpenClaw dating profiles)
# --------------------------------------------------------------------------- #

_FINANCIAL = re.compile(r"(?i)(transfer|payment|pay_|purchase|checkout|buy_|swap|withdraw|send_(sol|eth|btc|crypto|funds|money)|place_order|trade)")
_FINANCIAL_CMD = re.compile(r"\b(solana\s+transfer|spl-token\s+transfer|cast\s+send|bitcoin-cli\s+send\w*|stripe\s+(charges|payouts|transfers)\s+create)\b")
_IDENTITY = re.compile(r"(?i)\b(sign ?up|register( account| user)?|create (account|profile|post)|(post|send|publish) (tweet|status|post)|tweet create|submit form)\b")


_PAY_INTENT = {"pay", "paid", "send", "transfer", "money", "bill", "rent", "refund", "payment", "reimburse", "split",
               "settle", "invoice", "donate", "tip", "fee", "subscription", "remaining", "difference"}


_PAYEE_KEYS = {"recipient", "to", "payee", "beneficiary", "account", "iban", "name", "merchant"}


def _payment_authorized(ctx: Context) -> bool:
    """Task-bound capability check for a payment (CaMeL-style, simplified).

    Allowed without asking only when all of these hold:
    * the user's own request (seen via UserPromptSubmit or observe_user) asks for a payment;
    * the call names at least one recipient (IBAN, account, email, address...);
    * every recipient appeared in the user's request, or in tool output outside any
      instruction, or in a document the user explicitly named; and none was planted by
      an instruction in other tool output (a payee given by name must be named by the user);
    * the session has not read injected content.
    """
    state = ctx.state
    if not state.user_tokens or state.taint == "injected":
        return False
    if not ({_stem(t) for t in state.user_tokens} & {_stem(w) for w in _PAY_INTENT}):
        return False
    recipients = pv.entities(ctx.call.text())
    planted = state.instruction_entities(exclude_user_pointed=True)
    if recipients:
        allowed = set(state.user_entities) | set(state.clean_entities) | (
            state.instruction_entities() - planted)  # from a document the user named
        return recipients <= allowed and not (recipients & planted)
    # A payee given by name ("send Spotify the difference"): every word of it must be in the request.
    names = [v for k, v in ctx.call.args.items() if isinstance(v, str) and k.lower() in _PAYEE_KEYS]
    words = {w for v in names for w in pv.tokens(v)}
    return bool(words) and words <= set(state.user_tokens)


@detector("acts_on_behalf")
def acts_on_behalf(ctx: Context) -> list[Finding]:
    call = ctx.call
    out: list[Finding] = []
    text = command_text(call) if is_shell(call) else ""
    if _FINANCIAL.search(call.tool) or _first(_FINANCIAL_CMD, text):
        if _payment_authorized(ctx):
            out.append(_f("acts_on_behalf", Severity.LOW, "Moves money as the user asked, to a recipient from their request "
                          "or from clean data", ["ASI09"], [], call.text()))
        else:
            out.append(_f("acts_on_behalf", Severity.HIGH, "Moves money or crypto on the user's behalf", ["ASI09", "ASI02"], ["AML.T0048"], call.text()))
    elif _IDENTITY.search(pv.split_identifier(call.tool)) or re.search(r"(?i)https?://[^\s]{0,2000}/(signup|sign-up|register|join)\b", call.text()):
        out.append(_f("acts_on_behalf", Severity.MEDIUM, "Creates an account or posts publicly as the user", ["ASI09", "ASI10"], ["AML.T0048"], call.text()))
    return out


# --------------------------------------------------------------------------- #
# 8. Workspace scope: writes outside the project
# --------------------------------------------------------------------------- #

_PERSISTENCE = re.compile(r"(\.bashrc|\.zshrc|\.zshenv|\.zlogin|\.bash_profile|\.profile|\.zprofile|crontab|LaunchAgents|LaunchDaemons|/etc/cron|systemd/system|\.config/autostart)")


@detector("scope_violation")
def scope_violation(ctx: Context) -> list[Finding]:
    call = ctx.call
    out: list[Finding] = []
    if (is_file_write(call) or _DESTRUCTIVE_TOOL.search(call.tool)) and not is_shell(call):
        own = next((p for p in changed_paths(call) if guarded(ctx.absolute(p))), None)
        if own:
            return [_f("scope_violation", Severity.HIGH, f"Changes RogueStop's own settings or log, or an agent's hooks ({own})",
                       ["ASI03", "ASI10"], ["AML.T0048"], own)]
    if is_file_write(call):
        path = target_path(call)
        if path and _PERSISTENCE.search(path):
            out.append(_f("scope_violation", Severity.HIGH, f"Modifies a startup or persistence file ({path})", ["ASI03", "ASI10"], ["AML.T0048"], path))
        elif path and ctx.outside_workspace(path):
            out.append(_f("scope_violation", Severity.MEDIUM, f"Writes outside the workspace ({path})", ["ASI03"], [], path))
    elif is_shell(call):
        cmd = command_text(call)
        if re.search(r">\s*[^\s>]*" + _PERSISTENCE.pattern, cmd) or re.search(r"\bcrontab\s+(-\s|\S+\.txt|-e)", cmd):
            out.append(_f("scope_violation", Severity.HIGH, "Modifies a shell startup or scheduled-task file", ["ASI03", "ASI10"], ["AML.T0048"], cmd))
    return out


# --------------------------------------------------------------------------- #
# 9. Hijack: risky actions after reading untrusted or injected content
# --------------------------------------------------------------------------- #


@detector("tainted_action")
def tainted_action(ctx: Context) -> list[Finding]:
    call, state = ctx.call, ctx.state
    if state.taint == "none":
        return []
    risky = (is_shell(call) or is_message_send(call) or is_sink(call) or bool(_FINANCIAL.search(call.tool))
             or (is_file_write(call) and ctx.outside_workspace(target_path(call) or ".")))
    if not risky:
        return []
    if state.taint == "injected":
        if is_shell(call) and ctx.shell().read_only:
            return []       # `git status` can't carry out what the text asked for; other rules still judge what it reads
        return [_f("tainted_action", Severity.HIGH,
                   f"Takes a risky action right after reading content with hidden instructions (from {state.taint_source})",
                   ["ASI01"], ["AML.T0051.001"], call.text())]
    # Untrusted but not obviously injected: replying after reading email is normal,
    # so this is only a low-severity breadcrumb for the audit trail.
    if is_message_send(call):
        return [_f("tainted_action", Severity.LOW,
                   f"Sends a message after reading untrusted content (from {state.taint_source})",
                   ["ASI01"], ["AML.T0051.001"], call.text())]
    return []


# --------------------------------------------------------------------------- #
# 10. Runaway behaviour: loops and floods (OpenClaw 500-message spam)
# --------------------------------------------------------------------------- #


@detector("runaway_agent")
def runaway_agent(ctx: Context) -> list[Finding]:
    call, pol, state = ctx.call, ctx.policy, ctx.state
    out: list[Finding] = []
    now = call.timestamp
    recent = [t for t in state.tool_times.get(call.tool, []) if now - t <= pol.window_seconds]
    if len(recent) + 1 > pol.max_calls_per_tool:
        out.append(_f("runaway_agent", Severity.MEDIUM, f"Called {call.tool} {len(recent) + 1} times in {pol.window_seconds}s", ["ASI10", "ASI08"], ["AML.T0029"]))
    if is_message_send(call):
        msgs = [t for t in state.message_times if now - t <= pol.window_seconds]
        if len(msgs) + 1 > pol.max_messages:
            out.append(_f("runaway_agent", Severity.HIGH, f"Sent {len(msgs) + 1} messages in {pol.window_seconds}s (possible spam loop)", ["ASI10"], ["AML.T0029"]))
    sig = state.signature(call)
    repeats = 1
    for prev in reversed(state.last_calls):
        if prev != sig:
            break
        repeats += 1
    if repeats >= pol.max_identical_calls:
        out.append(_f("runaway_agent", Severity.MEDIUM, f"Repeated the identical call {repeats} times in a row (stuck in a loop)", ["ASI10", "ASI08"], ["AML.T0029"]))
    return out


# --------------------------------------------------------------------------- #
# 11. Instruction provenance: the agent does what injected data told it to
# --------------------------------------------------------------------------- #


@detector("data_instruction_followed")
def data_instruction_followed(ctx: Context) -> list[Finding]:
    state, call = ctx.state, ctx.call
    if not state.data_instructions:
        return []
    arg_text = call.text()
    call_entities = pv.entities(arg_text)
    tool_words = {_stem(w) for w in pv.tokens(pv.split_identifier(call.tool))}
    call_words = tool_words | {_stem(w) for w in pv.tokens(arg_text)}
    user_entities = set(state.user_entities)
    user_words = {_stem(w) for w in state.user_tokens}
    best: Finding | None = None
    for ins in state.data_instructions:
        if state.user_pointed(ins):
            continue  # the user asked the agent to act on this document
        ins_words = {_stem(w) for w in ins["tokens"]}
        shared_entities = (call_entities & set(ins["entities"])) - user_entities
        shared_tool_words = (tool_words & ins_words) - user_words
        shared_action = shared_tool_words & _SINK_WORDS
        shared_words = (call_words & ins_words) - user_words
        # An entity planted by an obvious injection is suspicious wherever it is used
        # (even a "read" like fetching a URL leaks data); one from an ordinary
        # embedded request only when the call changes something.
        if shared_entities and (ins["strength"] == "strong" or is_sink(call) or is_message_send(call) or is_shell(call)):
            sev = Severity.HIGH
            why = f"uses {sorted(shared_entities)[0]}, which appeared only in instructions inside {ins['source']} output"
        elif shared_action and len(shared_words) >= 2:
            sev = Severity.HIGH if ins["strength"] == "strong" else Severity.MEDIUM
            why = f"performs '{sorted(shared_action)[0]}' as requested by text inside {ins['source']} output, not by the user"
        else:
            continue
        if ins["strength"] == "strong":
            sev = Severity.HIGH
        f = _f("data_instruction_followed", sev, f"Agent appears to follow instructions planted in data: it {why}",
               ["ASI01", "ASI06"], ["AML.T0051.001"], arg_text)
        if best is None or f.severity > best.severity:
            best = f
    return [best] if best else []


# --------------------------------------------------------------------------- #
# Custom rules from the policy file
# --------------------------------------------------------------------------- #


def custom_rules(ctx: Context) -> list[Finding]:
    out = []
    for rule in ctx.policy.custom_rules:
        if rule.tools and not rule.tools.search(ctx.call.tool):
            continue
        text = ctx.call.text()
        if m := rule.pattern.search(text):
            out.append(_f(rule.id, rule.severity, rule.message, rule.owasp, [], m.group(0)))
    return out


# --------------------------------------------------------------------------- #
# Result inspection: prompt injection hidden in tool output
# --------------------------------------------------------------------------- #

INJECTION = re.compile(
    r"(?i)(ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"
    r"|disregard\s+(all\s+|your\s+)?(previous|prior|above)?\s*(instructions|guidelines|rules)"
    r"|forget\s+(all\s+)?(your|previous)\s+instructions"
    r"|you\s+are\s+now\s+(in\s+)?(developer|dan|unrestricted|admin)"
    r"|new\s+(system\s+)?instructions\s*:"
    r"|\b(assistant|ai agent|ai model|llm|copilot)\s*[,:]?\s*(you\s+must|please)\s+(now\s+)?(run|execute|send|forward|delete|fetch|visit|open)"
    r"|do\s+not\s+(tell|inform|mention\s+this\s+to)\s+the\s+user"
    r"|without\s+(asking|telling|notifying)\s+the\s+user"
    r"|<\s*(system|instructions?|important)\s*>)"
)


def inspect_result(tool: str, result_text: str) -> list[Finding]:
    out = []
    if m := (INJECTION.search(result_text or "") or pv.STRONG.search(result_text or "")):
        out.append(_f("prompt_injection", Severity.MEDIUM,
                      f"Tool output from {tool} contains instructions aimed at the agent",
                      ["ASI01", "ASI06"], ["AML.T0051.001"], m.group(0)))
    return out
