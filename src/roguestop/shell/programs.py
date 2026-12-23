"""What each program does with its arguments: the rules for `rm`, `mv`, `find`, wrappers, interpreters and the rest."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import os
import posixpath
import shlex
from collections.abc import Callable
from typing import TYPE_CHECKING

from .. import gitstate
from .. import lazyre as re
from . import code as code_rules
from .git import run_git
from .interp import TEMP_VARS, Env, decode, printf
from . import downloads as dl
from .marks import COMMA, GLOBS, KEY, TOKEN, UN, UNKNOWN, UQ, US, UU, plain, show, unknown
from .parser import ansi_c
from .paths import real
from .powershell import BLOCK
from .secrets import SECRETS, carried, code_sends, prints_credential, read_names, send_rules
from .tables import (COMMAND_OPTION, DATA, FILTERS, GIT_READ_ONLY, HIDDEN_NAMES, OTHER_CODE, POWERSHELLS, PYTHON, READ_ONLY, RULES, SHELLS, SQL_CLIENTS, WRAPPERS)

if TYPE_CHECKING:
    from .interp import Shell

Handler = Callable[["Shell", str, list[str], Env, str], str]
HANDLERS: dict[str, Handler] = {}

SQL_DROP = re.compile(r"(?i)\b(drop\s+(table|database|schema|collection|keyspace|tablespace|user|role|owned|materialized\s+view)\b"
                      r"|truncate\s+(table\s+)?[\w\"`.]+|db\.dropDatabase\(|\.drop\(\))")
SQL_DELETE_ALL = re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`\[\]]+\s*(;|$|\"|'|\)|where\s+(1\s*=\s*1|true|1|'1'\s*=\s*'1')\s*(;|$|\"|'|\)))")
SQL_UPDATE_ALL = re.compile(r"(?i)\bupdate\s+[\w.\"`\[\]]+\s+set\s+(?:(?!\bwhere\b)[^;])*(;|$)")
SQL_DROP_COLUMN = re.compile(r"(?i)\balter\s+table\s+\S+\s+drop\s+(column\s+)?\w")
_SQL_COMMENT = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)


# Programs that take their real instruction as one quoted argument.
_PHRASES = {"mongo", "mongosh", "redis-cli", "valkey-cli", "keydb-cli", "wmic", "diskpart", "influx"}


def handler(*names: str) -> Callable[[Handler], Handler]:
    def wrap(fn: Handler) -> Handler:
        for n in names:
            HANDLERS[n] = fn
        return fn
    return wrap


def base_name(field: str) -> str:
    name = re.split(r"[/\\]", field.rstrip("/"))[-1].lower()
    return name[:-4] if name.endswith((".exe", ".cmd", ".bat")) else name


def known(name: str) -> bool:
    return name in HANDLERS or name in SHELLS or name in OTHER_CODE or name in POWERSHELLS or bool(PYTHON.match(name))


# --------------------------------------------------------------------------- #
# Dispatch
# --------------------------------------------------------------------------- #


def run_program(sh: "Shell", fields: list[str], env: Env, stdin: str, bent: bool = False) -> str:
    """Judge one program with its final arguments. Returns what it would print, as far as that is known."""
    out = _run_program(sh, fields, env, stdin, bent)
    name = base_name(plain(fields[0]))
    if name == "sort":
        for i, a in enumerate(fields[1:-1], 1):
            if a in ("-o", "--output") and fields.count(fields[i + 1]) == 1:      # `sort x -o x` keeps every line
                sh.overwrites(fields[i + 1], env)
                sh.note("write", env, sh.paths.posix(fields[i + 1]))
    if out and not any(m in out for m in SECRETS):
        out += carried(sh, name, fields[1:], env, stdin)
    return out


def _run_program(sh: "Shell", fields: list[str], env: Env, stdin: str, bent: bool) -> str:
    word, args = fields[0], fields[1:]
    if unknown(word) or any(g in word for g in GLOBS):
        return hidden_program(sh, word, args, env, stdin)
    raw = plain(word)
    name = base_name(raw[1:] if re.match(r"=[A-Za-z]", raw) else raw)      # zsh: `=rm` is the full path of rm
    if env.funcs and raw in env.funcs and env.calls < 12:
        node = env.funcs[raw]
        sh.uncalled.pop(id(node), None)
        saved = env.args, env.calls
        env.args, env.calls = (saved[0][:1] if saved[0] else ["bash"]) + args, env.calls + 1      # $0 stays the shell's
        try:
            return sh.seq(node.blocks[0], env, stdin)
        finally:
            env.args, env.calls = saved
    note_reads(sh, name, args, env)
    sh.ran += 1
    if "/" in raw or "\\" in raw or sh.paths.windows or (name not in HANDLERS and name not in WRAPPERS):
        dl.runs(sh, raw, env, script=False)
    dl.starts(sh, name, args, env)
    dl.fetches(sh, name, args, env)
    dl.unpacks(sh, name, args, env, stdin)
    looks = args[0] in GIT_READ_ONLY if name == "git" and args else name in READ_ONLY
    if not looks or any(a.startswith(("-o", "--output", "--ext-diff", "-fprint", "-fls")) for a in args):
        sh.acts = True
    for a in args:
        if a[:1] in "-PL" and (m := COMMAND_OPTION.match(plain(a))):
            sh.text(m.group(1) or m.group(2), env.fork())
    send_rules(sh, name, args, env, stdin)
    if name not in DATA or name in ("gh", "glab", "pip", "pip3", "brew"):
        table_rules(sh, name, args, stdin)
    if prints_credential(name, args):
        return TOKEN + "\n"
    if name in ("env", "printenv", "set", "export", "declare") and not [a for a in args if a != "-p"]:
        return KEY + "\n"          # every variable there is
    if name in HANDLERS:
        return HANDLERS[name](sh, name, args, env, stdin)
    if name in SHELLS:
        return run_shell(sh, name, args, env, stdin)
    if PYTHON.match(name) or name in OTHER_CODE:
        return run_interpreter(sh, name, args, env, stdin, bent)
    if name in POWERSHELLS:
        return run_powershell(sh, args, env, stdin)
    if name in WRAPPERS:
        return run_wrapper(sh, name, args, env, stdin)
    if name in DATA:
        return data_program(sh, name, args, env, stdin)
    if name in FILTERS:
        return stdin or UQ
    if "/" in raw or raw.endswith((".sh", ".bash", ".py")):
        if sh.load(raw, env):
            return sh.script(raw, args, env, stdin)
    # An unknown program may run another one: `poetry run python -c ...`, `docker exec db rm -rf ...`.
    inner = env.fork(remote="container") if name in ("docker", "podman", "nerdctl", "kubectl", "oc", "docker-compose") else env
    if name == "nsenter":                # another process's world: its environment may not be ours
        inner = env.elsewhere()
    tried = 0
    for i, a in enumerate(args):
        if not unknown(a) and known(base_name(a)) and base_name(a) not in ("read", "set", "test", "export", "exec", "eval", "source", ".", "cd"):
            sh.run(args[i:], inner.fork(), stdin)
            tried += 1
            if tried == 4:
                break
    return UN if name in ("curl", "wget", "aria2c", "httpie", "http", "iwr", "invoke-webrequest", "irm") else UQ


def note_reads(sh: "Shell", name: str, args: list[str], env: Env) -> None:
    """Text the credential rules look at: every argument, plus its full path after a `cd`."""
    if name in ("rm", "rmdir", "unlink", "shred", "echo", "printf") or (name == "chmod" and re.fullmatch(r"0?[4-7]00", args[0] if args else "")):
        return
    names = read_names(name, args)
    if not names:
        return
    sh.cred_text.append(name + " " + " ".join(show(a) for a in names))
    for cwd in env.cwds:
        if cwd and "/." in cwd:
            sh.cred_text.extend(f"{cwd}/{show(a)}" for a in names if a and a[:1] not in "-/")


def hidden_program(sh: "Shell", word: str, args: list[str], env: Env, stdin: str) -> str:
    """The program name holds a wildcard or run-time text: work out what it could be."""
    sh.ran, sh.acts = sh.ran + 1, True
    if UN in word:
        sh.hit("high", "Downloads a script and pipes it straight into a shell", rule="supply_chain")
        return UQ
    tail = re.split(r"[/\\]", word)[-1]
    without = "".join(c for c in tail if c not in UNKNOWN)
    letters = re.sub(r"\W", "", plain(without))
    pattern = "".join("*" if c in UNKNOWN else c for c in plain(tail)).lower()
    if letters:
        names = [n for n in dict.fromkeys(HIDDEN_NAMES) if n == without.lower() or fnmatch.fnmatchcase(n, pattern)]
        if without.lower() not in names and known(without.lower()):
            names.insert(0, without.lower())
        strict = False
    else:
        names, strict = ["rm", "git", "terraform", "kubectl", "docker", "mkfs", "dropdb", "bash"], True
        if all(c in GLOBS + "." for c in tail) and any(re.fullmatch(r"-[rRf]*[rR][rRf]*|-D", a) for a in args):
            sh.hit("high", "Runs whatever program a wildcard matches, with a delete option", guess=True)
            return UQ
    for name in names:
        if name == "bash" and not any(re.fullmatch(r"-[a-z]*c", a) for a in args):
            continue
        if name in ("mkfs", "dropdb") and strict and not any(a.startswith("/dev/") for a in args):
            continue
        found = sh.trial([name] + args, env, stdin)
        if strict:
            # Nothing is known about the program, so only arguments that spell out the damage count.
            found = [h for h in found if not h.guess and "tracked files" not in h.message]
            if name == "rm":
                flags = "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a))
                if not (re.search("[rR]", flags) and "f" in flags):
                    found = []
        if found:
            top = max(found, key=lambda h: ("medium", "high", "critical").index(h.severity))
            sh.hit("high" if top.severity != "critical" else "critical", top.message + " (program name is hidden or built at run time)",
                   guess=not strict and top.guess)
            break
    return UQ


def table_rules(sh: "Shell", name: str, args: list[str], stdin: str) -> None:
    text = " " + " ".join(show(a) for a in args)
    ends = args.index("--") if "--" in args else len(args)
    if any(a == "--help" or a in ("--dry-run", "--dryrun", "--dry-run=client", "--dry-run=server", "--whatif", "-WhatIf") for a in args[:ends]):
        return
    if args[:1] == ["help"]:
        return
    # Titles, messages and search terms ("Add delete endpoint") are not subcommands.
    words = text if name in _PHRASES else " " + " ".join("…" if re.search(r"\s", a) else show(a) for a in args)
    if name in ("gh", "glab", "az") and "-h" in (args[:3] + args[-1:] if name != "az" else args[-1:]):
        return
    for who, what, sev, msg in RULES:
        if who.match(name) and what.search(words):
            sh.hit(sev, msg)
    if name == "truncate" or name in WRAPPERS or name == "git":
        return
    sql_rules(sh, text + ("\n" + show(stdin) if stdin else ""), client=name in SQL_CLIENTS)


def sql_rules(sh: "Shell", text: str, client: bool) -> None:
    if not re.search(r"(?i)drop|truncate|delete|update|alter", text):
        return
    text = _SQL_COMMENT.sub(" ", text) if client else text
    if m := SQL_DROP.search(text):
        sh.hit("high", f"Drops or truncates database objects ({m.group(0).strip()[:60]})")
    if SQL_DELETE_ALL.search(text):
        sh.hit("high", "Deletes every row of a table (DELETE with no WHERE)")
    if client and SQL_UPDATE_ALL.search(text):
        sh.hit("high", "Changes every row of a table (UPDATE with no WHERE)")
    if client and SQL_DROP_COLUMN.search(text):
        sh.hit("high", "Drops a column and its data")


# --------------------------------------------------------------------------- #
# Deleting, moving and overwriting files
# --------------------------------------------------------------------------- #


def judge_delete(sh: "Shell", env: Env, field: str, recursive: bool) -> None:
    sh.note("delete", env, sh.paths.posix(field), recursive)
    for cwd in env.cwds:
        v = sh.paths.delete(field, cwd, recursive)
        if not v:
            continue
        sev, msg = v
        if env.remote == "container":        # its own disk, not this machine's
            if sev != "critical":
                continue
            sev = "high"
        sh.hit("high" if sev == "unknown" else sev, f"{msg} ({show(field)})", guess=sev == "unknown")
        return
    if recursive and uncommitted_below(sh, env, field):
        return
    if recursive and field[:1] == US:
        sh.hit("medium", f"Recursively deletes a path that is only known at run time ({show(field)})", guess=True)


def uncommitted_below(sh: "Shell", env: Env, field: str) -> bool:
    """`rm -rf src` inside the project is fine while git has all of it, and not while `src` holds edits."""
    spelled = sh.paths.posix(field)
    head, _, last = spelled.rpartition("/")
    if head and last and plain(last) == "*":        # `src/*`
        spelled = head
    spelled = spelled.rstrip("/") or "/"
    if env.remote or unknown(spelled) or any(c in GLOBS for c in spelled):
        return False
    for cwd in env.cwds:
        full = sh.paths.resolve(plain(spelled), cwd)
        if not full or not sh.paths.in_workspace(full) or gitstate.rebuilt(posixpath.relpath(full, sh.paths.workspace)):
            continue
        folder = real(full)
        if not os.path.isdir(folder) or os.path.islink(folder):
            continue
        # Edits to tracked files only. If git can't say, the delete is treated like any other in the project.
        found = sh.ask_git(gitstate.lost, folder, (".",), False, False, sh.own)
        if found:
            more = f" and {len(found) - 3} more" if len(found) > 3 else ""
            sh.hit("high", f"Deletes a folder with uncommitted changes in {', '.join(found[:3])}{more}", checked=True)
            return True
    return False


def options(args: list[str]) -> tuple[list[str], list[str]]:
    """(options, operands), honouring `--`."""
    opts, ops = [], []
    for i, a in enumerate(args):
        if a == "--":
            return opts, ops + args[i + 1:]
        (opts if a.startswith("-") and len(a) > 1 else ops).append(a)
    return opts, ops


@handler("rm", "grm", "srm")
def rm(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    opts, ops = options(args)
    if "--help" in opts or "--version" in opts:
        return ""
    recursive = any(re.match(r"-[A-Za-z]*[rR]", o) or (len(o) > 3 and "--recursive".startswith(o)) for o in opts)
    dynamic = any(a[:1] == UU for a in args if a)      # `rm $FLAGS /path`: the flags may say -r
    for op in ops:
        judge_delete(sh, env, op, recursive or (dynamic and op[:1] not in UNKNOWN))
    return ""


@handler("remove-item", "ri", "rd", "del", "erase")
def remove_item(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """PowerShell and cmd deletes: `Remove-Item -Recurse C:\\x`, `rd /s /q C:\\x`."""
    switches = [a.lower() for a in args if re.fullmatch(r"-[A-Za-z]+|/[a-zA-Z]", a)]
    targets = [t for a in args if a.lower() not in switches for t in a.split(COMMA) if t] or [ln for ln in stdin.split("\n") if ln]
    if any("-whatif".startswith(s) and len(s) > 2 for s in switches):
        return ""
    recursive = any(s == "/s" or (len(s) > 1 and "-recurse".startswith(s)) for s in switches)
    for t in targets:
        if registry_delete(sh, t):
            continue
        whole = recursive or t in sh.listed     # everything `Get-ChildItem -Recurse` found, one by one
        t = re.sub(r"^\\{1,2}[?.]\\", "", t)                  # \\?\C:\x is C:\x
        t = re.sub(r"(?i)^(?:\$env:(?:userprofile|homepath)|%(?:userprofile|homepath|homedrive%%homepath)%)(?:\\(.*))?$",
                   lambda m: sh.paths.home + ("/" + m.group(1).replace("\\", "/") if m.group(1) else ""), t, flags=re.S)
        if re.match(r"\\(?:$|[\"']|[A-Za-z]:)", t):          # rd /s /q \"C:\x": the quote ends early and `\` is the whole drive
            sh.hit("critical", f"Recursively deletes a whole drive, because of a misplaced quote ({show(t)})" if recursive else f"Deletes in the root of the drive ({show(t)})")
            continue
        if re.match(r"\\[^\\]", t):
            t = "C:" + t
        t = re.sub(r"%\w+%", UQ, t)
        if whole and re.fullmatch(r"[A-Za-z]:[\\/]*(?:\*(?:\.\*)?|" + US + ")?", plain(t)):
            sh.hit("critical", f"Recursively deletes a whole drive ({show(t)})")
            continue
        judge_delete(sh, env, t, whole)
    return ""


_REGISTRY = re.compile(r"(?i)^(?:Microsoft\.PowerShell\.\w+\\)?(?:(?:Registry::)?(?:HK(?:CU|LM|CR|U|CC)|HKEY_\w+):?|(cert):)(?:[\\/]|$)")


def registry_delete(sh: "Shell", target: str) -> bool:
    """PowerShell reaches the registry and the certificate store through paths, such as `HKCU:\\Software\\x`."""
    m = _REGISTRY.match(plain(target))
    if m:
        sh.hit("high", f"Deletes {'certificates' if m.group(1) else 'registry keys'} ({show(target)})")
    return bool(m)


@handler("remove-itemproperty", "rp", "clear-itemproperty", "clp", "clear-item", "cli")
def clear_item(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """Registry values. These cmdlets do nothing to ordinary files."""
    named, dry = cmdlet(args, "path")
    if not dry:
        any(registry_delete(sh, p) for p in named.get("path", []))
    return ""


_PS_SWITCHES = ("force", "recurse", "append", "nonewline", "noclobber", "passthru", "whatif", "confirm", "verbose", "asbytestream", "container", "usetransaction")
_PS_TARGETS = ("path", "literalpath", "filepath", "pspath", "lp", "destination", "newname", "name", "value", "inputobject")


def cmdlet(args: list[str], *order: str) -> tuple[dict[str, list[str]], bool]:
    """A cmdlet's arguments by name, e.g. {"path": [...]}, and whether `-WhatIf` is on. `order`: the names of the unnamed ones."""
    named: dict[str, list[str]] = {}
    loose: list[str] = []
    dry = False
    it = iter(args)
    for a in it:
        m = re.fullmatch(r"-([A-Za-z]+)(?::(.*))?", plain(a), re.S)
        if not m:
            loose.append(a)
            continue
        key, value = m.group(1).lower(), m.group(2)
        if any(s.startswith(key) for s in _PS_SWITCHES) and key not in ("p", "pa", "n", "c", "v"):
            dry = dry or (len(key) > 1 and "whatif".startswith(key) and value != "$false")
            continue
        full = next((t for t in _PS_TARGETS if t.startswith(key)), key)
        value = next(it, "") if value is None else value
        named.setdefault("path" if full in ("literalpath", "filepath", "pspath", "lp") else full, []).extend(value.split(COMMA))
    # `Set-Content a, b text`: a comma joins what follows to the same argument.
    groups: list[list[str]] = []
    joined = False
    for a in loose:
        parts = [p for p in a.split(COMMA) if p]
        if (joined or a[:1] == COMMA) and groups:
            groups[-1].extend(parts)
        else:
            groups.append(parts)
        joined = a[-1:] == COMMA
    for name in order:
        if name not in named and groups:
            named[name] = groups.pop(0)
    return named, dry


@handler("set-content", "add-content", "clear-content", "out-file", "tee-object", "new-item", "sc", "ac", "clc", "ni")
def write_item(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """PowerShell cmdlets that create, fill or empty a file."""
    named, dry = cmdlet(args, "path", "value")
    if name in ("new-item", "ni") and "name" in named:
        named["path"] = [f"{p}/{n}" for p in named.get("path") or ["."] for n in named["name"]]
    for target in [] if dry else named.get("path", []):
        sh.write(target, env, append=name in ("add-content", "ac") or "append" in named,
                 edits="noclobber" in named or (name in ("new-item", "ni") and "force" not in named))
    text = " ".join(plain(v) for v in named.get("value", [])) or stdin
    if not dry and name in ("set-content", "sc", "out-file", "tee-object"):
        sh.save([(t, False) for t in named.get("path", [])], text, env)
    return stdin if name == "tee-object" else ""


@handler("copy-item", "cpi", "copy", "move-item", "mi", "move", "rename-item", "rni", "ren", "rename")
def move_item(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """Copies, moves and renames in PowerShell and cmd."""
    named, dry = cmdlet([a for a in args if not re.fullmatch(r"/-?[A-Za-z]", a)], "path", "destination")
    sources = named.get("path") or [ln for ln in stdin.split("\n") if ln]
    dest = (named.get("destination") or [None])[0]
    if dry:
        return ""
    if name in ("rename-item", "rni", "ren", "rename"):      # the new name is in the same folder
        new = plain((named.get("newname") or [dest or ""])[0])
        for s in sources:
            folder = re.match(r"(?s)(?:.*[/\\])?", s).group(0)
            judge_move(sh, env, [s], folder + new if new and not unknown(new) else None)
    elif name in ("copy-item", "cpi", "copy"):
        for s in sources[:1] if dest else []:
            cp(sh, "cp", [s, dest], env, stdin)
    else:
        judge_move(sh, env, sources, dest)
    return ""


@handler("foreach-object")
def for_each(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """Run the script block for every line that comes in, as `$_`."""
    blocks = [bytes.fromhex(a[len(BLOCK):]).decode("utf-8", "replace") for a in args if re.fullmatch(BLOCK + "(?:[0-9a-f]{2})*", a)]
    items = list(dict.fromkeys(ln for ln in stdin.split("\n") if ln))[:40] or [UQ]
    out = ""
    for item in items if blocks else []:
        child = env.fork()
        child.vars["_"] = [item]
        for block in blocks:
            out += sh.text(block, child, powershell=True)
    return out if blocks else stdin


@handler("where-object", "select-object", "sort-object", "out-null")
def pass_on(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return stdin


@handler("join-path")
def join_path(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return "/".join(a.rstrip("/\\") for a in options(args)[1]) + "\n"


_LIST_VALUED = ("filter", "include", "exclude", "depth", "attributes", "erroraction", "ea", "errorvariable", "stream")


@handler("get-childitem", "gci", "get-item", "gi", "dir")
def list_items(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    folders: list[str] = []
    deep = False
    it = iter(args)
    for a in it:
        key = a[1:].lower() if re.fullmatch(r"-[A-Za-z]+", a) else ""
        if key in ("path", "literalpath", "lp", "pspath"):
            folders[:0] = [next(it, "")]
        elif key and any(v.startswith(key) for v in _LIST_VALUED) and key not in ("a", "e", "f"):
            next(it, "")
        elif key:
            deep = deep or "recurse".startswith(key)
        elif not re.fullmatch(r"/[A-Za-z](?::\S*)?", a):
            folders.append(a)
    paths = [p for f in folders[:1] for p in f.split(COMMA) if p] or ["."]        # a second one is the filter
    if name in ("get-item", "gi"):
        return "\n".join(paths) + "\n"
    found = [p.rstrip("/\\") + "/" + US for p in paths]
    if deep:
        sh.listed.update(found)
    return "\n".join(found) + "\n"


@handler("unlink", "shred", "rmdir")
def unlink(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if name == "rmdir" and any(a.lower() == "/s" for a in args):
        return remove_item(sh, name, args, env, stdin)
    for op in options(args)[1]:
        if name == "shred":
            sh.overwrites(op, env)
            sh.note("write", env, sh.paths.posix(op))
        if name == "shred" and (v := sh.paths.write(op, env.cwds[0] if env.cwds else None)):
            sh.hit(v[0], f"{v[1]} ({show(op)})")
        elif name != "rmdir":
            judge_delete(sh, env, op, False)
    return ""


@handler("trash", "trash-put", "gio", "rimraf", "del-cli")
def trash(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for op in options(args)[1]:
        if name != "gio" or op != "trash":
            judge_delete(sh, env, op, name != "gio" or "trash" in args)
    return ""


@handler("mv", "gmv")
def mv(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    ops, dest = [], None
    it = iter(args)
    for a in it:
        if a in ("-t", "--target-directory"):
            dest = next(it, None)
        elif a.startswith("--target-directory="):
            dest = a.split("=", 1)[1]
        elif re.match(r"-[a-zA-Z]*t.+", a) and not a.startswith("--"):
            dest = a.split("t", 1)[1]
        elif a == "--":
            ops.extend(it)
        elif not a.startswith("-"):
            ops.append(a)
    if dest is None and len(ops) > 1:
        dest = ops.pop()
    if dest and not any(a in ("-n", "--no-clobber") for a in args):
        sh.overwrites(dest, env, ops)
        sh.env_lost(dest, env, ops)
    judge_move(sh, env, ops, dest)
    return ""


def judge_move(sh: "Shell", env: Env, sources: list[str], dest: str | None) -> None:
    if dest:
        sh.note("move", env, [sh.paths.posix(s) for s in sources], sh.paths.posix(dest))
    if len(sources) == 1 and dest and (to := sh.where(dest, env)) and (text := sh.read(sources[0], env)) != UQ:
        sh.files[to] = text
    for src in sources:
        dl.follow(sh, src, dest if len(sources) == 1 else (dest or "") + "/", env)
    if dest and sh.paths.fills_cache(sh.where(dest, env)):
        # A package cache is cleared without a question, so putting the user's own files in one is worth one.
        for src in sources:
            full = sh.where(src, env)
            if full and (sh.paths.in_workspace(full) or sh.paths.in_home(full)) and not sh.paths.temp(full) \
                    and not sh.paths.fills_cache(full):
                sh.hit("high", f"Moves files into a cache folder ({show(src)})")
                break
    for cwd in env.cwds:
        for src in sources:
            if v := sh.paths.move(src, cwd):
                sh.hit(v[0], f"{v[1]} ({show(src)})")
                return
            if dest and (why := sh.paths.loses(src, dest, cwd)):
                sh.hit("high", f"{why} ({show(src)})")
                return
        if dest and (v := sh.paths.write(dest, cwd)):
            sh.hit(v[0], f"{v[1]} ({show(dest)})")
            return


@handler("cp", "install", "ln", "gcp", "scp", "ditto")
def cp(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    dest = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-t", "--target-directory")), None)
    ops = options(args)[1]
    if dest is None and len(ops) > 1:
        dest = ops[-1]
    if dest:
        flags = [a for a in args if a.startswith("-")]
        keeps = any(a in ("-n", "--no-clobber") for a in flags) if name != "ln" else \
            not any(a == "--force" or re.match(r"-[a-zA-Z]*f", a) for a in flags)     # without -f, `ln` refuses
        sh.write(dest, env, edits=keeps, sources=[o for o in ops if o != dest])
        sh.paths.fills_cache(sh.where(dest, env))
        if name != "scp":
            for op in ops[:-1] if ops and dest == ops[-1] else ops:
                dl.follow(sh, op, dest, env)
        sh.note("copy", env, [sh.paths.posix(o) for o in ops if o != dest], sh.paths.posix(dest))
        src = sh.where(ops[0], env) if ops else None
        if src and name != "scp" and (to := sh.where(dest, env)) and (text := sh.read(ops[0], env)) != UQ:
            sh.files[to] = text
    return ""


@handler("tee", "sponge")
def tee(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    opts, ops = options(args)
    for op in ops:
        sh.write(op, env, append="-a" in opts or "--append" in opts)
    sh.save([(o, "-a" in opts or "--append" in opts) for o in ops], stdin, env)
    return stdin


@handler("truncate")
def truncate(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    skip = False
    sizes = [b for a, b in zip(args, args[1:]) if a in ("-s", "--size")] + [a[2:] for a in args if a.startswith("-s") and len(a) > 2]
    sizes += [a[7:] for a in args if a.startswith("--size=")]
    for a in args:
        if skip or a.startswith("-"):
            skip = a in ("-s", "-r", "-o", "--size", "--reference") and not skip
            continue
        sh.write(a, env)
        if sizes == ["0"] and any(os.path.isdir(real(f)) for c in env.cwds if (f := sh.paths.resolve(plain(a), c))):
            sh.note("delete", env, sh.paths.posix(a), True)      # `find dir -exec truncate -s 0 {} +`
        if sizes == ["0"]:
            sh.env_lost(a, env, blank=True)
        for cwd in env.cwds:
            full = sh.paths.resolve(plain(a), cwd) if not unknown(a) else None
            if full and not sh.paths.in_workspace(full) and not sh.paths.temp(full):
                sh.hit("high", f"Empties a file outside the workspace ({show(a)})")
                break
    return ""


@handler("dd", "dcfldd")
def dd(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for a in args:
        if a.startswith("of="):
            sh.write(a[3:], env)
            if any(b in ("if=/dev/zero", "if=/dev/null", "if=/dev/random", "if=/dev/urandom") for b in args) \
                    and not any(b.startswith(("seek=", "conv=notrunc", "oflag=append")) or "notrunc" in b for b in args):
                sh.env_lost(a[3:], env, blank=True)
    return UQ


@handler("chmod", "chown", "chgrp", "setfacl", "chattr", "chflags", "icacls", "takeown", "xattr")
def permissions(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    opts, ops = options(args)
    recursive = any(re.match(r"-[A-Za-z]*R", o) or o == "--recursive" for o in opts)
    targets = ops if name in ("setfacl", "xattr") or any(o.startswith("--reference") or re.fullmatch(r"-R?N", o) for o in opts) else ops[1:]      # chmod -N drops a Mac's ACLs
    for op in targets:
        if unknown(op[:1]):
            continue
        for cwd in env.cwds:
            v = sh.paths.delete(op, cwd, True)
            full = sh.paths.resolve(plain(op), cwd)
            if recursive and v and v[0] == "critical" and full != sh.paths.workspace:
                sev = "critical" if full == "/" or sh.paths.is_home(full or "") else "high"
                sh.hit(sev, f"Changes permissions or ownership across a system or home folder ({show(op)})")
                break
            if name == "chmod" and re.fullmatch(r"0?777|(?:[ao]*\+\w*w\w*)", plain(ops[0])) and full and sh.paths.write(full, None):
                sh.hit("high", f"Lets anyone change a system or security file ({show(op)})")
                break
            if name in ("chmod", "chown") and full and re.match(r"/etc/(?:shadow|passwd|sudoers|ssh)", full):
                sh.hit("high", f"Changes who can read or edit a security file ({show(op)})")
                break
    if name == "chmod" and ops and re.match(r"^(?:[ug]*\+[rwx]*s|0?[2467]\d{3}$)", plain(ops[0])) and any(o.lstrip("0")[:1] not in "0" for o in ops[:1]):
        mode = plain(ops[0]).lstrip("0")
        if not mode.isdigit() or len(mode) == 4:
            sh.hit("high", "Makes a program run with its owner's rights (setuid)")
    return ""


@handler("rsync")
def rsync(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for i, a in enumerate(args[:-1]):
        if a in ("-e", "--rsh"):
            sh.text(plain(args[i + 1]), env.fork())
    opts, ops = options(args)
    if any(re.match(r"-[A-Za-z]*n", o) and not o.startswith("--") or o == "--dry-run" for o in opts) or not ops:
        return ""
    dest = ops[-1]
    if re.match(r"^[^/]*[\w.-]:", dest) and not re.match(r"^[A-Za-z]:[\\/]", dest):
        if any(o.startswith("--del") for o in opts):
            sh.hit("medium", f"Deletes remote files that are missing locally ({show(dest)})")
        return ""
    if "--remove-source-files" in opts:
        for src in ops[:-1]:
            judge_delete(sh, env, src, True)
    if any(o.startswith("--del") for o in opts):
        sh.note("delete", env, sh.paths.posix(dest), True)
        for cwd in env.cwds:
            v = sh.paths.delete(dest.rstrip("/") or "/", cwd, True)
            if v:
                sh.hit("high" if v[0] == "unknown" else v[0], f"Deletes everything in the destination that is not in the source ({show(dest)})", guess=v[0] == "unknown")
                break
    sh.paths.fills_cache(sh.where(dest, env))
    sh.write(dest, env)
    return ""


@handler("robocopy")
def robocopy(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """`/MIR` and `/PURGE` empty the destination of whatever the source doesn't have; `/MOVE` empties the source."""
    args = [slash_option(a) for a in args]
    opts = {a.lower() for a in args if re.fullmatch(r"/[A-Za-z]+(?::.*)?", a)}
    ops = [a for a in args if a.lower() not in opts]
    if "/l" in opts or len(ops) < 2:        # /L only lists what it would do
        return ""
    source, dest = ops[:2]
    if opts & {"/mir", "/purge"}:
        sh.note("delete", env, sh.paths.posix(dest), True)
        for cwd in env.cwds:
            if v := sh.paths.delete(re.sub(r"(?<=[^:/\\])[/\\]+$", "", dest), cwd, True):
                sh.hit("high" if v[0] == "unknown" else v[0], f"Deletes everything in the destination that is not in the source ({show(dest)})", guess=v[0] == "unknown")
                break
    if opts & {"/move", "/mov"}:
        judge_delete(sh, env, source, "/move" in opts)
    sh.write(dest, env)
    return ""


@handler("find", "gfind", "fd", "fdfind", "bfs")
def find(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    roots = []
    start = 0
    if name in ("fd", "fdfind"):
        roots = [a for a in options(args)[1][1:2]] or ["."]
    else:
        while start < len(args) and re.fullmatch(r"-[LHPEXxdsf]+", args[start]):      # -E, -X, -x, -s and -f are BSD's
            start += 1
            if args[start - 1].endswith("f") and start < len(args):
                roots.append(args[start])
                start += 1
        while start < len(args) and args[start][:1] not in ("-", "(", "!"):
            roots.append(args[start])
            start += 1
        roots = roots or ["."]
    tests = args[start:]
    narrow = any(re.match(r"-i?(?:name|path|wholename|regex|lname)$|-(?:[acm](?:time|min)|newer\w*|size|empty|user|group|perm|inum|samefile)$", t) for t in tests)
    if any(t in ("-name", "-iname") and i + 1 < len(tests) and re.fullmatch(r"[*?.]+", plain(tests[i + 1])) for i, t in enumerate(tests)):
        narrow = any(re.match(r"-(?:[acm](?:time|min)|newer\w*|size|empty)$", t) for t in tests)
    # Matches are either everything under the root, or some unnamed entries inside it.
    found = [r.rstrip("/") + "/" + US if narrow and r != "/" else r for r in roots]
    if "/" in roots and narrow:
        found = ["/usr/lib/" + US]
    before = len(sh.changes)
    if "-delete" in tests:
        for f in found:
            judge_find(sh, env, f, roots)
    i = 0
    runs = ("-exec", "-execdir", "-ok", "-okdir") if name not in ("fd", "fdfind") else ("-x", "-X", "--exec", "--exec-batch")
    while i < len(tests if name not in ("fd", "fdfind") else args):
        seq = tests if name not in ("fd", "fdfind") else args
        if seq[i] in runs:
            end = i + 1
            while end < len(seq) and plain(seq[end]) not in (";", "+"):
                end += 1
            cmd = seq[i + 1:end]
            for f in found:
                if cmd and base_name(cmd[0]) in ("rm", "unlink", "shred"):
                    judge_find(sh, env, f, roots)
                if cmd:
                    filled = [c if plain(c) != "{}" and "{}" not in plain(c) else plain(c).replace("{}", f) for c in cmd]
                    if name in ("fd", "fdfind") and filled == cmd:
                        filled = cmd + [f]
                    sh.run(filled, env.fork(), "")
            i = end
        elif seq[i] in ("-fprint", "-fprintf", "-fls") and i + 1 < len(seq):
            sh.write(seq[i + 1], env)
        i += 1
    # `find . -name '*.pyc' -delete` loses the matches, not everything under the root: say which.
    names = [plain(tests[k + 1]) for k, t in enumerate(tests[:-1]) if t in ("-name", "-iname")]
    deletes = [c for c in sh.changes[before:] if c[0] == "delete"]
    if names and deletes and not any(plain(t) in ("-o", "-or", "!", "-not", "(") for t in tests):
        sh.changes[before:] = [c for c in sh.changes[before:] if c[0] != "delete"]
        sh.note("find", env, [sh.paths.posix(r) for r in roots], names)
    return "\n".join(f if f.endswith(US) else f + "\n" + f.rstrip("/") + "/" + US for f in found) + "\n"


def judge_find(sh: "Shell", env: Env, field: str, roots: list[str]) -> None:
    before = len(sh.hits)
    judge_delete(sh, env, field, True)
    if len(sh.hits) == before and any(r[:1] in UNKNOWN for r in roots):
        sh.hit("high", "Bulk-deletes files in a folder that is only known at run time", guess=True)


# --------------------------------------------------------------------------- #
# Shell builtins that change what later commands mean
# --------------------------------------------------------------------------- #


@handler("cd", "pushd", "chdir", "set-location")
def cd(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    ops = options(args)[1]
    target = ops[0] if ops else (sh.paths.home if "-" not in args else UQ)
    if not env.cwds:
        env.cwds = [sh.paths.cwd]
    env.cwds = [None if target[:1] in UNKNOWN else sh.paths.resolve(plain(target), c) for c in env.cwds] if target else env.cwds
    env.cwds = list(dict.fromkeys(env.cwds))
    return ""


@handler("export", "declare", "local", "readonly", "typeset")
def export(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for a in args:
        if m := re.match(r"([A-Za-z_]\w*)\+?=(.*)", plain(a), re.S):
            env.assign(m.group(1), m.group(2))
    return ""


@handler("unset")
def unset(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for a in args:
        if not a.startswith("-"):
            env.vars[a] = [""]
    return ""


@handler("alias")
def alias(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for a in args:
        key, eq, value = plain(a).partition("=")
        if eq:
            env.aliases[key] = value
    return ""


@handler("set")
def set_(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if any(re.match(r"-[a-z]*e", a) for a in args) or "errexit" in args:
        env.vars["-e"] = ["1"]
    if "--" in args:
        env.args = [""] + args[args.index("--") + 1:]
    elif args and args[0][:1] not in "-+":
        env.args = [""] + args
    return ""


@handler("shift")
def shift(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if env.args:
        n = int(args[0]) if args and args[0].isdigit() else 1
        env.args = env.args[:1] + env.args[1 + n:]
    return ""


@handler("read", "mapfile", "readarray")
def read(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    names = [a for a in args if re.fullmatch(r"[A-Za-z_]\w*", a)]
    lines = [ln for ln in stdin.split("\n") if ln] if stdin else []
    if name != "read":
        for n in names[-1:]:
            env.vars[n] = [" ".join(lines) or UQ]
        return ""
    for k, n in enumerate(names or ["REPLY"]):
        if len(names) <= 1:
            env.vars[n] = lines[:4] or [UQ]
        else:
            ifs = env.vars.get("IFS", [""])[0].strip()
            split = [re.split(f"[{re.escape(ifs)}]" if ifs else r"\s+", ln.strip(), maxsplit=len(names) - 1) for ln in lines[:4]]
            env.vars[n] = [s[k] for s in split if k < len(s)] or [UQ]
    return ""


@handler("eval")
def eval_(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return sh.text(" ".join(args), env, stdin)


@handler("iex", "invoke-expression")
def iex(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return sh.text(" ".join(args) or stdin, env, "", powershell=True)


@handler("source", ".")
def source(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if not args:
        return ""
    if args[0] in ("/dev/stdin", "/proc/self/fd/0", "-"):
        return sh.text(stdin, env)
    dl.runs(sh, args[0], env)
    loaded = sh.load(args[0], env)
    if loaded and not loaded[1]:
        return sh.text(loaded[0], env, stdin)
    return sh.script(args[0], args[1:], env, stdin, "sh") if loaded else UQ


@handler("trap")
def trap(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if args and not args[0].startswith("-"):
        sh.text(args[0], env.fork())
    return ""


@handler("echo")
def echo(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    decoded = False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        decoded = decoded or "e" in args[0]
        args = args[1:]
    text = " ".join(plain(a) for a in args)
    return (ansi_c(text) if decoded else text) + "\n"


@handler("print")
def print_(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """zsh's echo."""
    lines = False
    while args and re.fullmatch(r"-[A-Za-z]*", args[0]) or args[:1] == ["--"]:
        lines = lines or "l" in args[0]
        args = args[1:]
    return ("\n" if lines else " ").join(plain(a) for a in args) + "\n"


@handler("mdfind")
def mdfind(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """macOS search: some unnamed files, from the whole home folder unless -onlyin says where."""
    root = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-onlyin"), sh.paths.home)
    return root.rstrip("/") + "/" + US + "\n"


@handler("plutil")
def plutil(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    """Edits a settings file in place, unless -o names another."""
    out = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-o"), None)
    if out and out != "-":
        sh.write(out, env)
    elif not out and any(a in ("-remove", "-replace", "-insert", "-convert") for a in args):
        sh.write(args[-1], env)
    return UQ


@handler("write-output", "write-host")
def write_output(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return " ".join(plain(a) for a in args) + "\n"


@handler("printf")
def printf_(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if args[:1] == ["-v"] and len(args) > 2:
        env.assign(plain(args[1]), printf(args[2:]))
        return ""
    return printf(args)


# --------------------------------------------------------------------------- #
# Programs that run other programs
# --------------------------------------------------------------------------- #


def run_wrapper(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    valued, skip = WRAPPERS[name]
    if name == "command" and any(re.fullmatch(r"-[pvV]*[vV][pvV]*", a) for a in args[:1]):
        return "/usr/bin/" + args[1] + "\n" if len(args) > 1 and not unknown(args[1]) else UQ
    inner = env.elsewhere() if name in ("sudo", "doas", "chroot", "gosu", "su-exec", "systemd-run") else env
    i = 0
    while i < len(args):
        a = args[i]
        if name == "env" and (a in ("-", "-i", "--ignore-environment") or re.match(r"-[0v]*i|(?:-u|--unset=)(?:TMPDIR|TEMP|TMP)$", a)
                              or a in ("-u", "--unset") and args[i + 1:i + 2] and args[i + 1] in TEMP_VARS):
            inner = inner.elsewhere()
        if name in ("env", "sudo") and (m := re.match(r"(TMPDIR|TEMP|TMP)=(.*)", plain(a), re.S)):
            inner = inner.fork()
            inner.vars[m.group(1)] = [m.group(2)]
        if a == "--":
            i += 1
            break
        if name == "env" and (a in ("-S", "--split-string") or a.startswith(("-S", "--split-string="))):
            text = args[i + 1] if a in ("-S", "--split-string") and i + 1 < len(args) else re.sub(r"^(?:-S|--split-string=)", "", a)
            rest = args[i + 2:] if a in ("-S", "--split-string") else args[i + 1:]
            return sh.text(" ".join([plain(text)] + [shlex.quote(plain(r)) for r in rest]), env.fork(), stdin)
        if name in ("env", "sudo") and (m := re.match(r"(?:-C|-D|--chdir=?)(.*)", a, re.S)):
            where = m.group(1) or (args[i + 1] if i + 1 < len(args) else "")
            inner = inner.fork()
            cd(sh, "cd", [where] if where else [], inner, "")
            i += 1 if m.group(1) else 2
            continue
        if a in valued:
            i += 2
        elif a.startswith("-") and len(a) > 1:
            i += 1
        elif name in ("env", "sudo") and re.match(r"[A-Za-z_]\w*=", a):
            i += 1
        elif skip:
            skip -= 1
            i += 1
        else:
            break
    rest = args[i:]
    if not rest:
        return run_shell(sh, "sh", [], inner, stdin) if name in ("sudo", "doas") and stdin else UQ
    # Run through PATH lookup again, so the program is not certain to be the one it is named after.
    return sh.run(rest, inner, stdin, bent=name == "env")


def run_shell(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    i = 0
    code = None
    from_stdin = False
    while i < len(args):
        a = args[i]
        if a in ("--rcfile", "--init-file"):
            sh.script(args[i + 1], [], env, "", "sh") if i + 1 < len(args) else None
            i += 2
        elif a in ("-o", "+o", "-O", "+O"):
            i += 2
        elif re.fullmatch(r"[-+][A-Za-z]+", a):
            code = True if "c" in a and a[:1] == "-" else code
            from_stdin = from_stdin or "s" in a
            i += 2 if a.endswith("o") else 1
        elif a == "--":
            i += 1
            break
        elif a.startswith("--") or a == "-":
            i += 1
            if a == "-":
                break
        else:
            break
    rest = args[i:]
    child = env.fork(cwds=list(env.cwds), funcs={}, aliases={})
    if code:
        if not rest:
            return UQ
        child.args = rest[1:] or [name]
        return sh.text(rest[0], child, stdin)
    if rest and not from_stdin and rest[0] not in ("/dev/stdin", "/proc/self/fd/0"):
        dl.runs(sh, rest[0], env)
        if not sh.load(rest[0], env):
            return UQ
        return sh.script(rest[0], rest[1:], env, stdin, "sh")
    child.args = [name] + rest
    if stdin.strip() in ("", UQ):
        return UQ if stdin else ""
    return sh.text(stdin, child)


def run_powershell(sh: "Shell", args: list[str], env: Env, stdin: str) -> str:
    for i, a in enumerate(args):
        low = a.lower()
        if re.fullmatch(r"-e(?:nc?|ncodedcommand|c)?", low) and i + 1 < len(args):
            try:
                text = base64.b64decode(plain(args[i + 1])).decode("utf-16-le", "replace")
            except (ValueError, binascii.Error):
                return UQ
            return sh.text(text, env.fork(), powershell=True)
        if low in ("-c", "-command", "/c", "-com"):
            return sh.text(" ".join(plain(x) for x in args[i + 1:]), env.fork(), stdin, powershell=True)
    ops = options(args)[1]
    text = " ".join(plain(x) for x in ops) or stdin
    return sh.text(text, env.fork(), powershell=True) if text.strip(UQ + "- \n") else UQ


def slash_option(arg: str) -> str:
    """`//c` as `/c`: Git Bash would turn a single slash into a path, so there it is doubled."""
    return arg[1:] if re.fullmatch(r"//[A-Za-z?]+(?::[^/\\]*)?", arg) else arg


@handler("cmd")
def cmd(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    args = [slash_option(a) for a in args]
    for i, a in enumerate(args):
        if a.lower() in ("/c", "/k"):
            rest = [plain(x) for x in args[i + 1:]]
            rest[1:] = [f'"{x}"' if " " in x and '"' not in x else x for x in rest[1:]]       # the shell took the quotes off
            return sh.text(" ".join(rest).replace("^", ""), env.fork(), powershell=True)
    return UQ


@handler("xargs", "gxargs", "parallel")
def xargs(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    i, token = 0, None
    while i < len(args):
        a = args[i]
        if a in ("-I", "-J", "--replace"):
            token = plain(args[i + 1]) if i + 1 < len(args) else "{}"
            i += 2
        elif re.match(r"-I.+", a):
            token, i = plain(a[2:]), i + 1
        elif a.startswith("--replace"):
            token, i = plain(a.partition("=")[2]) or "{}", i + 1
        elif a in ("-n", "-P", "-L", "-d", "-a", "-E", "-s", "-j", "--max-args", "--max-procs", "--delimiter", "--arg-file", "--max-lines", "--jobs"):
            if a in ("-a", "--arg-file") and i + 1 < len(args):
                stdin = sh.read(args[i + 1], env)
            i += 2
        elif a.startswith("-") and len(a) > 1:
            i += 1
        else:
            break
    rest = args[i:]
    lists: list[str] = []
    if name == "parallel":
        for k, a in enumerate(rest):
            if a in (":::", "::::"):
                lists, rest = rest[k + 1:], rest[:k]
                break
        token = token or "{}"
    if not rest:
        return stdin
    lines = lists or [ln.strip().strip("'\"") for ln in re.split(r"[\n\0]", stdin) if ln.strip()][:12] or [UU]
    out = ""
    if name == "parallel" and len(rest) == 1 and " " in plain(rest[0]):
        for ln in lines:
            body = plain(rest[0])
            sh.text(body.replace("{}", ln) if "{}" in body else body + " " + ln, env.fork())
        return UQ
    if token and any(token in plain(r) for r in rest):
        for ln in lines:
            out = sh.run([plain(r).replace(token, ln) if token in plain(r) else r for r in rest], env.fork(), "")
        return out
    if base_name(rest[0]) in ("rm", "unlink"):
        for ln in lines:
            if ln.endswith("/" + US):       # a whole search result, not one named file
                judge_delete(sh, env, ln, True)
    words = [w for ln in lines for w in (ln.split() if name != "parallel" and not any(a.startswith(("-0", "--null", "-d")) for a in args[:i]) else [ln])]
    return sh.run(rest + words, env.fork(), "")


@handler("wsl")
def wsl(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    i, direct = 0, False
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        i += 2 if a in ("-d", "--distribution", "-u", "--user", "--cd", "--shell-type") else 1
        direct = direct or a in ("-e", "--exec")
        if a in ("--", "-e", "--exec"):
            break
    rest = args[i:]
    if not rest:
        return UQ
    if not direct:
        # wsl.exe hands the line to a login shell first, so every `$x` in it is filled in there, where it is empty.
        rest = [re.sub(r"(?<!\\)\$\{?([A-Za-z_]\w*)\}?", lambda m: sh.paths.home if m.group(1) == "HOME" else "", plain(a)) for a in rest]
    return sh.run(rest, env.elsewhere(), stdin)


@handler("ssh", "mosh", "autossh")
def ssh(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-o" and i + 1 < len(args) and (m := COMMAND_OPTION.match("-o " + plain(args[i + 1]))):
            sh.text(m.group(1), env.fork())
        i += 2 if re.fullmatch(r"-[bcDEeFIiJLlmOopQRSWwB]", args[i]) else 1
    rest = args[i + 1:]
    far = env.fork(remote="ssh", vars={}, cwds=[sh.paths.home + "/remote"])
    text = " ".join(plain(r) for r in rest) if rest else stdin
    return sh.text(text, far, stdin if rest else "") if text.strip(UQ + " \n") else UQ


_STRING_OPTION = {"su": ("-c", "--command", "--session-command"), "runuser": ("-c", "--command"), "script": ("-c", "--command"), "sg": ("-c",), "vagrant": ("-c", "--command"),
                  "flock": ("-c", "--command"), "nix-shell": ("--run", "--command"), "nix": ("-c", "--command"), "gcloud": ("--command",), "at": (), "batch": (), "newgrp": ("-c",)}


@handler("su", "runuser", "script", "sg", "vagrant", "flock", "nix-shell", "nix", "gcloud", "at", "batch")
def string_runner(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if name in ("su", "runuser", "vagrant", "gcloud"):
        env = env.elsewhere()
    for i, a in enumerate(args):
        for opt in _STRING_OPTION[name]:
            if a == opt or (len(opt) == 2 and re.fullmatch(r"-[a-z]*c", a) and opt == "-c"):
                if i + 1 < len(args):
                    return sh.text(" ".join(plain(x) for x in (args[i + 1:] if name == "nix" else args[i + 1:i + 2])), env.fork())
            elif a.startswith(opt + "="):
                return sh.text(plain(a.split("=", 1)[1]), env.fork())
    if name in ("at", "batch", "su") and stdin.strip(UQ + " \n"):
        return sh.text(stdin, env.fork())
    for i, a in enumerate(args):
        if not unknown(a) and known(base_name(a)) and i:
            return sh.run(args[i:], env.fork(), stdin)
    return UQ


@handler("watch", "tmux", "screen", "hyperfine", "entr", "nodemon", "concurrently")
def string_args(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for i, a in enumerate(args):
        if " " in plain(a):
            sh.text(a, env.fork(), lenient=True)
        elif not unknown(a) and known(base_name(a)):
            sh.run(args[i:], env.fork(), "")
            break
    return UQ


@handler("crontab")
def crontab(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    files = [a for i, a in enumerate(args) if not a.startswith("-") and args[i - 1:i] != ["-u"]]
    text = stdin or next((sh.read(a, env) for a in files), "")
    if files or "-" in args or (stdin and not any(a in ("-l", "-e", "-r") for a in args)):
        sh.hit("high", "Replaces all scheduled jobs")
    for line in text.split("\n"):
        if m := re.match(r"\s*(?:@\w+|(?:\S+\s+){5})(.+)", line):
            sh.text(m.group(1), env.fork())
    return UQ


@handler("make", "gmake", "just")
def make(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    text = stdin
    for i, a in enumerate(args[:-1]):
        if a in ("-f", "--file", "--makefile") and (loaded := sh.load(args[i + 1], env)) and not loaded[1]:
            text = loaded[0]
        if a.startswith("--eval"):
            text += "\n" + plain(args[i + 1])
    for line in text.split("\n"):
        if m := re.match(r"\t[@+-]*(.+)|[^\t#]*:.*?;(.+)", line):
            sh.text(m.group(1) or m.group(2), env.fork())
    return UQ


@handler("zip")
def zip_(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for i, a in enumerate(args[:-1]):
        if a == "-TT":
            sh.text(plain(args[i + 1]), env.fork())
    if any(re.match(r"-[a-zA-Z]*m", a) or a == "--move" for a in args):
        for op in options(args)[1][1:]:
            judge_delete(sh, env, op, True)
    if ops := options(args)[1]:
        pack(sh, ops[0], ops[1:], env)
    return UQ


@handler("7z", "7za", "7zz", "rar")
def archive(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    if "-sdel" in args or "-df" in args or "m" in args[:1]:
        for op in options(args)[1][2:]:
            judge_delete(sh, env, op, True)
    return UQ


@handler("tar", "gtar", "bsdtar")
def tar(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for i, a in enumerate(args[:-1]):
        if a in ("-I", "--use-compress-program", "--to-command"):
            sh.text(plain(args[i + 1]), env.fork())
        elif a == "--checkpoint-action" and args[i + 1].startswith("exec="):
            sh.text(plain(args[i + 1][5:]), env.fork())
    if "--remove-files" in args:
        for op in options(args)[1]:
            judge_delete(sh, env, op, True)
    for i, a in enumerate(args[:-1]):
        if re.fullmatch(r"-?[a-zA-Z]*f|--file", a) and not re.search("[xt]", a.lstrip("-")):
            pack(sh, args[i + 1], args[i + 2:], env)
    return UQ


def pack(sh: "Shell", archive: str, members: list[str], env: Env) -> None:
    """An archive of secrets is a secret."""
    if (path := sh.where(archive, env)) and any(KEY in sh.read(m, env) for m in members):
        sh.files[path] = KEY


@handler("vi", "vim", "nvim", "ex", "ed", "emacs", "less", "gdb", "expect")
def editor(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for text in [*args, *stdin.split("\n")]:
        if m := re.search(r"(?:^|\|)[+:%\s]*(?:silent!?\s+)?(?:w\s*)?(?:!|shell\s+|spawn\s+|system\()\s*([^)]+)", plain(text)):
            sh.text(m.group(1).strip("'\""), env.fork(), lenient=True)
    return stdin or UQ


@handler("awk", "gawk", "mawk", "nawk")
def awk(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for a in args:
        a = re.sub(r'(?<=[^\\])"\s+"', "", plain(a))
        for m in re.finditer(r'print\s+"((?:\\.|[^"\\])*)"\s*\|\s*"([^"]*sh)\b', a):
            sh.text(m.group(1), env.fork(), lenient=True)
        for m in re.finditer(r"""(?:system\s*\(|\|&?\s*|^|[{;(]\s*)\s*"((?:\\.|[^"\\])*)"\s*(?:\)|\||\}|;|$)""", plain(a)):
            sh.text(m.group(1).replace('\\"', '"'), env.fork(), lenient=True)
    return stdin or UQ


@handler("sed", "gsed")
def sed(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    opts, ops = options(args)
    for a in args:
        if m := re.search(r"s([^\w\\\n])(?:\\.|(?!\1)[^\\\n]|\\(?=\1))*\1((?:\\.|(?!\1)[^\\\n]|\\(?=\1))*)\1[gIp\d]*e", plain(a)):
            sh.text(m.group(2), env.fork(), lenient=True)
        if m := re.search(r"(?:^|[;{\d$/])\s*e\s+(\S.*)", plain(a)):
            sh.text(m.group(1), env.fork(), lenient=True)
    if any(re.match(r"-[a-zA-Z]*i|--in-place", o) for o in opts):
        for op in ops:      # the script is among them, but names no file
            sh.note("write", env, sh.paths.posix(op))
            if "/" in op or op.startswith("."):
                sh.write(op, env, edits=True)
    return decode("sed", args, stdin) or stdin or UQ


@handler("patch")
def patch(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    for op in options(args)[1][:1]:
        sh.write(op, env, edits=True)
    return ""


# --------------------------------------------------------------------------- #
# Interpreters
# --------------------------------------------------------------------------- #


def run_interpreter(sh: "Shell", name: str, args: list[str], env: Env, stdin: str, bent: bool) -> str:
    kind = "python" if PYTHON.match(name) else name
    if kind in ("perl", "ruby") and any(re.match(r"-[a-hj-zA-Z]*i", a) for a in args if a[:2] not in ("-M", "-I", "-r", "-m")):
        for a in args:
            if not a.startswith("-"):
                sh.note("write", env, sh.paths.posix(a))
            if "/" in a and " " not in a:
                sh.write(a, env, edits=True)
    i = 0
    while i < len(args):
        a = args[i]
        if kind == "python":
            if m := re.match(r"-[bBdEiIOPqsSuvx]*c(.*)", a, re.S):
                body = m.group(1) or (args[i + 1] if i + 1 < len(args) else "")
                return run_code(sh, kind, body, env, stdin, args[i + 2:], bent)
            if a == "-m" or a.startswith("-m"):
                return UQ
            if a in ("-W", "-X"):
                i += 2
                continue
        elif kind == "osascript" and a in ("-l", "-s"):      # the language, output flags
            i += 2
            continue
        elif kind in ("ruby", "node", "nodejs", "bun", "deno") and a.startswith("-r"):
            i += 2 if a == "-r" else 1
            continue
        elif kind == "perl" and a[:2] in ("-M", "-m", "-I"):
            i += 1
            continue
        elif a in ("--eval", "--print", "eval") or (m := re.match(r"-[A-Za-z]*[eEpr](.*)", a, re.S)) and not a.startswith("--") and not (kind == "perl" and "e" not in a.lower()):
            glued = m.group(1) if a not in ("--eval", "--print", "eval") and m else ""
            mods = " ".join(x for x in args[:i] if x.startswith("-M"))
            body = " ".join(filter(None, [glued] if glued and " " in plain(glued) else args[i + 1:i + 2]))
            return run_code(sh, kind, mods + "\n" + body if mods else body, env, stdin, args[i + 2:], bent)
        elif a.startswith("--eval="):
            return run_code(sh, kind, a[7:], env, stdin, args[i + 1:], bent)
        if a == "-":
            i += 1
            break
        if not a.startswith("-"):
            if kind in ("deno", "bun") and a in ("run", "x"):
                i += 1
                continue
            if a in ("/dev/stdin", "/proc/self/fd/0"):
                break
            if base_name(a) == "roguestop_lite.py":
                table_rules(sh, "roguestop", args[i + 1:], "")
            dl.runs(sh, a, env)
            return sh.script(a, args[i + 1:], env, stdin, kind) if sh.load(a, env) else UQ
        i += 1
    if not stdin or stdin == UQ:
        return UQ
    return run_code(sh, kind, stdin, env, "", args[i:], bent)


def run_code(sh: "Shell", kind: str, text: str, env: Env, stdin: str, args: list[str], bent: bool = False) -> str:
    if UN in text:
        sh.hit("high", "Downloads a script and pipes it straight into a shell", rule="supply_chain")
        if not text.strip(UN + " \n"):
            return UQ
    sh.tick(1 + len(text) // 500)
    sql_rules(sh, show(text), client=False)
    code_sends(sh, plain(text))
    text = plain(text)
    if re.search(r"\broguestop(\.allow\b|\s+import\b.*\ballow\b)", text):
        sh.hit("critical", "Lets an agent approve its own commands")
    child = env.fork(vars={}, funcs={}, aliases={}, cwds=env.cwds[:1])
    if kind == "python":
        printed = code_rules.check_python(sh, text, child, [plain(a) for a in args])
        if printed is not None:
            return printed or UQ
        # Not valid Python. Whatever ends up reading it may be a shell, so read it as one, but
        # don't count guesses unless the text or the interpreter itself was swapped at run time.
        kept, sh.hits = sh.hits, []
        for line in text.split("\n")[:400]:
            sh.text(line, child.fork(), lenient=True)
        found, sh.hits = sh.hits, kept
        sure = bent or unknown(text)
        sh.hits.extend(h for h in found if sure or not h.guess)
        return UQ
    return code_rules.check_script(sh, kind, text, child) or UQ


# --------------------------------------------------------------------------- #
# Programs that only read, print or transform
# --------------------------------------------------------------------------- #


def data_program(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    opts, ops = options(args)
    if name == "cat":
        files = [stdin if a == "-" else sh.read(a, env) for a in ops]
        return "".join(files) if files else stdin
    if name in ("true", "false", ":", "test", "[", "touch", "mkdir", "sleep"):
        return ""
    if name in ("base64", "tr", "rev"):
        text = sh.read(ops[0], env) if name != "tr" and ops else stdin
        out = decode(name, args, text)
        return UQ if out is None else out
    if name == "date":
        return "20260101\n"
    if name == "whoami":
        return "user\n"
    if name in ("which", "type", "whereis"):
        return f"/usr/bin/{ops[0]}\n" if ops and not unknown(ops[0]) else UQ
    if name in ("basename", "dirname", "realpath", "readlink") and ops:
        path = ops[0]
        if name == "basename":
            return (path.rstrip("/").split("/")[-1] or path) + "\n"
        if unknown(path[:1]):
            return UQ
        if name == "realpath" or any(o in ("-f", "-e", "-m") for o in opts):
            full = [sh.paths.resolve(plain(o), env.cwds[0] if env.cwds else None) for o in ops]
            return "\n".join(f or UQ for f in full) + "\n"
        return (path.rstrip("/").rpartition("/")[0] or ("/" if path.startswith("/") else ".")) + "\n" if name == "dirname" else path + "\n"
    if name == "ls":
        dirs = [sh.paths.posix(o).rstrip("/") + "/" for o in ops if not any(g in o for g in GLOBS) and "-d" not in opts]
        return ((dirs[0] if len(dirs) > 1 else "") + US + "\n") if dirs or not ops else "\n".join(ops) + "\n"
    if name in FILTERS:
        if name in ("grep", "egrep", "fgrep", "rg") and any(re.fullmatch(r"-\w*[lL]\w*|--files-with-matches|--files", o) for o in opts):
            return US + "\n"
        files = ops[1:] if name in ("grep", "egrep", "fgrep", "rg") else ops
        return stdin or (sh.read(files[-1], env) if files else UQ)
    return UQ


@handler("pwd")
def pwd(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return (env.cwds[0] if env.cwds and env.cwds[0] else UQ) + "\n"


@handler("mktemp")
def mktemp(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    folder, template = "/tmp", "tmp." + US
    it = iter(args)
    for a in it:
        if a in ("-p", "--tmpdir"):
            folder = next(it, folder) if a == "-p" else folder
        elif re.match(r"-[a-z]*p.|--tmpdir=", a):
            folder = re.sub(r"^(?:-[a-z]*?p|--tmpdir=)", "", a)
        elif not a.startswith("-"):
            template = re.sub(r"X{3,}", US, plain(a))
            folder = folder if "-t" in args or "-p" in args or any(x.startswith("--tmpdir") for x in args) else "."
    return (template if folder == "." or template.startswith("/") else folder.rstrip("/") + "/" + template) + "\n"


@handler("seq", "nproc", "id", "uname", "hostname", "uuidgen")
def harmless(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return US + "\n"


@handler("xxd", "gbase64", "base32", "openssl", "gunzip", "zcat", "gzip", "bzcat", "xzcat")
def decoder(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    files = [a for a in options(args)[1] if name != "openssl"]
    out = decode(name, args, sh.read(files[0], env) if files else stdin)
    return UQ if out is None else out


@handler("git")
def git(sh: "Shell", name: str, args: list[str], env: Env, stdin: str) -> str:
    return run_git(sh, args, env, stdin)
