"""Follow a command line the way a shell would, without running anything.

`Shell.check` walks the parsed command, fills in what can be known (variables, `$(printf it)`, aliases,
functions, loops, files written a moment earlier, `cd`), and looks at each program with its final
arguments. Text that can't be known stays marked as unknown (see marks.py), and the rules decide how
risky that is in context: harmless in `git log $x`, not in `rm -rf $x`.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import itertools
import os
import posixpath
import re
from dataclasses import dataclass, field, replace
from typing import Callable

from .. import gitstate
from . import downloads as dl
from . import marks as mk
from .marks import EMPTY, KEY, SEP, TOKEN, TILDE, UN, UNKNOWN, UQ, US, UU, plain, show, unknown
from .parser import Compound, Part, Pipeline, Redir, Seq, Simple, Unterminated, Word, ansi_c, parse
from .paths import Paths, real
from .secrets import is_secret
from .tables import COMMAND_VARS

MAX_STEPS = 40_000
MAX_FILE = 200_000
MAX_TEXT = 100_000
TEMP_VARS = {"TMPDIR", "TEMP", "TMP"}
MAX_CHANGES = 200


class TooComplex(Exception):
    """The command needs more work to follow than any honest one does."""


@dataclass(frozen=True)
class Hit:
    severity: str            # medium, high, critical
    message: str
    rule: str = "destructive_command"
    guess: bool = False      # rests on text that is only known at run time
    path: str = ""           # the downloaded file that is being run
    checked: bool = False    # looked at the files themselves, so it counts even from a script on disk


@dataclass
class Env:
    vars: dict[str, list[str]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    funcs: dict[str, Compound] = field(default_factory=dict)
    git_aliases: dict[str, str] = field(default_factory=dict)
    cwds: list[str | None] = field(default_factory=list)
    args: list[str] | None = field(default_factory=list)      # None: positional arguments unknown
    maybe: bool = False       # inside a branch that may not run
    remote: str = ""          # "container" or "ssh"
    calls: int = 0
    foreign: bool = False     # started by sudo, su, env -i and the like: it may not get the hook's environment

    def fork(self, **changes: object) -> "Env":
        new = replace(self, vars={k: list(v) for k, v in self.vars.items()}, aliases=dict(self.aliases), funcs=dict(self.funcs),
                      git_aliases=dict(self.git_aliases), cwds=list(self.cwds))
        return replace(new, **changes) if changes else new

    def elsewhere(self) -> "Env":
        """A child that does not inherit the temp variables, so only what it sets itself is known."""
        new = self.fork(foreign=True)
        for name in TEMP_VARS:
            new.vars.pop(name, None)
        return new

    def assign(self, name: str, value: str) -> None:
        value = value[:MAX_TEXT]
        old = self.vars.get(name)
        if self.maybe and old:
            self.vars[name] = [value] + [v for v in old if v != value][:3]
        else:
            self.vars[name] = [value]


def _prints_nothing(fields: list[str]) -> bool:
    """`> f`, `: > f`, `echo > f`, `printf '' > f`, `cat /dev/null > f`: the file is left empty."""
    if any(unknown(f) for f in fields):
        return False
    if not fields or fields[0] in (":", "true"):
        return True
    words = [plain(f) for f in fields[1:]]
    if fields[0] in ("echo", "printf"):
        return not "".join(w for w in words if not (fields[0] == "echo" and w in ("-n", "-e"))).strip()
    return fields[0] == "cat" and words == ["/dev/null"]


_CONST = {"IFS": " \t\n", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "SHELL": "/bin/bash", "?": "0", "$": "4242",
          "-": "hB", "RANDOM": "4242", "UID": "1000", "EUID": "1000", "BASH": "/bin/bash", "OSTYPE": "linux-gnu", "SECONDS": "1",
          "LINENO": "1", "BASHPID": "4242"}


class Shell:
    def __init__(self, paths: Paths, read_files: bool = True, downloads: tuple[str, ...] | list[str] = ()) -> None:
        self.paths = paths
        self.hits: list[Hit] = []
        self.steps = 0
        self.read_files = read_files
        self.downloads = set(downloads)    # files that came from the internet (see downloads.py)
        self.files: dict[str, str] = {}
        self.uncalled: dict[int, tuple[Compound, Env]] = {}
        self.depth = 0
        self.cred_text: list[str] = []      # argument text of every command that might read a file
        self.uploads: list[str] = []
        self.web_calls = 0
        self.listed: set[str] = set()       # what `Get-ChildItem -Recurse` printed: stands for everything below a folder
        self.ran = 0                        # programs looked at
        self.from_disk = False              # following a script that was already there
        self.own: frozenset[tuple[str, str]] = frozenset()     # files holding only the agent's changes (overwrite.py)
        self.written: dict[str, str] = {}   # path -> digest of what the agent left there
        self.tested: tuple[str, bool] | None = None     # the file the last `[ -f x ]` asked about, and was it `! -f`
        self.absent: frozenset[str] = frozenset()       # files that do not exist whenever this part runs
        self.git_answers: dict[tuple, list | None] = {}
        self.asked: set[str] = set()        # files already asked about by `env_lost`
        self.over: list[tuple[str, str]] = []   # (folder, file) whose old content a command would replace
        self.created: list[str] = []        # files that a redirect would make new
        self.acts = False                   # something here does more than read
        self.changes: list[tuple] = []      # deletes and overwrites seen, for `roguestop undo` to copy first

    def env(self) -> Env:
        return Env(cwds=[self.paths.cwd])

    def ask_git(self, fn: Callable[..., list | None], folder: str, *what: tuple | bool) -> list | None:
        """One look per question, and only a few per command: a hook must stay quick."""
        key = (fn.__name__, folder, *what)
        if key not in self.git_answers:
            if len(self.git_answers) >= 6:
                return None
            self.git_answers[key] = fn(folder, *(list(w) if isinstance(w, tuple) else w for w in what))
        return self.git_answers[key]
    def note(self, kind: str, env: Env, *what: object) -> None:
        """Remember a delete or overwrite on this machine, whether or not the rules mind it."""
        if not env.remote and len(self.changes) <= MAX_CHANGES:
            full = len(self.changes) == MAX_CHANGES      # say that there were more, not what
            self.changes.append(("more", ()) if full else (kind, tuple(env.cwds), *what))

    # -- entry points -------------------------------------------------------------
    def check(self, text: str, powershell: bool = False) -> list[Hit]:
        """Everything worth stopping in `text`. Raises Unterminated or TooComplex when it can't be followed."""
        env = self.env()
        text = mk.clean(text)
        self.paths.backslash = powershell or self.paths.windows
        try:
            tree, broken = parse(text, powershell), None
        except Unterminated as err:
            tree, broken = err.done or Seq(), err
        if TOKEN in self.seq(tree, env, ""):
            self.hit("high", "Prints a live password, token or key", rule="credential_access")
        self.finish()
        if broken:
            raise broken
        return self.hits

    def finish(self) -> None:
        """Functions that were defined but never seen running: check them once, arguments unknown."""
        for _ in range(3):
            pending, self.uncalled = list(self.uncalled.values()), {}
            for node, env in pending:
                self.seq(node.blocks[0], env.fork(args=None), UQ)

    def text(self, code: str, env: Env, stdin: str = "", lenient: bool = False, powershell: bool = False) -> str:
        """Run a string as shell code (bash -c, eval, piped scripts...)."""
        self.tick(1 + len(code) // 500)
        if UN in code:
            self.hit("high", "Downloads a script and pipes it straight into a shell", rule="supply_chain")
            if code.strip() == UN:
                return UQ
        code = plain(code)
        try:
            tree = parse(code, powershell)
        except Unterminated as err:
            tree = err.done or Seq()
            if lenient and "\n" in code:
                out = ""
                for line in code.split("\n"):
                    out += self.text(line, env, stdin)
                return out
        self.depth += 1
        if self.depth > 25:
            raise TooComplex("nesting")
        outer, self.paths.backslash = self.paths.backslash, powershell or self.paths.windows
        try:
            return self.seq(tree, env, stdin)
        finally:
            self.depth -= 1
            self.paths.backslash = outer

    def tick(self, n: int = 1) -> None:
        self.steps += n
        if self.steps > MAX_STEPS:
            raise TooComplex("steps")

    def hit(self, severity: str, message: str, guess: bool = False, rule: str = "destructive_command", path: str = "",
            checked: bool = False) -> None:
        self.hits.append(Hit(severity, message, rule, guess, path, checked))

    # -- lists, pipelines, compounds ----------------------------------------------
    def seq(self, seq: Seq, env: Env, stdin: str) -> str:
        out: list[str] = []
        before = ""
        outer, known = env.maybe, self.absent
        missing = ""        # the file that the pipeline about to run only runs without
        for pipe, op in seq.items:
            self.absent = known | {missing} if missing else known
            env.maybe = outer or before in ("||", "&&")
            old_cwds = list(env.cwds)
            self.tested = None
            result = self.pipeline(pipe, env, stdin)
            test = self.guard(pipe)
            # `a || [ -f x ] || b` and `a && [ -f x ] || b` can reach b another way.
            missing = test[0] if test and op == test[1] and before != "||" and (op == "&&" or before != "&&") else ""
            if env.cwds != old_cwds and op not in ("&&",) and env.vars.get("-e") is None:
                env.cwds = (env.cwds + [c for c in old_cwds if c not in env.cwds])[:4]     # the cd may have failed
            out.append(result)
            before = op
        env.maybe, self.absent = outer, known
        return "".join(out)[:MAX_TEXT]

    def pipeline(self, pipe: Pipeline, env: Env, stdin: str) -> str:
        if len(pipe.commands) == 1:
            return self.command(pipe.commands[0], env, stdin)
        for cmd in pipe.commands:
            stdin = self.command(cmd, env.fork(), stdin)
        return stdin

    def command(self, node: Simple | Compound, env: Env, stdin: str) -> str:
        self.tick()
        if isinstance(node, Simple):
            return self.simple(node, env, stdin)
        stdin, outs = self.redirects(node.redirs, env, stdin)
        out = ""
        if node.kind == "func":
            env.funcs[node.name] = node
            self.uncalled[id(node)] = (node, env.fork())
            self.fork_bomb(node)
        elif node.kind in ("group", "subshell"):
            for block in node.blocks:
                out += self.seq(block, env if node.kind == "group" else env.fork(), stdin)
        elif node.kind in ("if", "case", "loop"):
            for w in node.words:
                self.expand(w, env)
            was, env.maybe = env.maybe, True
            known, missing = self.absent, ""
            for i, block in enumerate(node.blocks):
                # `if [ ! -f x ]; then ...`: the body, not an `elif` or `else`, runs only without x.
                self.absent = known | {missing} if i == 1 and missing else known
                self.tested = None
                out += self.seq(block, env, stdin)
                if i == 0 and node.kind == "if" and len(block.items) == 1 and (test := self.guard(block.items[0][0])):
                    missing = test[0] if test[1] == "&&" else ""
            env.maybe, self.absent = was, known
        elif node.kind == "for":
            items = [f for w in node.words for f in self.expand(w, env)]
            for item in items[:40] if items else [US]:
                if node.name:
                    env.vars[node.name] = [item]
                for block in node.blocks:
                    out += self.seq(block, env, stdin)
        elif node.kind == "test":
            self.existence_test([f for w in node.words for f in self.expand(w, env)], env)
        self.save(outs, out, env)
        return out

    def existence_test(self, words: list[str], env: Env) -> None:
        """Note a test that asks only whether one file exists, and which way round."""
        negated = bool(words) and plain(words[0]) == "!"
        words = words[1:] if negated else words
        if len(words) == 2 and words[0] in ("-f", "-e", "-s") and (path := self.where(words[1], env)):
            self.tested = (path, negated)

    def guard(self, pipe: Pipeline) -> tuple[str, str] | None:
        """For a pipeline that was such a test: (the file, the operator that runs what follows only if it is missing)."""
        if self.tested is None or len(pipe.commands) != 1:
            return None
        path, negated = self.tested
        return path, "&&" if negated != pipe.negated else "||"

    def fork_bomb(self, node: Compound) -> None:
        stack = [node.blocks[0]]
        while stack:
            for pipe, _ in stack.pop().items:
                names = []
                for c in pipe.commands:
                    if isinstance(c, Compound):
                        stack.extend(c.blocks)
                    elif c.words:
                        names.append("".join(p.text for p in c.words[0].parts))
                if names.count(node.name) >= 2:
                    self.hit("critical", "Runs a disk- or system-destroying command (fork bomb)")

    # -- redirections -----------------------------------------------------------------
    def redirects(self, redirs: list[Redir], env: Env, stdin: str) -> tuple[str, list[tuple[str, bool]]]:
        outs: list[tuple[str, bool]] = []
        for r in redirs:
            if r.target is None:
                continue
            if r.heredoc:
                stdin = self.joined(r.target, env)
            elif r.op == "<<<":
                stdin = self.joined(r.target, env) + "\n"
            elif r.op in ("<", "<>"):
                for f in self.expand(r.target, env):
                    self.cred_text.append(show(f))
                    stdin = self.read(f, env)
            elif r.op in (">", ">>", ">|", "&>", ">&"):
                for f in self.expand(r.target, env):
                    if r.op == ">&" and re.fullmatch(r"\d+-?|-", f):
                        continue
                    self.write(f, env, append=r.op == ">>")
                    outs.append((f, r.op == ">>"))
        return stdin, outs

    def env_lost(self, target: str, env: Env, sources: tuple[str, ...] | list[str] = (), blank: bool = False) -> None:
        """Replacing something git can't give back and nothing makes again.

        A `.env` file with values in it (`cp .env.example .env`), a settings file or document in the
        home folder (`echo x > ~/.gitconfig`), or any file that is emptied (`blank`: `: > data.csv`).
        """
        if env.remote or unknown(target):
            return
        blank = blank or [plain(s) for s in sources] == ["/dev/null"]
        for cwd in env.cwds:
            full = self.paths.resolve(plain(target), cwd)
            if not full:
                continue
            source = self.paths.resolve(plain(sources[0]), cwd) if len(sources) == 1 and not unknown(sources[0]) else None
            names = [full]
            if sources and os.path.isdir(real(full)):
                names = [posixpath.join(full, posixpath.basename(plain(s))) for s in sources]
            for name in names:
                dotenv = gitstate.env_file(posixpath.basename(name))
                inside = self.paths.in_workspace(name)
                if not inside and (self.paths.temp(name) or not self.paths.in_home(name)):
                    continue
                own = not inside and name.startswith(self.paths.home + "/") and gitstate.users_own(name[len(self.paths.home) + 1:])
                emptied = blank and not (inside and gitstate.rebuilt(posixpath.relpath(name, self.paths.workspace)))
                if not (dotenv or own or emptied) or name in self.asked:
                    continue
                # `[ -f .env ] || cp .env.example .env`: the usual first run, which copies only if there is none.
                if name in self.absent and len(sources) == 1 and "example" in posixpath.basename(plain(sources[0])):
                    continue
                path, origin = real(name), real(source) if source else None
                worth = gitstate.has_values(path, origin) if dotenv and not (own or emptied) else gitstate.has_content(path, origin)
                if not worth or gitstate.holds(path, self.written.get(path)):
                    continue
                if not self.ask_git(gitstate.recoverable, path):
                    what = "the values in it" if dotenv else "what is in it"
                    how = "Empties" if blank else "Replaces"
                    self.asked.add(name)        # one question about one file
                    self.hit("high", f"{how} {posixpath.basename(name)}, and git can't bring back {what}", checked=True)
                    return

    def overwrites(self, target: str, env: Env, sources: tuple[str, ...] | list[str] = ()) -> None:
        """Remember that the old content of `target` would be replaced (see precious.py)."""
        if env.remote or unknown(target):
            return
        for cwd in env.cwds:
            full = self.paths.resolve(plain(target), cwd)
            if not full or full in self.absent or len(self.over) >= 200:     # `[ -f x ] || cp y x`
                continue
            names = [full]
            if sources and os.path.isdir(real(full)):
                names = [posixpath.join(full, posixpath.basename(plain(s))) for s in sources]
            self.over.extend((cwd, name) for name in names)

    def write(self, target: str, env: Env, append: bool = False, edits: bool = False,
              sources: tuple[str, ...] | list[str] = ()) -> None:
        """`edits`: the program changes the file in place. `sources`: what `cp` puts there."""
        if not append and not edits:
            self.overwrites(target, env, sources)
            self.env_lost(target, env, sources)
        if not append:      # appending loses nothing
            self.note("write", env, self.paths.posix(target))
        self.acts = self.acts or plain(target) not in ("/dev/null", "/dev/stdout", "/dev/stderr")
        self.cred_text.append(show(target))
        if not env.remote and not unknown(target) and len(self.created) < 50:
            for cwd in env.cwds:
                full = self.paths.resolve(plain(target), cwd)
                if full and not os.path.lexists(real(full)):
                    self.created.append(real(full))
        for cwd in env.cwds:
            if v := self.paths.write(target, cwd):
                self.hit(v[0], f"{v[1]} ({show(target)})")
                return

    def save(self, outs: list[tuple[str, bool]], text: str, env: Env) -> None:
        for name, append in outs:
            path = self.where(name, env)
            if path:
                self.files[path] = (self.files.get(path, "") if append else "") + text
                if UN in text:
                    self.downloads.add(path)
                elif not append and not env.maybe:
                    self.downloads.discard(path)        # written over with something else

    def where(self, name: str, env: Env) -> str | None:
        return None if unknown(name) or not env.cwds else self.paths.resolve(plain(name), env.cwds[0])

    def read(self, name: str, env: Env) -> str:
        path = self.where(name, env)
        if path is None:
            return KEY if is_secret(name) else UQ
        return self.files.get(path, KEY if is_secret(path) else UN if dl.holds(self, path) else UQ)

    # -- expansion ----------------------------------------------------------------------
    def value(self, name: str, env: Env) -> str | None:
        """A variable's text; None if it isn't known."""
        if name in env.vars:
            return env.vars[name][0]
        if name == "HOME":
            return self.paths.home
        if name in ("PWD", "OLDPWD") and env.cwds and env.cwds[0]:
            return env.cwds[0]
        if name == "CLAUDE_PROJECT_DIR":
            return self.paths.workspace
        if name in TEMP_VARS:
            if env.foreign or env.remote:
                return None      # empty there, more likely than not: `"$TMPDIR/"*` would be `/*`
            # macOS sets TMPDIR for everyone, and the hook sees the same one. Only a real temp folder is taken at its word.
            folder = self.paths.posix(os.environ.get(name, ""))
            return folder if self.paths.temp(folder.rstrip("/") + "/x") == "inside" else None
        if name.isdigit() or name in "@*#":
            if env.args is None:
                return None
            if name == "#":
                return str(max(len(env.args) - 1, 0))
            if name in "@*":
                return " ".join(env.args[1:])
            return env.args[int(name)] if int(name) < len(env.args) else ("bash" if name == "0" else "")
        return _CONST.get(name)

    def var(self, part: Part, env: Env) -> str:
        name, op = part.text, part.op
        if op == "?unknown":
            return UQ
        if op.startswith("!"):
            ref = self.value(name, env)
            val = self.value(ref, env) if ref and not unknown(ref) and re.fullmatch(r"\w+", ref) else None
            return UQ if val is None else val
        val = self.value(name, env)
        if op.startswith("#"):
            if part.arg is None:
                return UQ if val is None or unknown(val) else str(len(val))
        arg = self.joined(part.arg, env, keep=True) if part.arg else ""
        if op in (":-", "-", ":=", "="):
            if name in env.vars or val or (name.isdigit() and val is not None):
                val = val or arg
            elif name in TEMP_VARS and not os.environ.get(name) and not (env.foreign or env.remote):
                val = arg
            else:
                val = None
            if op in (":=", "=") and val is not None:
                env.assign(name, plain(val))
        elif op in (":+", "+"):
            return UQ if val is None else (arg if val else "")
        elif op in (":?", "?"):
            return US if val is None else val
        if val is None:
            return UQ
        if not op or op.startswith("["):
            return val
        if KEY in val or TOKEN in val:
            return KEY if KEY in val else TOKEN
        if unknown(val):
            return UQ if val[0] in UNKNOWN else val
        glob = plain(arg)
        if len(val) > 300 and glob.count("*") > 1:
            return UQ
        if op == ":":
            nums = [n.strip() for n in glob.split(":")]
            try:
                start = int(nums[0] or 0)
                end = None if len(nums) < 2 else int(nums[1])
            except ValueError:
                return UQ
            val = val[start:]
            return val if end is None else val[:end]
        if op in ("#", "##", "%", "%%"):
            spans = range(len(val) + 1)
            fits = [n for n in spans if fnmatch.fnmatchcase(val[:n] if op[0] == "#" else val[len(val) - n:], glob)]
            if not fits:
                return val
            n = min(fits) if len(op) == 1 else max(fits)
            return val[n:] if op[0] == "#" else val[:len(val) - n]
        if op in ("/", "//"):
            old, _, new = glob.partition("/")
            if not old:
                return val
            rx = fnmatch.translate(old)
            rx = re.sub(r"\)?\\[Zz]$", "", rx).replace("(?s:", "(?:", 1)
            rx += ")" if rx.count("(") > rx.count(")") else ""
            try:
                return re.sub(rx, lambda _: new, val, count=1 if op == "/" else 0)
            except re.error:
                return UQ
        if op in ("^^", ",,", "^", ","):
            fold = str.upper if op[0] == "^" else str.lower
            return fold(val) if len(op) == 2 else fold(val[:1]) + val[1:]
        return val

    def marked(self, word: Word, env: Env) -> str:
        """The word as one string, with marks for wildcards, unknown text and word boundaries."""
        out: list[str] = []
        for p in word.parts:
            if p.kind == "lit":
                out.append(EMPTY + p.text if p.quoted else p.text)
            elif p.kind == "psub":
                text = self.seq(p.body, env.fork(), "")
                # Hand the output over as a readable "file".
                name = f"/dev/fd/psub{len(self.files)}"
                self.files[name] = text
                out.append(name)
            elif p.kind == "arith":
                self.joined(p.arg, env)
                expr = plain("".join(q.text for q in p.arg.parts)) if all(q.kind == "lit" for q in p.arg.parts) else ""
                out.append(expr.strip() if expr.strip().isdigit() else "4242")
            else:
                if p.kind == "var":
                    if p.text == "@" and p.quoted and env.args and not p.op:
                        out.append(SEP.join(EMPTY + a for a in env.args[1:]))
                        continue
                    text = self.var(p, env)
                else:
                    text = self.seq(p.body, env.fork(), "").rstrip("\n")
                out.append(EMPTY + text if p.quoted else self.split(text, env.vars.get("IFS", [""])[0]))
        text = "".join(out)
        self.tick(len(text) // 200)      # every later step reads all of it again
        if len(text) > MAX_TEXT * 4 and any(p.kind != "lit" for p in word.parts):
            raise TooComplex("text")
        return text

    @staticmethod
    def split(text: str, ifs: str = "") -> str:
        """What an unquoted expansion turns into: words are split and wildcards come alive."""
        text = text.replace(UQ, UU)
        text = re.sub(f"[{re.escape(ifs)}]+" if ifs and not unknown(ifs) else r"\s+", SEP, text)
        for ch in "*?[":
            text = text.replace(ch, mk.ACTIVE[ch])
        return text

    def joined(self, word: Word, env: Env, keep: bool = False) -> str:
        """The word as a single string, no splitting (assignments, heredocs, here-strings)."""
        text = self.marked(word, env)
        if text.startswith(TILDE):
            text = self.tilde(text, env)
        text = text.replace(EMPTY, "").replace(SEP, " ").replace(UU, UQ)
        return text if keep else plain(text)

    def tilde(self, text: str, env: Env) -> str:
        m = re.match(TILDE + r"([\w.+-]*)(?=/|$|\\)", text)
        if not m:
            return text
        who = m.group(1)
        if who in ("+", "-"):
            home = (env.cwds or [None])[0] or UQ
        else:
            home = self.paths.home if not who else ("/root" if who == "root" else posixpath.dirname(self.paths.home) + "/" + who if self.paths.home.startswith("/Users/") else "/home/" + who)
        return home + text[m.end():]

    def expand(self, word: Word, env: Env) -> list[str]:
        self.tick()
        fields = []
        for text in self.braces(self.marked(word, env)):
            for piece in text.split(SEP):
                if not piece:
                    continue
                piece = piece.replace(EMPTY, "")
                fields.append(self.tilde(piece, env))
        return fields

    def braces(self, text: str) -> list[str]:
        """{a,b} and {1..3}."""
        if mk.LBRACE not in text:
            return [text]
        start = text.find(mk.LBRACE)
        while start >= 0:
            level, cuts, end = 0, [], -1
            for i in range(start, len(text)):
                c = text[i]
                if c == mk.LBRACE:
                    level += 1
                elif c == mk.RBRACE:
                    level -= 1
                    if not level:
                        end = i
                        break
                elif c == mk.COMMA and level == 1:
                    cuts.append(i)
            if end < 0:
                break
            head, tail = text[:start], text[end + 1:]
            options: list[str] = []
            if cuts:
                edges = [start] + cuts + [end]
                options = [text[a + 1:b] for a, b in zip(edges, edges[1:])]
            elif m := re.fullmatch(r"(-?\d{1,6}|\w)\.\.(-?\d{1,6}|\w)", text[start + 1:end]):
                a, b = m.groups()
                if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                    lo, hi = int(a), int(b)
                    options = [str(n) for n in range(lo, hi + (1 if hi >= lo else -1), 1 if hi >= lo else -1)[:50]]
                elif len(a) == len(b) == 1:
                    lo, hi = ord(a), ord(b)
                    options = [chr(n) for n in range(lo, hi + (1 if hi >= lo else -1), 1 if hi >= lo else -1)[:60]]
            if options:
                self.tick(len(options))
                return [r for o in options for r in self.braces(head + o + tail)]
            start = text.find(mk.LBRACE, start + 1)
        return [text]

    # -- simple commands -----------------------------------------------------------------
    def simple(self, node: Simple, env: Env, stdin: str) -> str:
        names = sorted({n for w in node.words for n in self.names(w) if len(env.vars.get(n, ())) > 1})
        if names:       # a variable that could hold one of several values: try each
            out = ""
            choices = list(itertools.islice(itertools.product(*(env.vars[n] for n in names)), 8))
            for combo in choices:
                trial = env.fork()
                trial.vars.update({n: [v] for n, v in zip(names, combo)})
                out = self.simple(node, trial, stdin)
            return out
        for name, append, value in node.assigns:
            if isinstance(value, list):
                text = " ".join(plain(f) for w in value for f in self.expand(w, env))
            else:
                text = self.joined(value, env)
            if append and name in env.vars:
                text = env.vars[name][0] + (" " if isinstance(value, list) else "") + text
            if name in COMMAND_VARS and not unknown(text):
                self.text(text, env.fork())
            if not node.words:
                env.assign(name, text)
        fields = [f for w in node.words for f in self.expand(w, env)]
        given = {n: self.joined(v, env) for n, _, v in node.assigns if n in TEMP_VARS and isinstance(v, Word)} if fields else {}
        kept = {n: env.vars.get(n) for n in given}
        env.vars.update({n: [v] for n, v in given.items()})       # `TMPDIR=/ sh -c ...`: the child sees this one
        stdin, outs = self.redirects(node.redirs, env, stdin)
        out = ""
        if fields:
            first = node.words[0].parts
            bare = len(first) == 1 and first[0].kind == "lit" and not first[0].quoted
            if bare and fields[0] in env.aliases and env.calls < 10:
                inner = env.fork(calls=env.calls + 1)
                value = env.aliases[fields[0]]
                inner.aliases.pop(fields[0])
                tree = parse(value)
                if len(tree.items) == 1 and len(tree.items[0][0].commands) == 1 and isinstance(tree.items[0][0].commands[0], Simple):
                    lead = [f for w in tree.items[0][0].commands[0].words for f in self.expand(w, env)]
                    out = self.run(lead + fields[1:], inner, stdin, bent=True)
                else:
                    out = self.seq(tree, inner, stdin)
            else:
                ifs = next((self.joined(v, env) for n, _, v in node.assigns if n == "IFS" and isinstance(v, Word)), None)
                old = env.vars.get("IFS")
                if ifs is not None:
                    env.vars["IFS"] = [ifs]
                out = self.run(fields, env, stdin)
                if ifs is not None:
                    env.vars.pop("IFS", None)
                    if old:
                        env.vars["IFS"] = old
        elif node.redirs and not outs:      # $(<file)
            out = stdin
        elif outs:
            out = stdin if node.redirs and any(r.op in ("<", "<<<") or r.heredoc for r in node.redirs) else ""
        for name, old in kept.items():
            env.vars.pop(name, None)
            if old:
                env.vars[name] = old
        self.save(outs, out, env)
        if outs and _prints_nothing(fields):
            for name, append in outs:
                if not append:
                    self.env_lost(name, env, blank=True)
        return "" if outs else out

    def names(self, word: Word) -> list[str]:
        out = []
        for p in word.parts:
            if p.kind == "var":
                out.append(p.text)
            if p.arg:
                out.extend(self.names(p.arg))
        return out

    def run(self, fields: list[str], env: Env, stdin: str, bent: bool = False) -> str:
        """Look at one program and its final arguments. Returns what it would print, as far as that is known."""
        from .programs import run_program
        if fields and plain(fields[0]) in ("test", "["):
            self.existence_test(fields[1:-1] if plain(fields[0]) == "[" else fields[1:], env)
        self.tick()
        self.depth += 1
        if self.depth > 25:
            raise TooComplex("nesting")
        try:
            return run_program(self, fields, env, stdin, bent)
        finally:
            self.depth -= 1

    def trial(self, fields: list[str], env: Env, stdin: str) -> list[Hit]:
        """What running this would report, without reporting it."""
        kept, self.hits = self.hits, []
        asked, changes, over = set(self.asked), len(self.changes), len(self.over)
        try:
            self.run(fields, env.fork(), stdin)
            return self.hits
        finally:
            self.hits, self.asked = kept, asked
            del self.changes[changes:], self.over[over:]

    # -- files that hold code -------------------------------------------------------------
    def load(self, name: str, env: Env) -> tuple[str, bool] | None:
        """(content, is it from disk) of a script about to be run."""
        path = self.where(name, env)
        if not path:
            return None
        if path in self.files:
            return self.files[path], False
        if self.read_files and not env.remote:
            path = real(path)
            try:
                if os.path.isfile(path) and os.path.getsize(path) <= MAX_FILE:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    return (mk.clean(text), True) if "\0" not in text else None
            except OSError:
                pass
        return None

    def script(self, name: str, args: list[str], env: Env, stdin: str, kind: str = "") -> str:
        """Run a script file. One that was already on disk is reported only if it would do critical damage."""
        from .programs import run_code
        loaded = self.load(name, env)
        if not loaded:
            return UQ
        text, disk = loaded
        shebang = text.split("\n", 1)[0] if text.startswith("#!") else ""
        kind = kind or next((k for k in ("python", "node", "ruby", "perl", "php") if k in shebang), "sh")
        kept, self.hits = self.hits, []
        steps, uncalled = self.steps, dict(self.uncalled)
        outer, self.from_disk = self.from_disk, self.from_disk or disk
        try:
            inner = env.fork(args=[name] + args, calls=env.calls + 1, vars={})
            if env.calls > 6:
                return UQ
            try:
                out = self.text(text, inner, stdin) if kind == "sh" else run_code(self, kind, text, inner, stdin, args)
            except (TooComplex, RecursionError):
                if not disk:
                    raise
                out = UQ
            found = self.hits
        finally:
            self.hits, self.from_disk = kept, outer
        if disk:        # a long but ordinary script must not use up the budget for the command itself
            self.steps, self.uncalled = steps, uncalled
        self.hits.extend(h for h in found if not disk or h.checked or (h.severity == "critical" and not h.guess))
        return out


# -- decoding helpers used by the simulated filters -----------------------------------------


def decode(name: str, args: list[str], text: str) -> str | None:
    """Output of a decoder (base64 -d, xxd -r, rev, tr...) on known text; None if it can't be told."""
    if unknown(text):
        return None
    try:
        if name in ("base64", "gbase64", "base32") or (name == "openssl" and args[:1] in (["base64"], ["enc"])):
            if not any(a in ("-d", "-D", "--decode", "-di", "-id") for a in args):
                return None
            fn = base64.b32decode if name == "base32" else base64.b64decode
            raw = re.sub(r"\s", "", text)
            return fn(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
        if name == "xxd" and any(a.startswith("-") and "r" in a for a in args):
            return binascii.unhexlify(re.sub(r"[^0-9A-Fa-f]", "", text)).decode("utf-8", "replace")
        if name == "rev":
            return "\n".join(line[::-1] for line in text.split("\n"))
        if name == "tr":
            ops = [plain(a) for a in args if not re.fullmatch(r"-[cdsCt]+", a)]
            sets = [_tr_set(o) for o in ops]
            if any("d" in a for a in args if re.fullmatch(r"-[cdsCt]+", a)) and sets:
                return "".join(c for c in text if c not in sets[0])
            if len(sets) == 2 and sets[1]:
                a, b = sets
                b = b + b[-1] * max(0, len(a) - len(b))
                return text.translate({ord(x): y for x, y in zip(a, b)})
        if name == "sed":
            exprs = [a for a in args if not a.startswith("-")]
            m = re.fullmatch(r"s(.)(.*?)\1(.*?)\1([gi]*)", plain(exprs[0]), re.S) if len(exprs) == 1 else None
            if m and not re.search(r"[*+?{(|]", m.group(2)):      # plain text only: a repeat could take forever
                new = re.sub(r"\\(\W)", r"\1", m.group(3))
                return re.sub(m.group(2), lambda _: new, text, count=0 if "g" in m.group(4) else text.count("\n") + 1)
    except (ValueError, binascii.Error, re.error, IndexError):
        return None
    return None


def _tr_set(spec: str) -> str:
    spec = ansi_c(spec).replace("[:lower:]", "a-z").replace("[:upper:]", "A-Z").replace("[:space:]", " \t\n").replace("[:digit:]", "0-9")
    out, i = "", 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-" and ord(spec[i]) <= ord(spec[i + 2]):
            out += "".join(chr(c) for c in range(ord(spec[i]), min(ord(spec[i + 2]), ord(spec[i]) + 300) + 1))
            i += 3
        else:
            out += spec[i]
            i += 1
    return out


def printf(args: list[str]) -> str:
    if not args:
        return ""
    if args[0] == "-v":
        return ""
    if args[0] == "--":
        args = args[1:]
    fmt, rest = ansi_c(plain(args[0])), args[1:]
    out: list[str] = []
    for _ in range(50):
        used = False

        def fill(m: re.Match[str]) -> str:
            nonlocal used, rest
            if m.group(1) == "%":
                return "%"
            used = True
            arg, rest = (rest[0], rest[1:]) if rest else ("", [])
            arg = plain(arg)
            if m.group(1) == "b":
                return ansi_c(arg)
            if m.group(1) == "c":
                return arg[:1]
            if m.group(1) in "xXo" and arg.isdigit():
                return format(int(arg), m.group(1))
            if m.group(1) in "di":
                return arg or "0"
            return arg
        out.append(re.sub(r"%[-+ #0]*[\d*]*(?:\.\d+)?([%sbcdiuxXofeEgGq])", fill, fmt))
        if not rest or not used:
            break
    return "".join(out)
