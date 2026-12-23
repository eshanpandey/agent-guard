"""A small, forgiving parser for POSIX/Bash command lines, with the zsh forms people type on a Mac.

It keeps what the rules need (words with their quoting, pipelines, redirections, heredocs, loops,
functions, substitutions) and skips what they don't. It accepts more than Bash does, because reading
too much is safer here than giving up. Only an unterminated quote or bracket is an error: a real
shell would refuse to run that command too.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import lazyre as re
from .marks import ACTIVE, TILDE, UQ, UU
from .powershell import flatten


class Unterminated(Exception):
    """A quote, bracket or block never closes. `done` holds the complete lines before it."""

    def __init__(self, what: str) -> None:
        super().__init__(what)
        self.done: Seq | None = None


@dataclass
class Part:
    kind: str                      # lit, var, sub (command), psub (process), arith
    text: str = ""                 # literal text or variable name
    quoted: bool = False
    op: str = ""                   # parameter-expansion operator, e.g. ":-"
    arg: "Word | None" = None      # its operand, or the inside of $(( ))
    body: "Seq | None" = None


@dataclass
class Word:
    parts: list[Part] = field(default_factory=list)


@dataclass
class Redir:
    op: str
    target: Word | None = None
    heredoc: bool = False


@dataclass
class Simple:
    assigns: list[tuple[str, bool, "Word | list[Word]"]] = field(default_factory=list)
    words: list[Word] = field(default_factory=list)
    redirs: list[Redir] = field(default_factory=list)


@dataclass
class Compound:
    kind: str                      # group, subshell, if, loop, for, case, func, test
    blocks: list["Seq"] = field(default_factory=list)
    name: str = ""
    words: list[Word] = field(default_factory=list)
    redirs: list[Redir] = field(default_factory=list)


@dataclass
class Pipeline:
    commands: list["Simple | Compound"]
    negated: bool = False       # `! command`


@dataclass
class Seq:
    items: list[tuple[Pipeline, str]] = field(default_factory=list)   # (pipeline, operator after it)


_PLAIN_RUN = re.compile(r"[^\s;|&<>()'\"\\$`*?\[{},~#@!+\ue000]+")
_DQ_RUN = re.compile(r'[^"\\$`]+')
_NAME = re.compile(r"[A-Za-z_]\w*")
_ASSIGN = re.compile(r"([A-Za-z_]\w*)(\[[^\]\n]*\])?(\+?)=")
_FUNC = re.compile(r"([A-Za-z_:.][\w:.-]*)[ \t]*\([ \t]*\)")
_REDIR = re.compile(r"(?:\d+|\{\w+\}|&)?(<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)")
_RESERVED = re.compile(r"(if|then|elif|else|fi|while|until|do|done|for|select|foreach|end|always|case|esac|function|in|\{|\}|!|\[\[)(?=[\s;|&()<>]|$)")
_PARAM_OP = re.compile(r":[-=?+]|[-=?+]|##?|%%?|//|/|\^\^?|,,?|@|:")
_ANSI = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)", re.S)
_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}
MAX_DEPTH = 40
SHORT = "\0short"        # in a list's stop words: a command right after a finished one, with no `;`, also ends it
_FOREACH = re.compile(r"foreach[ \t]+\w+[ \t]*\(")


def ansi_c(text: str) -> str:
    """Decode $'...' and echo -e escapes."""
    def sub(m: re.Match[str]) -> str:
        e = m.group(1)
        if e[0] in "xuU" and len(e) > 1:
            code = int(e[1:], 16)
            return chr(code) if code < 0x110000 else "?"
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        if e[0] == "c" and len(e) > 1:
            return chr(ord(e[1]) & 0x1F)
        return _ESC.get(e, e if e in "\\'\"?" else "\\" + e)
    return _ANSI.sub(sub, text)


class Parser:
    def __init__(self, text: str, powershell: bool = False, depth: int = 0) -> None:
        self.s = text
        self.n = len(text)
        self.i = 0
        self.ps = powershell
        self.depth = depth
        self.pending: list[tuple[Redir, str, bool, bool]] = []
        self.braces = 0      # open `{` blocks: zsh lets `}` end one without a `;` before it

    def parse(self) -> Seq:
        return self.seq(frozenset(), None, top=True)

    # -- small helpers -------------------------------------------------------
    def at(self, token: str) -> bool:
        return self.s.startswith(token, self.i)

    def nested(self, text: str) -> "Parser":
        if self.depth + 1 > MAX_DEPTH:
            raise RecursionError("shell nesting")
        return Parser(text, self.ps, self.depth + 1)

    def blanks(self) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r":
                self.i += 1
            elif c == "\\" and self.s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                end = self.s.find("\n", self.i)
                self.i = self.n if end < 0 else end
            else:
                return

    def newline(self) -> None:
        self.i += 1
        pending, self.pending = self.pending, []
        for redir, delim, quoted, strip in pending:
            lines = []
            while self.i < self.n:
                end = self.s.find("\n", self.i)
                end = self.n if end < 0 else end
                line = self.s[self.i:end]
                self.i = min(end + 1, self.n)
                if strip:
                    line = line.lstrip("\t")
                if line.rstrip("\r") == delim or (line.strip() == delim and strip):
                    break
                lines.append(line)
            body = "\n".join(lines) + ("\n" if lines else "")
            if quoted:
                redir.target = Word([Part("lit", body, True)])
            else:
                redir.target = self.nested(body).heredoc_word()

    def gap(self) -> None:
        """Skip blanks, comments and newlines (where a command may continue)."""
        while True:
            self.blanks()
            if self.i < self.n and self.s[self.i] == "\n":
                self.newline()
            else:
                return

    def reserved(self) -> str:
        m = _RESERVED.match(self.s, self.i)
        return m.group(1) if m else ""

    def arith_end(self, start: int) -> int | None:
        """End of `((...))`, or None when the two brackets close apart: then it is a nested subshell."""
        level, j = 2, start + 2
        while j < self.n:
            c = self.s[j]
            if c == "(":
                level += 1
            elif c == ")":
                level -= 1
                if level == 1:
                    return j + 2 if self.s.startswith("))", j) else None
            j += 1
        return None

    # -- lists and pipelines ---------------------------------------------------
    def seq(self, stops: frozenset[str], close: str | None, top: bool = False) -> Seq:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise RecursionError("shell nesting")
        out = Seq()
        complete = 0       # items on finished lines: those run even if a later line is broken
        try:
            while True:
                before = self.i
                self.blanks()
                if self.i >= self.n:
                    if close or stops:
                        raise Unterminated(close or "/".join(sorted(stops)))
                    if self.pending:
                        self.newline()
                    break
                c = self.s[self.i]
                if c == "\n":
                    self.newline()
                    complete = len(out.items)
                    continue
                if close and c == close:
                    break
                if ";;" in stops and self.at(";;") or ";;" in stops and self.at(";&"):
                    break
                if c in ";&":
                    self.i += 1
                    continue
                if c in ")|":          # stray operator: a syntax error in Bash; skip it and keep reading
                    self.i += 1
                    continue
                if self.reserved() in stops:
                    break
                pipe = self.pipeline()
                self.blanks()
                op = ""
                for token in ("&&", "||", ";;", ";&", ";", "&", "\n"):
                    if self.at(token):
                        op = token
                        break
                if op in ("&&", "||"):
                    self.i += 2
                    self.gap()
                elif op in (";", "&"):
                    self.i += 1
                out.items.append((pipe, op))
                if not op and SHORT in stops and self.i > before and not self.reserved() in stops and self.i < self.n and self.s[self.i] not in ")|":
                    break
                if self.i == before:
                    self.i += 1
        except Unterminated as err:
            if top:
                err.done = Seq(out.items[:complete])
            raise
        finally:
            self.depth -= 1
        return out

    def pipeline(self) -> Pipeline:
        cmds, negated = [], False
        while True:
            self.blanks()
            while self.reserved() == "!":
                self.i += 1
                negated = not negated
                self.blanks()
            cmds.append(self.command())
            self.blanks()
            if self.at("||") or not self.at("|"):
                return Pipeline(cmds, negated)
            self.i += 2 if self.at("|&") else 1
            self.gap()

    # -- commands -------------------------------------------------------------
    def command(self) -> Simple | Compound:
        node: Compound | None = None
        word = self.reserved()
        if self.at("(("):
            end = self.arith_end(self.i)
            if end:
                inner = self.nested(self.s[self.i + 2:end - 2]).heredoc_word()
                self.i = end
                node = Compound("test", words=[inner])
        if node is None and self.at("("):
            self.i += 1
            node = Compound("subshell", [self.seq(frozenset(), ")")])
            self.i += 1
        elif word == "{":
            node = Compound("group", [self.brace_block()])
            self.blanks()
            if self.reserved() == "always":      # zsh: { try } always { clean up }
                self.i += 6
                self.gap()
                if self.reserved() == "{":
                    node.blocks.append(self.brace_block())
        elif word == "if":
            node = self.if_block()
        elif word in ("while", "until"):
            self.i += len(word)
            cond = self.seq(frozenset(("do", SHORT)), None)
            if self.reserved() == "do":
                self.i += 2
                node = Compound("loop", [cond, self.seq(frozenset(("done",)), None)])
                self.i += 4
            else:
                node = Compound("loop", [cond, self.short_body()])
        elif word in ("for", "select") or word == "foreach" and _FOREACH.match(self.s, self.i) and not self.ps:
            node = self.for_loop(word)
        elif word == "case":
            node = self.case()
        elif word == "[[":
            node = self.double_bracket()
        elif word == "function":
            self.i += 8
            self.blanks()
            m = re.compile(r"[^\s(){}]+").match(self.s, self.i)
            if m:
                self.i = m.end()
                self.blanks()
                if p := re.compile(r"\(\s*\)").match(self.s, self.i):
                    self.i = p.end()
                node = self.function_body(m.group(0))
        elif node is None and (m := _FUNC.match(self.s, self.i)):
            self.i = m.end()
            node = self.function_body(m.group(1))
        if node is None:
            return self.simple()
        while True:
            self.blanks()
            if not self.redirect(node.redirs):
                return node

    def brace_block(self) -> Seq:
        self.i += 1
        self.braces += 1
        try:
            body = self.seq(frozenset("}"), None)
        finally:
            self.braces -= 1
        self.i += 1
        return body

    def short_body(self) -> Seq:
        """The body of a zsh `if` or loop written without then, do or fi: one command or a `{ block }`."""
        return Seq([(self.pipeline(), "")])

    def if_block(self) -> Compound:
        node = Compound("if")
        word = "if"
        while word != "fi":
            self.i += len(word)
            condition = word in ("if", "elif")
            node.blocks.append(self.seq(frozenset(("then", "elif", "else", "fi") + ((SHORT,) if condition else ())), None))
            word = self.reserved()
            if condition and word not in ("then", "elif", "else", "fi"):      # zsh: if [[ x ]] { a } elif [[ y ]] { b } else { c }
                node.blocks.append(self.short_body())
                self.blanks()
                word = self.reserved()
                if word == "else":
                    self.i += 4
                    self.gap()
                    node.blocks.append(self.short_body())
                if word != "elif":
                    return node
        self.i += 2
        return node

    def function_body(self, name: str) -> Compound:
        self.gap()
        return Compound("func", [Seq([(Pipeline([self.command()]), "")])], name=name)

    def for_loop(self, word: str) -> Compound:
        self.i += len(word)
        self.blanks()
        node = Compound("for")
        short = False
        if self.at("(("):
            end = self.s.find("))", self.i)
            if end < 0:
                raise Unterminated("))")
            self.i = end + 2
        else:
            if m := _NAME.match(self.s, self.i):
                node.name = m.group(0)
                self.i = m.end()
            self.gap()
            if self.at("("):              # zsh: for x (a b c) command
                short = True
                self.i += 1
                while True:
                    self.gap()
                    if self.i >= self.n:
                        raise Unterminated(")")
                    if self.at(")"):
                        self.i += 1
                        break
                    start = self.i
                    node.words.append(self.word())
                    if self.i == start:
                        self.i += 1
            elif self.reserved() == "in":
                self.i += 2
                while True:
                    self.blanks()
                    if self.i >= self.n or self.s[self.i] in ";\n&|)":
                        break
                    start = self.i
                    node.words.append(self.word())
                    if self.i == start:
                        self.i += 1
            else:
                node.words.append(Word([Part("var", "@", True)]))
        while True:
            self.gap()
            if self.at(";"):
                self.i += 1
            else:
                break
        if self.reserved() == "do":
            self.i += 2
            node.blocks.append(self.seq(frozenset(("done",)), None))
            self.i += 4
        elif self.reserved() == "{":
            node.blocks.append(self.brace_block())
        elif word == "foreach":
            node.blocks.append(self.seq(frozenset(("end",)), None))
            self.i += 3
        elif short:
            node.blocks.append(self.short_body())
        return node

    def case(self) -> Compound:
        self.i += 4
        self.blanks()
        node = Compound("case", words=[self.word()])
        self.gap()
        if self.reserved() == "in":
            self.i += 2
        while True:
            self.gap()
            if self.i >= self.n:
                raise Unterminated("esac")
            if self.reserved() == "esac":
                self.i += 4
                return node
            if self.at("("):
                self.i += 1
            while self.i < self.n and not self.at(")"):
                start = self.i
                self.blanks()
                if self.i < self.n and self.s[self.i] not in ")|\n":
                    self.word()
                if self.at("|") or self.at("\n"):
                    self.i += 1
                if self.i == start:
                    self.i += 1
            self.i += 1
            node.blocks.append(self.seq(frozenset((";;", "esac")), None))
            for token in (";;&", ";;", ";&"):
                if self.at(token):
                    self.i += len(token)
                    break

    def double_bracket(self) -> Compound:
        self.i += 2
        node = Compound("test")
        while True:
            self.gap()
            if self.i >= self.n:
                raise Unterminated("]]")
            if self.at("]]"):
                self.i += 2
                return node
            start = self.i
            if self.s[self.i] not in ";|&<>()":
                node.words.append(self.word())
            if self.i == start:
                self.i += 1

    def simple(self) -> Simple:
        cmd = Simple()
        while True:
            self.blanks()
            if self.i >= self.n or self.s[self.i] in ";|)\n":
                return cmd
            if self.redirect(cmd.redirs):
                continue
            c = self.s[self.i]
            if c == "&":
                return cmd
            if c == "}" and self.braces and cmd.words and self.reserved() == "}":
                return cmd
            if c == "(":              # syntax error in Bash; read past it
                self.i += 1
                continue
            if not cmd.words and (m := _ASSIGN.match(self.s, self.i)):
                self.i = m.end()
                name, append = m.group(1), bool(m.group(3))
                if self.at("("):
                    self.i += 1
                    items = []
                    while True:
                        self.gap()
                        if self.i >= self.n:
                            raise Unterminated(")")
                        if self.at(")"):
                            self.i += 1
                            break
                        start = self.i
                        if self.s[self.i] not in ";|&<>(":
                            items.append(self.word())
                        if self.i == start:
                            self.i += 1
                    cmd.assigns.append((name, append, items))
                else:
                    cmd.assigns.append((name, append, self.word()))
                continue
            start = self.i
            cmd.words.append(self.word())
            if self.i == start:
                self.i += 1

    def redirect(self, into: list[Redir]) -> bool:
        m = _REDIR.match(self.s, self.i)
        if not m or self.s.startswith(("<(", ">("), m.start(1)):
            return False
        op = m.group(1)
        if m.group(0)[0] == "&" and op not in (">", ">>"):
            return False
        self.i = m.end()
        self.blanks()
        redir = Redir(op)
        if op in ("<<", "<<-"):
            start = self.i
            word = self.word()
            raw = self.s[start:self.i]
            delim = "".join(p.text for p in word.parts)
            for plain, mark in ACTIVE.items():
                delim = delim.replace(mark, plain)
            redir.heredoc = True
            self.pending.append((redir, delim, any(q in raw for q in "'\"\\"), op == "<<-"))
        else:
            redir.target = self.word()
        into.append(redir)
        return True

    # -- words ------------------------------------------------------------------
    def word(self) -> Word:
        out: list[Part] = []
        buf: list[str] = []
        start = self.i
        windows = False

        def flush() -> None:
            if buf:
                out.append(Part("lit", "".join(buf)))
                buf.clear()

        while self.i < self.n:
            m = _PLAIN_RUN.match(self.s, self.i)
            if m:
                buf.append(m.group(0))
                self.i = m.end()
                continue
            c = self.s[self.i]
            if c in " \t\r\n;|&":
                break
            if c in "<>":
                if self.s.startswith("(", self.i + 1):
                    self.i += 2
                    flush()
                    out.append(Part("psub", body=self.seq(frozenset(), ")")))
                    self.i += 1
                    continue
                break
            if c == ")":
                break
            if c == "(":
                if self.i > start and self.s[self.i - 1] in "@?!+*":      # extended glob, e.g. !(keep)
                    end = self.s.find(")", self.i)
                    if end < 0:
                        raise Unterminated(")")
                    if buf:
                        buf[-1] = buf[-1][:-1]
                    buf.append(ACTIVE["*"])
                    self.i = end + 1
                    continue
                break
            if c == "'":
                end = self.s.find("'", self.i + 1)
                if end < 0:
                    raise Unterminated("'")
                flush()
                out.append(Part("lit", self.s[self.i + 1:end], True))
                self.i = end + 1
            elif c == '"':
                flush()
                self.i += 1
                out.extend(self.double_quoted('"'))
            elif c == "\\" and not self.ps:
                nxt = self.s[self.i + 1:self.i + 2]
                if windows or (re.fullmatch(r"[A-Za-z]:", "".join(buf)) and not out and (nxt.isalnum() or nxt == "*")):
                    windows = True        # C:\Users: Bash eats the backslashes, but the intent is a path
                    buf.append("\\")
                    self.i += 1
                    continue
                self.i += 2
                if nxt and nxt != "\n":
                    flush()
                    out.append(Part("lit", nxt, True))
            elif c == "`" and self.ps:
                flush()
                out.append(Part("lit", self.s[self.i + 1:self.i + 2], True))
                self.i += 2
            elif c in "$`":
                flush()
                out.extend(self.dollar(False))
            elif c == "~" and self.i == start:
                buf.append(TILDE)
                self.i += 1
            elif c == UQ:
                buf.append(UU)
                self.i += 1
            else:
                buf.append(ACTIVE.get(c, c))
                self.i += 1
        flush()
        return Word(out)

    def double_quoted(self, close: str) -> list[Part]:
        out = [Part("lit", "", True)]
        while True:
            if self.i >= self.n:
                if close == "":
                    return out
                raise Unterminated('"')
            if m := _DQ_RUN.match(self.s, self.i):
                out.append(Part("lit", m.group(0), True))
                self.i = m.end()
                continue
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                if close:
                    return out
                out.append(Part("lit", '"', True))
            elif c == "\\" and not self.ps:
                nxt = self.s[self.i + 1:self.i + 2]
                self.i += 2
                if nxt != "\n":
                    out.append(Part("lit", nxt if nxt in '$`\\"' and (nxt != '"' or close) else "\\" + nxt, True))
            elif c == "\\":
                out.append(Part("lit", "\\", True))
                self.i += 1
            elif c == "`" and self.ps:
                out.append(Part("lit", self.s[self.i + 1:self.i + 2], True))
                self.i += 2
            else:
                out.extend(self.dollar(True))

    def heredoc_word(self) -> Word:
        """The whole text read like the inside of double quotes."""
        return Word(self.double_quoted(""))

    def dollar(self, quoted: bool) -> list[Part]:
        s, i = self.s, self.i
        if s[i] == "`":
            j = i + 1
            while j < self.n and s[j] != "`":
                j += 2 if s[j] == "\\" else 1
            if j >= self.n:
                raise Unterminated("`")
            self.i = j + 1
            inner = re.sub(r"\\([`\\$])", r"\1", s[i + 1:j])
            return [Part("sub", quoted=quoted, body=self.nested(inner).parse())]
        nxt = s[i + 1:i + 2]
        if nxt == "'" and not quoted:
            j = i + 2
            while j < self.n and s[j] != "'":
                j += 2 if s[j] == "\\" else 1
            if j >= self.n:
                raise Unterminated("'")
            self.i = j + 1
            return [Part("lit", ansi_c(s[i + 2:j]), True)]
        if nxt == '"' and not quoted:
            self.i += 2
            return self.double_quoted('"')
        if s.startswith("$((", i):
            j = self.arith_end(i + 1)
            if j:
                self.i = j
                return [Part("arith", quoted=quoted, arg=self.nested(s[i + 3:j - 2]).heredoc_word())]
        if nxt == "(":
            self.i += 2
            body = self.seq(frozenset(), ")")
            self.i += 1
            return [Part("sub", quoted=quoted, body=body)]
        if nxt == "{":
            return [self.param(quoted)]
        if m := _NAME.match(s, i + 1):
            self.i = m.end()
            return [Part("var", m.group(0), quoted)]
        if nxt and nxt in "@*#?$!-0123456789_":
            self.i += 2
            return [Part("var", nxt, quoted)]
        self.i += 1
        return [Part("lit", "$", True)]

    def param(self, quoted: bool) -> Part:
        """${name}, ${name:-default}, ${name:0:1}, ${#name}, ${!name}, ${name[0]}..."""
        s, j, level = self.s, self.i + 2, 1
        while j < self.n and level:
            c = s[j]
            if c == "\\":
                j += 1
            elif c == "'" and not quoted:
                j = s.find("'", j + 1)
                if j < 0:
                    raise Unterminated("'")
            elif c == "{":
                level += 1
            elif c == "}":
                level -= 1
            j += 1
        if level:
            raise Unterminated("}")
        inner = s[self.i + 2:j - 1]
        self.i = j
        prefix = ""
        if inner[:1] in "#!" and len(inner) > 1:
            prefix, inner = inner[0], inner[1:]
        m = re.match(r"([A-Za-z_]\w*|\d+|[@*#?$!-])(\[[^\]]*\])?", inner)
        if not m:
            return Part("var", "", quoted, op="?unknown")
        rest = inner[m.end():]
        name = m.group(1)
        if prefix:
            return Part("var", name, quoted, op=prefix + rest)
        index = (m.group(2) or "")
        if not rest:
            return Part("var", name, quoted, op=index)
        op = _PARAM_OP.match(rest)
        if not op:
            return Part("var", name, quoted, op="?unknown")
        sub = self.nested(rest[op.end():])
        parts = sub.double_quoted("") if quoted else sub.loose_word()
        return Part("var", name, quoted, op=op.group(0), arg=Word(parts))

    def loose_word(self) -> list[Part]:
        """Everything up to the end as one word; spaces and operators are plain text."""
        out: list[Part] = []
        while self.i < self.n:
            start = self.i
            out.extend(self.word().parts)
            if self.i == start or (self.i < self.n and self.s[self.i] in " \t\r\n;|&<>()"):
                out.append(Part("lit", self.s[self.i:self.i + 1]))
                self.i += 1
        return out


def parse(text: str, powershell: bool = False) -> Seq:
    return Parser(flatten(text) if powershell else text, powershell).parse()
