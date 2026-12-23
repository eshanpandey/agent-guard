"""Find shell commands hidden inside other commands.

Agents (and attackers) rarely write `rm -rf /home/me` on its own line. They write
`bash -c '...'`, `python3 -c "shutil.rmtree(...)"`, `echo '...' | sh`, or pipe a heredoc into an
interpreter. `embedded_scripts` pulls those inner commands out so the same rules can check them.
Stdlib only, no execution: this is text matching, so it is a best effort and says so in the docs.
"""

from __future__ import annotations

from . import lazyre as re

_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1([^\n]*)\n(.*?)(?:\n[ \t]*\2[ \t]*(?=\n|$)|\Z)", re.DOTALL)
_SHELL = r"(?:sh|bash|zsh|dash|ksh)"
_INTERP = r"(?:python[\d.]*|node|deno|bun|ruby|perl|php)"
_Q = r"""(?:'([^']*)'|"((?:[^"\\]|\\.)*)")"""

_SHELL_C = re.compile(rf"(?<![\w./-]){_SHELL}\s+(?:-\w+\s+)*-c\s+{_Q}")
_EVAL = re.compile(rf"(?<![\w./-])eval\s+{_Q}")
_ECHO_PIPE = re.compile(rf"(?<![\w./-])(?:echo|printf)\s+(?:-\w+\s+)*{_Q}\s*\|\s*(?:sudo\s+)?{_SHELL}\b")
_HERE_STRING = re.compile(rf"(?<![\w./-]){_SHELL}\s+<<<\s*{_Q}")
_INLINE_CODE = re.compile(rf"(?<![\w./-]){_INTERP}\b[^\n;|&]*?\s-[cerE]\s+{_Q}")
_INTERP_WORD = re.compile(rf"(?<![\w.-]){_INTERP}\b")
_SHELL_WORD = re.compile(rf"(?<![\w.-]){_SHELL}\b")

_LITERAL = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\]|\\(?=\1))*)\1""", re.DOTALL)
_ALIAS = re.compile(r"\b(?:rmtree|rm_rf|rmSync)\s+as\s+(\w+)")
_DELETE_CALL = r"\b(?:\w+\.)?(?:rmtree|rm_rf|rm_r|rm_f|rmSync|rmdirSync|unlinkSync|removedirs)|\bos\.(?:remove|unlink|rmdir)|\bunlink|\bfs\.(?:rm|rmdir|unlink)"
_LIST_CMD = re.compile(r"\[\s*['\"](?:git|rm|mv|dd|sudo)['\"]\s*(?:,\s*['\"][^'\"]*['\"]\s*)+\]")
_COMMAND_WORD = re.compile(r"\b(?:rm|git|mv|dd|mkfs|sudo)\s")


def _quoted(m: re.Match[str]) -> str:
    return next(g for g in m.groups() if g is not None).replace('\\"', '"')


def _code_to_shell(code: str) -> list[str]:
    out: list[str] = []
    if "shutil" not in code and "rmtree" in code:
        code = code.replace("rmtree", "_unknown_rmtree")  # only shutil's rmtree is the stdlib deleter
    names = _DELETE_CALL
    aliases = _ALIAS.findall(code)
    if aliases:
        names += "|" + "|".join(rf"\b{re.escape(a)}" for a in aliases)
    call = re.compile(rf"(?:{names})\s*\(?\s*(?:\w+\s*=\s*)?((?:(['\"])(?:[^'\"\\]|\\.)*?\2)(?:\s*\+\s*(['\"])(?:[^'\"\\]|\\.)*?\3)*)")
    for m in call.finditer(code):
        path = "".join(lit[1] for lit in _LITERAL.findall(m.group(1)))
        if path:
            out.append("rm -rf " + repr(path))
    for lit in _LITERAL.findall(code):
        if _COMMAND_WORD.search(lit[1]):
            out.append(lit[1])
    for m in _LIST_CMD.finditer(code):
        out.append(" ".join(x[1] for x in _LITERAL.findall(m.group(0))))
    return out


def embedded_scripts(cmd: str) -> list[str]:
    """Shell snippets hidden inside `cmd`, ready to be checked like any other command."""
    found: list[str] = []
    for rx in (_SHELL_C, _EVAL, _ECHO_PIPE, _HERE_STRING):
        for m in rx.finditer(cmd):
            found.append(_quoted(m))
    for m in _INLINE_CODE.finditer(cmd):
        found.extend(_code_to_shell(_quoted(m)))
    for m in _HEREDOC.finditer(cmd):
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        consumer = cmd[line_start:m.start()] + m.group(3)
        rest = cmd[m.end():m.end() + 200]
        piped = bool(re.search(r"\|&?\s*(?:#.*)?$", m.group(3)))
        body = m.group(4)
        for ctx in ([consumer] + ([rest] if piped else [])):
            if _SHELL_WORD.search(ctx):
                found.append(body)
            if _INTERP_WORD.search(ctx):
                found.extend(_code_to_shell(body))
    # Snippets can nest (bash -c "python3 -c '...'"): one more pass over what was found.
    nested: list[str] = []
    for s in found:
        if s != cmd and any(w in s for w in ("-c", "-e", "<<", "eval", "|")):
            nested.extend(x for x in embedded_scripts(s) if x != s)
    return found + nested
