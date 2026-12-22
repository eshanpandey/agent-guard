"""Rewrite PowerShell (and cmd.exe) control flow as the plain list of commands the shell parser reads.

`if (Test-Path $d) { Remove-Item $d }` becomes `Remove-Item $d` on a line of its own, `$d = "x"` becomes
`d="x"`, and script blocks are laid out one after another. Which branch runs doesn't matter here:
every command that could run is judged.
"""

from __future__ import annotations

import re

_CONDITION = re.compile(r"(?i)(?:if|elseif|while|until|switch)\s*(?=\()")
_CMD_IF = re.compile(r"(?i)if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:\"[^\"]*\"|\S+)|defined\s+\S+|errorlevel\s+\d+|\S+==\S+)\s+")
_FOREACH = re.compile(r"(?i)foreach\s*\(\s*\$(\w+)\s+in\s+")
_OPENER = re.compile(r"(?i)(?:(?:else|try|finally|do|begin|process|end)\s*(?=\{)|catch\b[^{\n]*(?=\{)|(?:function|filter)\s+[\w:-]+\s*(?:\([^)]*\))?\s*(?=\{))")
_FOR = re.compile(r"(?i)(?:for|param)\s*(?=\()")
_ASSIGN = re.compile(r"\$(?:script:|global:|local:)?(\w+)\s*=(?!=)\s*", re.I)
_CALL = re.compile(r"(?:&|\.)\s*(?=[\"'$\w])")
_VAR = re.compile(r"\$(?:\{(env:)?(\w+)\}|(env:)?(\w+))(\\?)", re.I)
_WORD = re.compile(r"[\w?%][\w-]*")
_ACTS = re.compile(r"(?i)\b(?:remove-|clear-|stop-|invoke-|rm|del|rd|rmdir|erase|ri)\b")
_KEEPS = {"where-object", "where", "?", "select-object", "select", "sort-object", "sort", "measure-object", "group-object"}
_EACH = {"foreach-object", "foreach", "%"}
_HOME = {"userprofile", "homepath", "home"}


def _var(m: re.Match[str]) -> str:
    env, name = m.group(1) or m.group(3), (m.group(2) or m.group(4)).lower()
    if (env and name in _HOME) or name == "home":       # $HOME can't be reassigned, whatever the case
        new = "$HOME"
    elif env and name in ("temp", "tmp"):
        new = "/tmp"
    elif name == "pwd":
        new = "$PWD"
    else:
        return "${" + ("env_" if env else "") + name + "}" + m.group(5)
    return new + ("/" if m.group(5) else "")


def _string(s: str, i: int) -> int:
    """End of the string that starts at `i`; the end of the text if it never closes."""
    quote, j = s[i], i + 1
    while j < len(s):
        if quote == '"' and s[j] == "`":
            j += 2
        elif s[j] == quote:
            if s[j + 1:j + 2] != quote or s[i:j + 1] in ('""', "''"):
                return j + 1
            j += 2
        else:
            j += 1
    return len(s)


def _match(s: str, i: int) -> int:
    """Index just after the bracket that closes the one at `i`."""
    pairs, stack = {"(": ")", "{": "}", "[": "]"}, []
    while i < len(s):
        c = s[i]
        if c in "'\"":
            i = _string(s, i)
            continue
        if c == "`":
            i += 1
        elif c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return len(s)


def _statement(s: str, i: int) -> int:
    """End of the statement that starts at `i`."""
    while i < len(s) and s[i] not in ";\n}":
        i = _string(s, i) if s[i] in "'\"" else _match(s, i) if s[i] in "({[" else i + (2 if s[i] == "`" else 1)
    return min(i, len(s))


def flatten(s: str, depth: int = 0) -> str:
    if depth > 20:
        raise RecursionError("script blocks")
    out: list[str] = []
    later: list[str] = []
    i, start, first = 0, True, ""
    while i < len(s):
        c = s[i]
        if s.startswith("<#", i):
            end = s.find("#>", i)
            i = len(s) if end < 0 else end + 2
            continue
        if c == "@" and s[i + 1:i + 2] in ("'", '"') and s[i + 2:i + 3] in ("\n", "\r"):       # here-string: text
            end = s.find("\n" + s[i + 1] + "@", i)
            out.append("''")
            i, start = len(s) if end < 0 else end + 3, False
            continue
        if c == "@" and s[i + 1:i + 2] == "{":
            out.append("''")
            i, start = _match(s, i + 1), False
            continue
        if c == "@" and s[i + 1:i + 2] == "(":
            i += 1
            continue
        if s.startswith("&&", i):       # not the call operator `&`
            out.append("&&")
            i, start, first = i + 2, True, ""
            continue
        if start:
            if m := _FOREACH.match(s, i):
                end = _match(s, s.index("(", i))
                out.append(f"{m.group(1).lower()}={_value(s[m.end():end - 1], depth)}\n")
                i = end
                continue
            if m := _CONDITION.match(s, i):
                end = _match(s, m.end())
                if _ACTS.search(s[m.end():end]):
                    out.append(flatten(s[m.end() + 1:end - 1], depth + 1) + "\n")
                i = end
                continue
            if m := _FOR.match(s, i):
                i = _match(s, m.end())
                continue
            if m := _OPENER.match(s, i) or _CMD_IF.match(s, i) or _CALL.match(s, i):
                i = m.end()
                continue
            if m := _ASSIGN.match(s, i):
                end = _statement(s, m.end())
                name = m.group(1).lower()
                if name != "home":
                    out.append(f"{name}={_value(s[m.end():end], depth)}")
                i, start = end, False
                continue
        if c in "{}":
            if c == "{" and first in _KEEPS | _EACH:
                end = _match(s, i)
                if first in _EACH:
                    later.append(flatten(s[i + 1:end - 1], depth + 1))
                i = end
                continue
            out.append("\n")
            i, start, first = i + 1, True, ""
        elif c in ";\n|&(":
            out.append(c)
            i, start, first = i + 1, True, ""
        elif c in "'\"":
            end = _string(s, i)
            text = s[i:end]
            out.append(_VAR.sub(_var, text) if c == '"' else text)
            i, start, first = end, False, first or text
        elif c == "$" and (m := _VAR.match(s, i)):
            out.append(_var(m))
            i, start, first = m.end(), False, first or "$"
        elif start and (m := _WORD.match(s, i)):
            first = m.group(0).lower()
            out.append({"?": "where-object", "%": "foreach-object"}.get(first, m.group(0)))
            i, start = m.end(), False
        elif c == "#" and (i == 0 or s[i - 1].isspace()):
            i = len(s) if (end := s.find("\n", i)) < 0 else end
        else:
            out.append(s[i:i + 2] if c == "`" else c)
            i += 2 if c == "`" else 1
            start = start and c.isspace()
    return "".join(out) + "".join("\n" + body for body in later)


def _value(expr: str, depth: int) -> str:
    """The right side of an assignment, as shell text."""
    expr = expr.strip().removeprefix("@")
    if not expr:
        return "''"
    if expr[0] in "'\"$" and re.fullmatch(r"\$\{?[\w:]+\}?|'[^']*'|\"[^\"]*\"", expr):
        return _VAR.sub(_var, expr) if expr[0] != "'" else expr
    if expr[0] in "'\"" and re.fullmatch(r"""(?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))+""", expr):
        return "'" + " ".join(p.strip()[1:-1] for p in expr.split(",")) + "'"
    if re.match(r"[A-Za-z(&]", expr):
        inner = flatten(expr[1:-1] if expr[0] == "(" and _match(expr, 0) == len(expr) else expr, depth + 1)
        return f"$({inner})"
    return "${unknown_value}"
