"""Rewrite PowerShell (and cmd.exe) control flow as the plain list of commands the shell parser reads.

`if (Test-Path $d) { Remove-Item $d }` becomes `Remove-Item $d` on a line of its own, `$d = "x"` becomes
`d="x"`, and script blocks are laid out one after another. Which branch runs doesn't matter here:
every command that could run is judged.
"""

from __future__ import annotations

from .. import lazyre as re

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
# .NET calls on files and folders, and the command that does the same.
_STATIC = re.compile(r"(?i)(?:\[void\]\s*)?\[(?:System\.)?IO\.(?:Directory|File)\]::(Delete|ReadAll\w+|ReadLines|WriteAll\w+|AppendAll\w+)\s*(?=\()")
_INFO = re.compile(r"(?i)(?:new-object\s+(?:-typename\s+)?(?:System\.)?IO\.(?:Directory|File)Info\b(?:\s+-argumentlist\b)?|\[(?:System\.)?IO\.(?:Directory|File)Info\](?:::new\b)?)\s*(?=[(\"'$\w])")
_COMBINE = re.compile(r"(?i)\[(?:System\.)?IO\.Path\]::Combine\s*(?=\()")
_DELETE_METHOD = re.compile(r"(?i)\.Delete\(\s*(\$true|1)?\s*\)")
_PATH_OF = re.compile(r"(?i)\.(?:FullName|PSPath)\b")
_PATH_IN_TEXT = re.compile(r"(?i)\$\(\s*(\$\w+)(?:\.(?:FullName|PSPath))?\s*\)")
# Printing a variable is not running it, but the shell reader takes `$r.Content` on its own for a command. It is
# rewritten to `echo` only in a command with nothing that could run or write what the variable holds, and only
# when the value is shown or searched. Everything else is read as before.
_CAN_RUN = re.compile(
    r"(?i)\b(iex|icm|invoke(?!-(?:webrequest|restmethod)\b)[\w-]*|start(?:-\w+)?|powershell|pwsh|cmd|bash|sh|zsh|wsl|ssh|node|deno|bun|py|mshta|ruby|perl"
    r"|php|scriptblock|executioncontext|(?:set|new)-alias|sal|nal|set-content|add-content|out-file|sc|ac|tee(?:-object)?)\b"
    r"|\bpython[\d.]*\b(?!\s+-m\s+json\.tool\b)|-outf\w*|\.invoke|::"
    r"|(?:^|[;\n|{(=])[ \t]*[&.][ \t]*[$('\"{]"
    r"|>(?!\s*(?:\$null\b|&\d))"
    r"|-(?:outv\w*|ov|pv|pipelinev\w*)\b"         # keeps the value in another variable
)
# Every stage of the pipe has to be one that only shows or reshapes text. A script block, a backtick or a
# variable in a stage's arguments is not looked into, and a pipe that carries on at the next line isn't excused.
_DISPLAY = (
    r"(?:select-string|sls|select-object|select|convertfrom-json|convertto-json|format-list|format-table"
    r"|fl|ft|out-host|out-string|measure-object|python[\d.]*[ \t]+-m[ \t]+json\.tool)(?![\w.\\/-])"
)
_SHOWN = re.compile(
    r"(?i)\$\{?[\w:]+\}?(?:\.\w+\b(?!\())*"
    r"(?:\.Substring\((?:\s|\d|,|\$\w+(?:\.\w+)*\.Length\b|\[Math\]::Min\b|[()])*\))?"
    r"(?:[ \t]*\|[ \t]*" + _DISPLAY + r"""(?:[^|;&\r\n{}()`$'"]|'[^'\r\n]*'|"[^"\r\n$`]*")*)*"""
    r"[ \t]*(?=$|;|\r?\n(?![\s]*[|#<)}]))"
)
# `"$($r.Length)"` reads a property; written as a command it would look like running what `$r` holds.
_PROPERTY = re.compile(r"\$\(\s*(\$\{?[\w:]+\}?(?:\.\w+)+)\s*\)")
_HERE = re.compile(r"@(['\"])[ \t]*\r?\n(.*?)\r?\n\1@", re.S)
BLOCK = "block:"       # marks the script block of ForEach-Object, handed over as hex so that no quoting can break it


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


def _quoted(text: str) -> str:
    """A string literal with its variables spelled the shell's way."""
    return _VAR.sub(_var, _PATH_IN_TEXT.sub(r"\1", text)) if text[:1] == '"' else text


def _arguments(args: str) -> list[str]:
    """`$a, "b, c"` as its two arguments."""
    i, parts = 0, [""]
    while i < len(args):
        j = _string(args, i) if args[i] in "'\"" else _match(args, i) if args[i] in "({[" else i + 1
        if args[i] == ",":
            parts.append("")
        else:
            parts[-1] += args[i:j]
        i = j
    return parts


def _static(m: re.Match[str], s: str, depth: int) -> tuple[str, int]:
    """`[IO.Directory]::Delete($d, $true)` as `remove-item -recurse $d`, and where the call ends."""
    end = _match(s, m.end())
    parts = _arguments(s[m.end() + 1:end - 1])
    method = m.group(1).lower()
    if method == "delete":
        name = "remove-item -recurse" if len(parts) > 1 and parts[1].strip().lower() not in ("$false", "0") else "remove-item"
    else:
        name = "get-content" if method.startswith("read") else "set-content"
    # A command inside the arguments, `Delete("x", $(rm y))`, runs too.
    inner = "".join("\n" + flatten(p, depth + 1) for p in parts if "(" in p)
    return f"{name} {_value(parts[0], depth)}{inner}", end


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
    phrases: set[str] = set()       # variables that hold one text with spaces in it: PowerShell never splits those into words
    i, start, first = 0, True, ""
    # `[Math]::Min` only picks a number. Inside a block or bracket (depth > 0) the whole command isn't in view.
    quiet = (depth == 0 and "$" in s and not _CAN_RUN.search(s.replace("[Math]::Min", ""))
             # Nor with a script block or a bracket left open over lines: what happens to its output is further on.
             and "{" not in s.replace("${", "") and all(x.count("(") == x.count(")") for x in s.split("\n")))
    looks = 2_000_000       # characters to cross looking for closing brackets: an unclosed one crosses the whole text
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
            if looks > 0 and (m := _STATIC.match(s, i)):
                end = _match(s, m.end())
                looks -= end - m.end()
                if s[end - 1] == ")":
                    text, i = _static(m, s, depth)
                    out.append(text)
                    start = False
                    continue
            if c == "(" and looks > 0:
                end = _match(s, i)
                looks -= end - i
                if m := _DELETE_METHOD.match(s, end):        # (Get-Item x).Delete($true)
                    out.append(f"remove-item {'-recurse ' if m.group(1) else ''}$({flatten(s[i + 1:end - 1], depth + 1)})")
                    i, start = m.end(), False
                    continue
            if c == "$" and (v := _VAR.match(s, i)) and (m := _DELETE_METHOD.match(s, v.end())):
                out.append(f"remove-item {'-recurse ' if m.group(1) else ''}{_var(v)}")
                i, start = m.end(), False
                continue
            if m := _ASSIGN.match(s, i):
                if _STATIC.match(s, m.end()):
                    i = m.end()
                    continue
                end = _statement(s, m.end())
                name = m.group(1).lower()
                phrases.discard(name)
                if h := _HERE.match(s, m.end()):
                    end = h.end()
                    value = "'" + h.group(2).replace("'", "''") + "'"
                else:
                    value = _value(s[m.end():end], depth)
                if h or (re.search(r"\s", value) and re.fullmatch(r"'[^']*'|\"[^\"]*\"", s[m.end():end].strip())):
                    phrases.add(name)
                if name != "home":
                    out.append(f"{name}={value}")
                i, start = end, False
                continue
        if first in _EACH and s.startswith("($_)", i):       # `ForEach-Object ($_) { ... }`, a common slip
            i += 4
            continue
        if c in "{}":
            if c == "{" and first in _KEEPS | _EACH:
                end = _match(s, i)
                if first in _EACH:
                    out.append(BLOCK + s[i + 1:end - 1].encode("utf-8", "replace").hex() + " ")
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
            out.append(_PROPERTY.sub(r"$(echo \1)", _quoted(text)) if quiet and text[:1] == '"' else _quoted(text))
            i, start, first = end, False, first or text
        elif c == "$" and (m := _VAR.match(s, i)):
            if start and quiet and _SHOWN.match(s, i):
                out.append("echo ")
            out.append(f'"{_var(m)}"' if not start and (m.group(2) or m.group(4)).lower() in phrases else _var(m))
            i, start, first = m.end(), False, first or "$"
            if m := _PATH_OF.match(s, i):
                i = m.end()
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
    return "".join(out)


def _value(expr: str, depth: int) -> str:
    """The right side of an assignment, as shell text."""
    expr = expr.strip().removeprefix("@")
    if not expr:
        return "''"
    if depth > 20:
        return "${unknown_value}"
    if m := _INFO.match(expr):       # a file or folder object stands for its path
        rest = expr[m.end():]
        return _value(rest[1:-1] if rest[0] == "(" else rest, depth)
    if (m := _COMBINE.match(expr)) and _match(expr, m.end()) == len(expr):
        return "$(join-path " + " ".join(_value(a, depth + 1) for a in _arguments(expr[m.end() + 1:-1])) + ")"
    if re.fullmatch(r"(?i)\$\w+\.(?:FullName|PSPath)", expr):
        expr = expr.rpartition(".")[0]
    if expr[0] in "'\"$" and re.fullmatch(r"\$\{?[\w:]+\}?|'[^']*'|\"[^\"]*\"", expr):
        return _VAR.sub(_var, expr) if expr[0] == "$" else _quoted(expr)
    if expr[0] in "'\"" and re.fullmatch(r"""(?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))+""", expr):
        return "'" + " ".join(p.strip()[1:-1] for p in expr.split(",")) + "'"
    if re.match(r"[A-Za-z(&]", expr):
        inner = flatten(expr[1:-1] if expr[0] == "(" and _match(expr, 0) == len(expr) else expr, depth + 1)
        return f"$({inner})"
    return "${unknown_value}"
