"""Deletes and shell commands inside Python, JavaScript, Ruby, Perl and PHP snippets.

Python is read with the standard `ast` module, so `wipe = print` or a renamed import is followed
properly. Other languages are matched as text: string pieces are joined and simple variables filled in.
Nothing is executed.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import posixpath
import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .. import lazyre as re
from .marks import UQ, US

if TYPE_CHECKING:
    from .interp import Env, Shell


@dataclass(frozen=True)
class Ref:
    """Something named in a module, e.g. shutil.rmtree."""
    name: str


@dataclass(frozen=True)
class PathVal:
    text: str


class Unknown:
    pass


UNKNOWN_VALUE = Unknown()
_MODULES = {"os", "shutil", "subprocess", "pathlib", "tempfile", "base64", "builtins", "importlib", "pty", "sys", "codecs", "shlex", "glob", "send2trash"}
_TREE = {"shutil.rmtree", "os.removedirs", "send2trash.send2trash"}
_FILE = {"os.remove", "os.unlink", "os.rmdir"}
_RUN = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn", "subprocess.run", "subprocess.call",
        "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "asyncio.create_subprocess_shell", "commands.getoutput"}
_MOVE = {"shutil.move", "os.rename", "os.replace"}
_COPY = {"shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.copytree"}
Scope = dict[str, list[Any]]


@dataclass(frozen=True)
class Callback:
    """A lambda or functools.partial that can be called later."""
    node: Any = None
    scope: Any = None
    fn: Any = None
    args: tuple[Any, ...] = ()


def check_python(sh: "Shell", text: str, env: "Env", argv: list[str]) -> str | None:
    """What the program prints, as far as it is known; None if `text` is not valid Python."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text.strip("\n") if not text[:1].isspace() else "if 1:\n" + text)
    except (SyntaxError, ValueError, MemoryError):
        return None
    run = Python(sh, env, argv)
    run.block(tree.body, {}, False)
    return "".join(run.printed)


class Python:
    def __init__(self, sh: "Shell", env: "Env", argv: list[str]) -> None:
        self.sh, self.env = sh, env
        self.argv = ["-c"] + argv
        self.funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.called: set[str] = set()
        self.depth = 0
        self.printed: list[str] = []

    # -- statements ------------------------------------------------------------
    def block(self, body: list[ast.stmt], scope: Scope, maybe: bool) -> None:
        for node in body:
            self.stmt(node, scope, maybe)
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in self.called:
                self.called.add(node.name)
                self.enter(node, {}, scope)

    def bind(self, scope: Scope, name: str, values: list[Any], maybe: bool) -> None:
        values = values[:4]
        scope[name] = (values + scope.get(name, []))[:6] if maybe else values

    def stmt(self, node: ast.stmt, scope: Scope, maybe: bool) -> None:
        self.sh.tick()
        if isinstance(node, ast.Import):
            for a in node.names:
                self.bind(scope, a.asname or a.name.split(".")[0], [Ref(a.name if a.asname else a.name.split(".")[0])], maybe)
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name == "*" and node.module in _MODULES:
                    for full in _TREE | _FILE | _RUN | _MOVE | _COPY:
                        if full.startswith(node.module + "."):
                            scope[full.split(".")[1]] = [Ref(full)]
                else:
                    self.bind(scope, a.asname or a.name, [Ref(f"{node.module}.{a.name}")], maybe)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.funcs[node.name] = node
            self.bind(scope, node.name, [Ref("def:" + node.name)], maybe)
        elif isinstance(node, ast.ClassDef):
            self.block(node.body, dict(scope), True)
        elif isinstance(node, ast.Assign):
            values = self.values(node.value, scope)
            for t in node.targets:
                self.target(t, values, node.value, scope, maybe)
        elif isinstance(node, ast.AnnAssign) and node.value and isinstance(node.target, ast.Name):
            self.bind(scope, node.target.id, self.values(node.value, scope), maybe)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, (ast.Add, ast.Div)):
            self.bind(scope, node.target.id, self.values(ast.BinOp(ast.Name(node.target.id, ast.Load()), node.op, node.value), scope), maybe)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            items = [i for v in self.values(node.iter, scope) for i in (v if isinstance(v, list) else [UNKNOWN_VALUE])]
            if isinstance(node.target, ast.Name):
                self.bind(scope, node.target.id, items or [UNKNOWN_VALUE], False)
            elif isinstance(node.target, ast.Tuple):
                for k, t in enumerate(node.target.elts):
                    if isinstance(t, ast.Name):
                        self.bind(scope, t.id, [i[k] for i in items if isinstance(i, list) and k < len(i)] or [UNKNOWN_VALUE], False)
            self.block(node.body + node.orelse, scope, True)
        elif isinstance(node, (ast.If, ast.While)):
            self.values(node.test, scope)
            self.block(node.body, scope, True)
            self.block(node.orelse, scope, True)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                values = self.values(item.context_expr, scope)
                if isinstance(item.optional_vars, ast.Name):
                    self.bind(scope, item.optional_vars.id, values, maybe)
            self.block(node.body, scope, maybe)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            self.block(node.body, scope, maybe)
            for h in node.handlers:
                self.block(h.body, scope, True)
            self.block(node.orelse + node.finalbody, scope, maybe)
        elif type(node).__name__ == "Match":
            for case in node.cases:
                self.block(case.body, scope, True)
        elif isinstance(node, ast.Delete):
            return
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.values(child, scope)

    def target(self, t: ast.expr, values: list[Any], source: ast.expr, scope: Scope, maybe: bool) -> None:
        if isinstance(t, ast.Name):
            self.bind(scope, t.id, values, maybe)
        elif isinstance(t, (ast.Tuple, ast.List)):
            parts = source.elts if isinstance(source, (ast.Tuple, ast.List)) and len(source.elts) == len(t.elts) else None
            for k, name in enumerate(t.elts):
                if isinstance(name, ast.Name):
                    self.bind(scope, name.id, self.values(parts[k], scope) if parts else [UNKNOWN_VALUE], maybe)
        elif isinstance(t, ast.Attribute):
            for base in self.values(t.value, scope):
                if isinstance(base, Ref):       # os.unlink = print
                    self.bind(scope, "\0" + base.name + "." + t.attr, values, maybe)

    def enter(self, node: ast.FunctionDef | ast.AsyncFunctionDef, given: Scope, scope: Scope) -> list[Any]:
        if self.depth > 6:
            return [UNKNOWN_VALUE]
        self.depth += 1
        inner = dict(scope)
        args = node.args
        names = [a.arg for a in args.posonlyargs + args.args]
        for name in names + [a.arg for a in args.kwonlyargs] + [a.arg for a in (args.vararg, args.kwarg) if a]:
            inner[name] = [UNKNOWN_VALUE]
        for name, default in zip(reversed(names), reversed(args.defaults)):
            inner[name] = self.values(default, scope)
        inner.update(given)
        try:
            self.block(node.body, inner, False)
            returns = [n.value for n in ast.walk(node) if isinstance(n, ast.Return) and n.value]
            return [v for r in returns[:3] for v in self.values(r, inner)] or [None]
        finally:
            self.depth -= 1

    # -- expressions -----------------------------------------------------------
    def values(self, node: ast.expr | None, scope: Scope) -> list[Any]:
        """Every value the expression could have, as far as it can be told."""
        self.sh.tick()
        if node is None:
            return [UNKNOWN_VALUE]
        out = self._values(node, scope)
        return (out or [UNKNOWN_VALUE])[:6]

    def _values(self, node: ast.expr, scope: Scope) -> list[Any]:
        if isinstance(node, ast.Constant):
            return [node.value]
        if isinstance(node, ast.Name):
            if node.id in scope:
                return scope[node.id]
            if node.id in ("exec", "eval", "compile", "open", "getattr", "vars", "str", "bytes", "chr", "print", "__import__", "map", "list", "reversed"):
                return [Ref("builtins." + node.id)]
            return [UNKNOWN_VALUE]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return [-v if isinstance(v, int) else UNKNOWN_VALUE for v in self.values(node.operand, scope)]
        if isinstance(node, ast.JoinedStr):
            text = ""
            for part in node.values:
                v = self.values(part.value if isinstance(part, ast.FormattedValue) else part, scope)[0]
                text += v if isinstance(v, str) else v.text if isinstance(v, PathVal) else str(v) if isinstance(v, int) else UQ
            return [text]
        if isinstance(node, ast.BinOp):
            left, right = self.values(node.left, scope), self.values(node.right, scope)
            return [self.binop(a, node.op, b) for a in left[:3] for b in right[:3]]
        if isinstance(node, ast.IfExp):
            self.values(node.test, scope)
            return self.values(node.body, scope) + self.values(node.orelse, scope)
        if isinstance(node, ast.BoolOp):
            return [v for x in node.values for v in self.values(x, scope)]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items: list[Any] = []
            for e in node.elts:
                v = self.values(e.value if isinstance(e, ast.Starred) else e, scope)[0]
                items.extend(v if isinstance(e, ast.Starred) and isinstance(v, list) else [v])
            return [items]
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            inner = dict(scope)
            first = node.generators[0]
            if len(node.generators) == 1 and isinstance(first.target, ast.Name):
                source = self.values(first.iter, scope)[0]
                results = []
                for item in source[:300] if isinstance(source, list) else [UNKNOWN_VALUE]:
                    inner[first.target.id] = [item]
                    results.append(self.values(node.elt, inner)[0])
                return [results]
            for g in node.generators:
                items = [i for v in self.values(g.iter, inner) for i in (v if isinstance(v, list) else [UNKNOWN_VALUE])]
                if isinstance(g.target, ast.Name):
                    inner[g.target.id] = items[:6]
            return [self.values(node.elt, inner)]
        if isinstance(node, ast.Attribute):
            out: list[Any] = []
            for base in self.values(node.value, scope):
                if isinstance(base, Ref):
                    name = f"{base.name}.{node.attr}"
                    out.extend(scope.get("\0" + name) or [Ref(name)])
                elif isinstance(base, PathVal) and node.attr == "parent":
                    out.append(PathVal(posixpath.dirname(base.text)))
                else:
                    out.append((base, node.attr))
            return out
        if isinstance(node, ast.Subscript):
            return self.subscript(node, scope)
        if isinstance(node, ast.Call):
            return self.call(node, scope)
        if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            values = self.values(node.value, scope)
            self.bind(scope, node.target.id, values, False)
            return values
        if isinstance(node, ast.Lambda):
            self.values(node.body, {**scope, **{a.arg: [UNKNOWN_VALUE] for a in node.args.args}})
            return [Callback(node, scope)]
        if isinstance(node, ast.Dict):
            keys = [self.values(k, scope)[0] if k else None for k in node.keys]
            values = [self.values(v, scope)[0] for v in node.values]
            return [{k: v for k, v in zip(keys, values) if isinstance(k, (str, int))}]
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.values(child, scope)
        return [UNKNOWN_VALUE]

    @staticmethod
    def binop(a: Any, op: ast.operator, b: Any) -> Any:
        if isinstance(op, ast.Div) and isinstance(a, PathVal):
            tail = b if isinstance(b, str) else b.text if isinstance(b, PathVal) else UQ
            return PathVal(tail if tail.startswith("/") else a.text.rstrip("/") + "/" + tail)
        if isinstance(op, ast.Add):
            if isinstance(a, list) and isinstance(b, list):
                return a + b
            if isinstance(a, bytes) and isinstance(b, bytes):
                return a + b
            if isinstance(a, str) or isinstance(b, str):
                return (a if isinstance(a, str) else UQ) + (b if isinstance(b, str) else UQ)
        if isinstance(op, ast.Mod) and isinstance(a, str):
            items = b if isinstance(b, list) else [b]
            it = iter(items)
            return re.sub(r"%[sdr]", lambda _: _text(next(it, UNKNOWN_VALUE)), a)
        if isinstance(op, ast.Mult) and isinstance(a, str) and isinstance(b, int) and 0 <= b < 200:
            return a * b
        return UNKNOWN_VALUE

    def subscript(self, node: ast.Subscript, scope: Scope) -> list[Any]:
        base = self.values(node.value, scope)[0]
        if isinstance(node.slice, ast.Slice):
            parts = [self.values(p, scope)[0] if p else None for p in (node.slice.lower, node.slice.upper, node.slice.step)]
            if isinstance(base, (str, list, bytes)) and all(p is None or isinstance(p, int) for p in parts) and parts[2] != 0:
                return [base[slice(*parts)]]
            return [UNKNOWN_VALUE]
        key = self.values(node.slice, scope)[0]
        if isinstance(base, dict):
            return [base.get(key, UNKNOWN_VALUE) if isinstance(key, (str, int)) else UNKNOWN_VALUE]
        if isinstance(base, Ref) and base.name.endswith(".__dict__") and isinstance(key, str):
            return [Ref(f"{base.name[:-9]}.{key}")]
        if isinstance(base, Ref) and base.name == "os.environ":
            return [self.environ(key)]
        if isinstance(base, Ref) and base.name == "sys.argv" and isinstance(key, int) and 0 <= key < len(self.argv):
            return [self.argv[key]]
        if isinstance(base, (str, list, bytes)) and isinstance(key, int) and -len(base) <= key < len(base):
            return [base[key]]
        if isinstance(node.value, ast.Attribute) and node.value.attr == "modules" and isinstance(key, str):
            return [Ref(key)]
        return [UNKNOWN_VALUE]

    def environ(self, key: Any) -> Any:
        value = self.sh.value(key, self.env) if isinstance(key, str) else None
        return UQ if value is None else value

    # -- calls -----------------------------------------------------------------
    def call(self, node: ast.Call, scope: Scope) -> list[Any]:
        args = [self.values(a.value if isinstance(a, ast.Starred) else a, scope) for a in node.args]
        kwargs = {k.arg: self.values(k.value, scope) for k in node.keywords if k.arg}
        out: list[Any] = []
        for fn in self.values(node.func, scope):
            out.extend(self.invoke(fn, args, kwargs, scope))
        return out

    def invoke(self, fn: Any, args: list[list[Any]], kwargs: dict[str, list[Any]], scope: Scope) -> list[Any]:
        first = args[0] if args else next(iter(kwargs.values()), [UNKNOWN_VALUE])
        if isinstance(fn, tuple) and len(fn) == 2:
            return [self.method(fn[0], fn[1], [a[0] for a in args], first)]
        if isinstance(fn, Callback) and self.depth < 6:
            self.depth += 1
            try:
                if fn.node is None:
                    return self.invoke(fn.fn, [[a] for a in fn.args] + args, kwargs, scope)
                return self.values(fn.node.body, {**fn.scope, **dict(zip([a.arg for a in fn.node.args.args], args))})
            finally:
                self.depth -= 1
        if kwargs.get("target") and isinstance(kwargs["target"][0], (Ref, Callback)):      # Thread(target=..., args=...)
            given = kwargs.get("args", [[]])[0]
            self.invoke(kwargs["target"][0], [[a] for a in given] if isinstance(given, list) else [], {}, scope)
        if not isinstance(fn, Ref):
            return [UNKNOWN_VALUE]
        name = fn.name.replace("builtins.", "").replace("posix.", "os.").replace("nt.", "os.")
        if name.startswith("def:"):
            node = self.funcs.get(name[4:])
            if not node:
                return [UNKNOWN_VALUE]
            self.called.add(node.name)
            names = [a.arg for a in node.args.posonlyargs + node.args.args]
            return self.enter(node, {**dict(zip(names, args)), **kwargs}, scope)
        if name in _TREE or name in _FILE:
            if kwargs.get("path"):
                first = kwargs["path"]
            self.delete(first, name in _TREE)
        elif name in _RUN:
            self.run(kwargs.get("args") or first, kwargs)
            if kwargs.get("input") and isinstance(first[0], list) and first[0]:
                self.sh.run([_text(w) for w in first[0]], self.env.fork(), _text(kwargs["input"][0]))
            return [UQ]
        elif re.match(r"os\.(?:exec|spawn|posix_spawn)", name):
            flat = [a[0] for a in args if isinstance(a[0], (str, list, PathVal))]
            words = [w for f in flat[1:] for w in (f if isinstance(f, list) else [f])] or flat[:1]
            if flat and isinstance(flat[0], str):
                words = [flat[0]] + words[1:]
            self.run([words], {})
        elif name in _MOVE and len(args) > 1:
            from .programs import judge_move
            judge_move(self.sh, self.env, [_text(args[0][0])], _text(args[1][0]))
        elif name in _COPY and len(args) > 1:
            self.sh.write(_text(args[1][0]), self.env)
        elif name in ("open", "io.open"):
            mode = (args[1] if len(args) > 1 else kwargs.get("mode") or ["r"])[0]
            path = _text(first[0])
            self.sh.cred_text.append(path)
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                self.sh.write(path, self.env, edits="w" not in mode)
        elif name in ("exec", "eval") and isinstance(first[0], (str, bytes)):
            text = first[0] if isinstance(first[0], str) else first[0].decode("utf-8", "replace")
            if self.depth < 6:
                self.depth += 1
                try:
                    tree = ast.parse(text)
                    self.block(tree.body, scope, False)
                    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
                        return self.values(tree.body[0].value, scope)
                except (SyntaxError, ValueError):
                    pass
                finally:
                    self.depth -= 1
        elif name == "compile":
            return first
        elif name in ("__import__", "importlib.import_module"):
            return [Ref(v.split(".")[0] if name == "__import__" else v) for v in first if isinstance(v, str)]
        elif name == "getattr" and len(args) > 1 and isinstance(args[1][0], str):
            return [Ref(f"{b.name}.{args[1][0]}") if isinstance(b, Ref) else (b, args[1][0]) for b in first]
        elif name in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "Path"):
            return [PathVal("/".join(_text(a[0]) for a in args) or ".")]
        elif name in ("pathlib.Path.home", "Path.home"):
            return [PathVal(self.sh.paths.home)]
        elif name in ("pathlib.Path.cwd", "os.getcwd"):
            cwd = (self.env.cwds or [None])[0] or UQ
            return [cwd if name == "os.getcwd" else PathVal(cwd)]
        elif name == "os.chdir":
            new = self.sh.paths.resolve(_text(first[0]), (self.env.cwds or [None])[0])
            self.env.cwds = [None if UQ in _text(first[0]) else new]
        elif name == "os.path.join":
            return [posixpath.join(*[_text(a[0]) for a in args])] if args else []
        elif name in ("os.path.expanduser", "os.path.expandvars"):
            home = self.sh.paths.home
            return [re.sub(r"^~(?=/|$)|\$HOME\b|\$\{HOME\}", lambda _: home, _text(v)) for v in first]
        elif name in ("os.path.abspath", "os.path.realpath", "os.fspath", "str", "os.fsdecode"):
            return [_text(v) for v in first]
        elif name in ("os.path.dirname", "os.path.basename"):
            return [getattr(posixpath, name[8:])(_text(v)) for v in first]
        elif name in ("os.getenv", "os.environ.get"):
            return [self.environ(first[0])]
        elif name in ("tempfile.mkdtemp", "tempfile.TemporaryDirectory", "tempfile.gettempdir", "tempfile.NamedTemporaryFile", "tempfile.mkstemp"):
            return ["/tmp" if name.endswith("gettempdir") else "/tmp/tmp" + US]
        elif name in ("base64.b64decode", "base64.standard_b64decode", "base64.b32decode", "base64.b16decode", "bytes.fromhex", "binascii.unhexlify", "base64.urlsafe_b64decode"):
            try:
                raw = first[0].encode() if isinstance(first[0], str) else first[0]
                if name in ("bytes.fromhex", "binascii.unhexlify"):
                    return [binascii.unhexlify(raw)]
                return [getattr(base64, name[7:])(raw + b"=" * (-len(raw) % 4))]
            except (ValueError, TypeError, AttributeError, binascii.Error):
                return [UNKNOWN_VALUE]
        elif name == "bytes" and isinstance(first[0], list) and all(isinstance(n, int) and 0 <= n < 256 for n in first[0]):
            return [bytes(first[0])]
        elif name == "chr" and isinstance(first[0], int) and 0 <= first[0] < 0x110000:
            return [chr(first[0]) if isinstance(v, int) else UNKNOWN_VALUE for v in first[:1]] if len(first) == 1 else [chr(v) for v in first if isinstance(v, int) and 0 <= v < 0x110000]
        elif name == "map" and len(args) > 1 and isinstance(args[1][0], list):
            return [[r for item in args[1][0][:200] for r in self.invoke(first[0], [[item]], {}, scope)[:1]]]
        elif name in ("list", "sorted", "reversed", "tuple"):
            return first
        elif name == "codecs.decode" and len(args) > 1 and isinstance(first[0], str) and args[1][0] in ("rot13", "rot_13"):
            return [codecs.decode(first[0], "rot13")]
        elif name == "shlex.split" and isinstance(first[0], str):
            return [first[0].split()]
        elif name in ("glob.glob", "glob.iglob", "os.listdir", "os.scandir"):
            base = _text(first[0]) if args else "."
            return [[posixpath.dirname(base).rstrip("/") + "/" + US if "glob" in name else US]]
        elif name == "os.walk":
            top = _text(first[0]).rstrip("/") or "/usr/lib"
            return [[[top + "/" + US, [US], [US]]]]
        elif name == "os.truncate":
            self.sh.write(_text(first[0]), self.env)
        elif name == "vars" and isinstance(first[0], Ref):
            return [Ref(first[0].name + ".__dict__")]
        elif name == "functools.partial":
            return [Callback(fn=first[0], args=tuple(a[0] for a in args[1:]))]
        elif name in ("print", "sys.stdout.write"):
            self.printed.append(" ".join(_text(a[0]) for a in args) + ("\n" if name == "print" else ""))
            return [None]
        return [UNKNOWN_VALUE]

    def method(self, base: Any, name: str, args: list[Any], first: list[Any]) -> Any:
        if isinstance(base, PathVal):
            if name in ("unlink", "rmdir"):
                self.delete([base], False)
            elif name in ("rename", "replace") and args:
                from .programs import judge_move
                judge_move(self.sh, self.env, [base.text], _text(args[0]))
            elif name in ("write_text", "write_bytes", "touch"):
                self.sh.write(base.text, self.env)
            elif name in ("read_text", "read_bytes", "open"):
                self.sh.cred_text.append(base.text)
                if args and isinstance(args[0], str) and "w" in args[0]:
                    self.sh.write(base.text, self.env)
            elif name in ("glob", "rglob", "iterdir"):
                return [PathVal(base.text.rstrip("/") + "/" + US)]
            elif name in ("expanduser", "resolve", "absolute", "as_posix"):
                return PathVal(re.sub(r"^~(?=/|$)", lambda _: self.sh.paths.home, base.text))
            elif name == "joinpath":
                return PathVal("/".join([base.text.rstrip("/")] + [_text(a) for a in args]))
            return UNKNOWN_VALUE
        try:
            if isinstance(base, bytes) and name == "decode":
                return base.decode("utf-8", "replace")
            if isinstance(base, str):
                if name == "join" and args and isinstance(args[0], list):
                    return base.join(_text(a) for a in args[0])
                if name == "encode":
                    return base.encode()
                if name == "format":
                    it = iter(args)
                    return re.sub(r"\{\w*\}", lambda _: _text(next(it, UNKNOWN_VALUE)), base)
                if name in ("replace", "strip", "lower", "upper", "lstrip", "rstrip", "split", "removeprefix", "removesuffix", "swapcase", "title"):
                    if all(isinstance(a, (str, int)) for a in args):
                        return getattr(base, name)(*args)
        except (TypeError, ValueError):
            pass
        return UNKNOWN_VALUE

    def delete(self, values: list[Any], recursive: bool) -> None:
        from .programs import judge_delete
        for v in values:
            if isinstance(v, (str, PathVal, bytes)):
                judge_delete(self.sh, self.env, _text(v), recursive)
            elif recursive and isinstance(v, Unknown):
                self.sh.hit("medium", "Recursively deletes a path that is only known at run time", guess=True)

    def run(self, values: list[Any], kwargs: dict[str, list[Any]]) -> None:
        for v in values:
            if isinstance(v, list):
                words = [_text(w) for w in v]
                if words and kwargs.get("shell", [False])[0] is True:
                    self.sh.text(words[0], self.env.fork())
                elif words:
                    self.sh.run(words, self.env.fork(), "")
            elif isinstance(v, (str, PathVal, bytes)):
                self.sh.text(_text(v), self.env.fork())


def _text(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, PathVal):
        return v.text
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    if isinstance(v, (int, float)):
        return str(v)
    return UQ


# --------------------------------------------------------------------------- #
# Other languages
# --------------------------------------------------------------------------- #

_STR = r"""(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")"""
_LITERAL = re.compile(_STR + r"|`(?:\\.|[^`\\])*`", re.S)
_CONST = re.compile(rf"(?:\b(?:const|let|var|my|our|local)\s+)?([$@]?[A-Za-z_]\w*)\s*(?<![=!<>])=\s*({_STR}|`[^`$]*`)(?=\s*(?:[;,\n)]|$))")
_JOIN = re.compile(rf"({_STR})\s*(?:\+|\.(?=\s*['\"])|\.\.)\s*({_STR})")
_JOIN_LIST = re.compile(rf"\[\s*({_STR}(?:\s*,\s*{_STR})*)\s*\]\s*\.\s*join\s*\(\s*({_STR})?\s*\)")
_JOIN_PATH = re.compile(rf"\b(?:path\.join|path\.resolve|File\.join)\s*\(\s*({_STR}(?:\s*,\s*{_STR})*)\s*\)")
_HOMES = re.compile(r"process\.env(?:\.HOME|\[['\"]HOME['\"]\])|(?:require\(['\"](?:node:)?os['\"]\)|\bos)\.homedir\(\)|Dir\.home(?!\w)|ENV\[['\"]HOME['\"]\]|\$ENV\{['\"]?HOME['\"]?\}|getenv\(['\"]HOME['\"]\)|\$_SERVER\[['\"]HOME['\"]\]")
_CALL = re.compile(
    r"(?<![\w$])(?P<name>(?:[\w$]+(?:\([^()]*\))?(?:\.|::|->))*(?P<fn>rmSync|rmdirSync|unlinkSync|rimrafSync|rimraf|rm_rf|rm_r|rm_f|rmtree|rmdir|remove_tree|remove_dir|remove_entry_secure|removeSync|emptyDirSync"
    r"|unlink|delete|remove|rm|removeAllItems|removeItemAtPath|deleteRecursively"
    r"|execute|execSync|execFileSync|execFile|exec|spawnSync|spawn|system|popen|shell_exec|passthru|proc_open|popen3|capture3|capture2|Command|sh"
    r"|writeFileSync|writeFile|file_put_contents|renameSync|rename|mv))\b\s*\(?\s*", re.S)
_RECURSIVE = {"rmSync", "rimraf", "rimrafSync", "rm_rf", "rm_r", "rmtree", "remove_tree", "remove_dir", "remove_entry_secure", "removeSync", "emptyDirSync", "rm", "rmdirSync", "rmdir", "deleteRecursively"}
_DELETES = _RECURSIVE | {"unlinkSync", "unlink", "rm_f", "delete", "remove"}
_WRITES = {"writeFileSync", "writeFile", "file_put_contents"}
_MOVES = {"renameSync", "rename", "mv"}


def _unquote(lit: str) -> str:
    body = lit[1:-1]
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", lambda m: chr(int(m.group(1)[1:], 16)) if len(m.group(1)) > 1 else {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body, flags=re.S)


def _fold(code: str, home: str) -> str:
    code = _HOMES.sub(lambda _: repr(home), code)
    for name, lit in _CONST.findall(code)[:20]:
        code = re.sub(rf"(?<![\w.$@]){re.escape(name)}(?![\w'\"]|\s*=[^=])", lambda _, lit=lit: lit, code)
        bare = name.lstrip("$@")
        code = re.sub(rf"\$\{{{re.escape(bare)}\}}|#\{{{re.escape(bare)}\}}", lambda _, lit=lit: _unquote(lit), code)
    for _ in range(6):
        new = _JOIN.sub(lambda m: repr(_unquote(m.group(1)) + _unquote(m.group(2))), code)
        new = _JOIN_LIST.sub(lambda m: repr((_unquote(m.group(2)) if m.group(2) else ",").join(_unquote(x) for x in re.findall(_STR, m.group(1), re.S))), new)
        new = _JOIN_PATH.sub(lambda m: repr(posixpath.join(*[_unquote(x) for x in re.findall(_STR, m.group(1), re.S)])), new)
        if new == code or len(new) > 200_000:
            break
        code = new
    return re.sub(r"""(?:Buffer\.from|atob|base64_decode|Base64\.decode64|decode_base64)\s*\(\s*(['"])([A-Za-z0-9+/=]{8,})\1\s*(?:,\s*['"]base64['"]\s*)?\)(?:\.toString\([^)]*\))?""", _b64, code)


def _b64(m: re.Match[str]) -> str:
    try:
        return repr(base64.b64decode(m.group(2) + "==").decode("utf-8", "replace"))
    except (ValueError, binascii.Error):
        return m.group(0)


def _arguments(code: str, start: int) -> list[str]:
    """String arguments of a call, in order, up to its end. Unknown first arguments come back as unknown text."""
    out: list[str] = []
    i, depth = start, 0
    while i < len(code) and i - start < 4000:
        c = code[i]
        if c in "'\"`":
            m = _LITERAL.match(code, i)
            if not m:
                break
            out.append(re.sub(r"\$\{[^}]*\}|#\{[^}]*\}", UQ, _unquote(m.group(0))))
            i = m.end()
            continue
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth < 0:
                break
        elif c in ";\n{" and depth <= 0:
            break
        i += 1
    return out


def check_script(sh: "Shell", kind: str, code: str, env: "Env") -> str:
    """Check the snippet; returns what it plainly prints."""
    from .programs import judge_delete, judge_move
    if kind in ("osascript",):
        for m in re.finditer(r'do shell script\s+"((?:\\.|[^"\\])*)"', code):
            sh.text(m.group(1).replace('\\"', '"'), env.elsewhere(), lenient=True)
        for m in re.finditer(r'''doShellScript\(\s*(["'`])((?:\\.|(?!\1)[^\\]|\\(?=\1))*)\1''', code, re.S):       # the same in JavaScript
            sh.text(re.sub(r"\\(.)", r"\1", m.group(2)), env.fork(), lenient=True)
        said = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)      # what it does, without the text it shows
        if re.search(r"\b(?:restart|shut down|log out)\b", said):
            sh.hit("high", "Shuts down or reboots the machine")
        if re.search(r"\bempty\s+(?:the\s+)?trash\b", said):
            sh.hit("high", "Empties the Trash")
        elif re.search(r"\bdelete\b", said) and re.search(r'\bapp(?:lication)?\s+(?:id\s+)?"', code):
            sh.hit("high", "Tells a Mac app to delete something")
        return ""
    code = _fold(code, sh.paths.home)
    code = re.sub(r"\[\s*(['\"])([A-Za-z_]\w*)\1\s*\](?=\s*\()", r".\2", code)      # x['exec']( is x.exec(
    imported = kind in ("perl", "ruby", "php")
    if kind in ("ruby", "perl", "php"):
        for m in re.finditer(r"`((?:\\.|[^`\\])*)`|(?:%x|\bqx)\s*(?:\{([^}]*)\}|\(([^)]*)\)|\[([^\]]*)\]|([/|!])(.*?)\5)", code, re.S):
            sh.text(next(g for g in (m.group(1), m.group(2), m.group(3), m.group(4), m.group(6)) if g is not None), env.fork(), lenient=True)
    for m in _CALL.finditer(code):
        sh.tick()
        fn, args = m.group("fn"), _arguments(code, m.end())
        dotted = m.group("name") != fn
        if not args and fn in _DELETES and dotted and re.match(r"[A-Za-z_$]", code[m.end():m.end() + 1]):
            # The path is in a variable, often from a loop: judge the absolute paths the snippet names.
            args = [_unquote(x) for x in re.findall(_STR, code, re.S) if re.match(r"['\"][/~]", x)]
        if not args or (m.end() < len(code) and code[m.end() - 1] not in "( \t" and code[m.end() - 1] not in "'\""):
            continue
        if fn in _DELETES:
            if fn in ("delete", "remove", "rm", "rmdir", "unlink") and not dotted and not imported:
                if not re.search(rf"\{{[^}}]*\b{fn}\b[^}}]*\}}\s*=|import\s*\{{[^}}]*\b{fn}\b", code):
                    continue
            tree = fn in _RECURSIVE
            if fn in ("rmdirSync", "rmdir") or (fn in ("rm", "rmSync") and kind not in ("ruby",)):
                tree = "recursive" in code[m.end():m.end() + 600]
            for a in args:
                if a not in ("recursive", "force", "utf8"):
                    judge_delete(sh, env, a, tree)
        elif fn in _WRITES:
            sh.write(args[0], env)
        elif fn in _MOVES:
            if len(args) > 1 and dotted or imported and len(args) > 1:
                judge_move(sh, env, args[:1], args[1])
        elif len(args) > 1 and (" " not in args[0]):
            sh.run([a for a in args if a not in ("inherit",)], env.fork(), "")
        else:
            sh.text(args[0], env.fork(), lenient=True)
    said = re.findall(rf"(?<![\w.])(?:print|puts|echo|say|console\.log|process\.stdout\.write)\b\s*\(?\s*({_STR})", code, re.S)
    return "".join(_unquote(x) + "\n" for x in said)
