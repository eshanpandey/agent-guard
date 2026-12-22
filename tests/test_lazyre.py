"""Patterns are compiled on first use, so a broken one would only fail then. These tests look at every one."""

import importlib
import os
import pkgutil
import re
import subprocess
import sys

import pytest

import roguestop
from roguestop import lazyre, policy
from roguestop.shell import tables

MODULES = [m.name for m in pkgutil.walk_packages(roguestop.__path__, "roguestop.") if m.name.split(".")[1] not in ("dashboard", "frameworks")]


def _lazy(value):
    if isinstance(value, lazyre.Lazy):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _lazy(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _lazy(v)


def test_every_pattern_compiles():
    found = [p for name in MODULES for p in _lazy(list(vars(importlib.import_module(name)).values()))]
    assert len(found) > 150
    for p in found:
        assert re.compile(p.pattern, p.flags)


def test_behaves_like_re():
    p = lazyre.compile(r"(?P<a>x)(y)?", lazyre.I)
    assert "search" not in vars(p)
    assert p.search("aXY").group("a") == "X" and p.sub("-", "xyx") == "--" and p.flags & re.I
    with pytest.raises(AttributeError):
        p.nonsense


def test_program_names_as_a_set():
    plain, special = lazyre.names("docker|docker-compose"), lazyre.names(r"mkfs(\..+)?|mke2fs")
    assert isinstance(plain, lazyre.Names) and isinstance(special, lazyre.Lazy)
    assert plain.match("Docker") and plain.match("docker-compose") and not plain.match("docker2") and not plain.match("")
    assert special.match("MKFS.ext4") and not special.match("mkfs2")
    assert any(isinstance(who, lazyre.Names) for who, *_ in tables.RULES)


def test_a_hook_call_does_not_load_what_it_does_not_need(tmp_path):
    code = ("import sys; from roguestop.integrations.claude_code import handle; "
            f"handle({{'tool_name': 'Bash', 'tool_input': {{'command': 'ls -la'}}, 'cwd': {str(tmp_path)!r}}}); "
            "print([m for m in ('yaml', 'http.client', 'urllib.request', 'shutil') if m in sys.modules])")
    env = {**os.environ, "ROGUESTOP_HOME": str(tmp_path / "home"), "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    out = subprocess.run([sys.executable, "-S", "-c", "import sys; sys.path[:0] = %r; " % sys.path + code], capture_output=True, text=True, env=env)
    assert out.stdout.strip() == "[]", out.stdout + out.stderr


def test_the_built_in_reader_understands_the_default_policy():
    yaml = pytest.importorskip("yaml")
    assert policy._default_dict() == yaml.safe_load(policy.default_policy_text())
