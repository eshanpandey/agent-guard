"""The standard `re` module, except that `compile` waits until the pattern is first used.

Use it as `from . import lazyre as re`. Every hook call is a new Python process, and most of the few
hundred patterns are for programs that the command at hand doesn't run. Compiling them all took a
large part of each check. A mistake in a pattern shows up on first use, so tests/test_lazyre.py compiles
every one.
"""

from __future__ import annotations

import re
from re import DOTALL, I, IGNORECASE, M, MULTILINE, S, X, Match, Pattern, escape, findall, finditer, fullmatch, match, search, split, sub  # noqa: F401
from typing import TYPE_CHECKING, Any

_METHODS = ("search", "match", "fullmatch", "sub", "subn", "finditer", "findall", "split", "pattern", "flags")


class Lazy:
    """Stands in for a pattern. The first use compiles it and stores its methods here, so later uses go straight to them."""

    def __init__(self, pattern: str, flags: int) -> None:
        self._source = pattern, flags

    def __getattr__(self, name: str) -> Any:
        if name not in _METHODS:
            raise AttributeError(name)
        compiled = re.compile(*self._source)
        for method in _METHODS:
            setattr(self, method, getattr(compiled, method))
        return getattr(compiled, name)


class Names:
    """`^(?:git|docker)$`, ignoring case, as a set lookup."""

    def __init__(self, alternatives: str) -> None:
        self._names = frozenset(alternatives.lower().split("|"))

    def match(self, name: str) -> bool:
        return name.lower() in self._names


if TYPE_CHECKING:
    compile = re.compile  # noqa: A001
else:
    def compile(pattern: str, flags: int = 0) -> Lazy:  # noqa: A001
        return Lazy(pattern, flags)


def names(alternatives: str) -> Any:
    """Something whose `match` tells whether a program is one of these, ignoring case."""
    if re.fullmatch(r"[\w|/-]+", alternatives):
        return Names(alternatives)
    return compile(rf"^(?:{alternatives})$", re.I)
