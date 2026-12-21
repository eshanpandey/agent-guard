"""Static analysis of shell commands: what would this command line really do?

`analyse` parses the command, works out what it can (variables, substitutions, aliases, loops,
wrappers, scripts passed as strings) and returns the destructive actions it finds. Nothing is run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .interp import Hit, Shell, TooComplex
from .parser import Unterminated
from .paths import Paths

__all__ = ["Analysis", "Hit", "Paths", "analyse"]


@dataclass
class Analysis:
    hits: list[Hit] = field(default_factory=list)
    reads: str = ""          # arguments of every command that might read a file, with quoting and variables resolved
    complete: bool = True    # False: the command could not be followed to the end


def analyse(command: str, workspace: str, cwd: str, powershell: bool = False) -> Analysis:
    shell = Shell(Paths(workspace, cwd))
    try:
        shell.check(command, powershell)
        complete = True
    except Unterminated:
        # Bash refuses such a line. Trust that only when the text is simple enough to be sure of it.
        complete = not any(t in command for t in ("<<", "$(", "`", "#", "${", "$'", "\n"))
    except (TooComplex, RecursionError):
        shell.hits.append(Hit("high", "Too tangled to check: the command nests or repeats far more than normal ones do"))
        complete = False
    except Exception:  # a bug here must not switch the guard off: keep what was found and use the text patterns too
        complete = False
    return Analysis(shell.hits, "\n".join(shell.cred_text), complete)
