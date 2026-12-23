"""Static analysis of shell commands: what would this command line really do?

`analyse` parses the command, works out what it can (variables, substitutions, aliases, loops,
wrappers, scripts passed as strings) and returns the destructive actions it finds. Nothing is run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .downloads import MAX_KEPT
from .interp import Hit, Shell, TooComplex
from .parser import Unterminated
from .paths import Paths, guarded, real
from .programs import sql_rules
from .secrets import on_this_machine

__all__ = ["Analysis", "Hit", "Paths", "analyse", "analyse_sql", "guarded", "on_this_machine", "real", "without"]


@dataclass
class Analysis:
    hits: list[Hit] = field(default_factory=list)
    reads: str = ""          # arguments of every command that might read a file, with quoting and variables resolved
    complete: bool = True    # False: the command could not be followed to the end
    uploads: list[str] = field(default_factory=list)     # hosts that curl or wget send a body to
    web_calls: int = 0       # curl and wget commands that were understood
    read_only: bool = False  # it only looks at files or the git history on this machine
    downloads: list[str] = field(default_factory=list)     # files from the internet, after this command
    ran_downloads: list[str] = field(default_factory=list)  # those of them this command runs
    created: list[str] = field(default_factory=list)     # files a redirect would make new
    changes: list[tuple] = field(default_factory=list)   # deletes and overwrites, see Shell.note
    over: list[tuple[str, str]] = field(default_factory=list)   # (folder, file) that would be replaced


def analyse_sql(text: str, workspace: str, cwd: str) -> list[Hit]:
    """What a database tool would destroy by running `text`."""
    shell = Shell(Paths(workspace, cwd))
    sql_rules(shell, text, client=True)
    return shell.hits


def without(downloads: list[str], path: str, workspace: str, cwd: str) -> list[str]:
    """The downloaded files, less the one that `path` names."""
    paths = Paths(workspace, cwd)
    named = paths.resolve(path, paths.cwd)
    if named is None:
        return downloads
    if paths.windows:
        return [p for p in downloads if p.lower() != named.lower()]
    return [p for p in downloads if p != named]


def analyse(command: str, workspace: str, cwd: str, powershell: bool = False,
            downloads: tuple[str, ...] | list[str] = (), own: frozenset[tuple[str, str]] = frozenset(),
            written: dict[str, str] | None = None) -> Analysis:
    shell = Shell(Paths(workspace, cwd), downloads=downloads)
    shell.own = own
    shell.written = written or {}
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
    return Analysis(shell.hits, "\n".join(shell.cred_text), complete, shell.uploads, shell.web_calls, complete and bool(shell.ran) and not shell.acts,
                    sorted(shell.downloads)[-MAX_KEPT:], [h.path for h in shell.hits if h.path], shell.created,
                    shell.changes, over=shell.over)
