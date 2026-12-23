"""Rules for git: which subcommand really runs, and whether it can lose work or history."""

from __future__ import annotations

import fnmatch
import os
from typing import TYPE_CHECKING

from .. import gitstate
from .. import lazyre as re
from .marks import GLOBS, UNKNOWN, UQ, US, UU, plain, unknown
from .paths import real
from .tables import GIT_COMMAND_KEY

if TYPE_CHECKING:
    from .interp import Env, Shell

_GLOBAL_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source"}
_GLOBAL_FLAG = re.compile(r"^(?:-[pPvh]|--(?:exec-path|git-dir|work-tree|namespace|super-prefix|config-env|attr-source)=.*"
                          r"|--(?:paginate|no-pager|bare|no-replace-objects|no-lazy-fetch|no-optional-locks|no-advice|literal-pathspecs"
                          r"|glob-pathspecs|noglob-pathspecs|icase-pathspecs|version|help|html-path|man-path|info-path|exec-path))$")
_RISKY = ("reset", "clean", "checkout", "switch", "restore", "branch", "stash", "rm", "push", "update-ref", "read-tree", "reflog", "gc",
          "filter-branch", "filter-repo", "tag", "worktree", "submodule", "checkout-index", "prune", "replace")
_WHOLE_TREE = re.compile(r"^(?:\.{1,2}/?|\*|\./\*|:/|:/\*|:\(top\)[./*]*|\*\*)$")


def run_git(sh: "Shell", args: list[str], env: "Env", stdin: str) -> str:
    sh.note("git", env, list(args))
    i, dynamic, unforced = 0, False, False
    aliases = dict(env.git_aliases)
    while i < len(args):
        a = args[i]
        value = None
        if a in _GLOBAL_VALUE:
            value = args[i + 1] if i + 1 < len(args) else ""
            i += 2
            if a == "-C":       # the rules below look at the folder git was pointed at
                env = env.fork(cwds=[None if unknown(value) else sh.paths.resolve(plain(value), c) for c in env.cwds])
        elif _GLOBAL_FLAG.match(a):
            if a in ("--version", "--help", "-v", "-h"):
                return UQ
            i += 1
        elif a.startswith("-c") and len(a) > 2:
            a, value, i = "-c", a[2:], i + 1
        elif a.startswith("-"):
            if dynamic and a in ("-D", "--hard", "-f", "--force"):
                sh.hit("high", "Runs a git command hidden in run-time text, with a destructive option", guess=True)
            return UQ
        else:
            break
        if value and value[:1] == UU:
            dynamic = True
        if a == "-c" and value and re.match(r"(?i)clean\.requireforce=(?:false|no|off|0)$", value):
            unforced = True
        elif a == "-c" and value:
            config(sh, *plain(value).partition("=")[::2], env, aliases)
    if i >= len(args):
        return UQ
    sub, rest = args[i], args[i + 1:]
    if unknown(sub):
        letters = "".join(c for c in plain(sub) if c not in UNKNOWN)
        if letters:
            pattern = "".join("*" if c in UNKNOWN else c for c in plain(sub))
            for name in _RISKY:
                if fnmatch.fnmatchcase(name, pattern):
                    subcommand(sh, name, rest, env, stdin)
        elif sub[0] == UU and rest:
            sh.hit("high", "Runs a git subcommand that is only known at run time", guess=True)
        return UQ
    if sub in aliases and env.calls < 8:
        inner = env.fork(calls=env.calls + 1)
        text = aliases[sub]
        if text.startswith("!"):
            return sh.text(text[1:], inner, stdin)
        return run_git(sh, text.split() + rest, inner, stdin)
    if unforced and sub == "clean":
        rest = ["--force"] + rest
    return subcommand(sh, sub.lower(), rest, env, stdin)


def config(sh: "Shell", key: str, value: str, env: "Env", aliases: dict[str, str]) -> None:
    if key.lower().startswith("alias."):
        aliases[key[6:]] = value
        if value.startswith("!"):
            sh.text(value[1:], env.fork(), lenient=True)
        else:
            run_git(sh, value.split(), env.fork(calls=env.calls + 5), "")
    elif GIT_COMMAND_KEY.match(key):
        sh.text(value.lstrip("!"), env.fork(), lenient=True)


def _is(arg: str, *names: str) -> bool:
    """Long option, allowing the unambiguous abbreviations git accepts (`--forc`, `--har`)."""
    head = arg.split("=", 1)[0]
    return any(head == n or (len(head) >= 5 and n.startswith(head)) for n in names)


def _short(arg: str, letters: str) -> bool:
    return len(arg) > 1 and arg[0] == "-" and arg[1] != "-" and any(c in arg[1:] for c in letters)


def _split(args: list[str], valued: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
    opts, ops = [], []
    it = iter(args)
    for a in it:
        if a in ("--", "--end-of-options"):
            ops.extend(it)
        elif a in valued:
            next(it, None)
        elif a.startswith("-") and len(a) > 1:
            opts.append(a)
        else:
            ops.append(a)
    return opts, ops


def subcommand(sh: "Shell", sub: str, args: list[str], env: "Env", stdin: str) -> str:
    fn = _RULES.get(sub)
    if fn:
        before_dashes = args[:args.index("--")] if "--" in args else args
        if not any(a in ("--help", "-h") for a in before_dashes):
            fn(sh, args, env, stdin)
        return ""
    if sub == "rev-parse":
        return (env.cwds[0] or UQ if env.cwds else UQ) + "\n" if "--show-toplevel" in args else UQ + "\n"
    if sub in ("ls-files", "diff", "status"):
        return US + "\n"
    if sub == "config":
        ops = [a for a in args if not a.startswith("-") and a not in ("set", "--global")]
        if len(ops) >= 2:
            config(sh, plain(ops[0]), plain(" ".join(ops[1:2])), env, env.git_aliases)
    elif sub in ("rebase", "bisect", "submodule", "difftool", "for-each-repo", "worktree"):
        commands(sh, sub, args, env)
    elif sub in ("clone", "fetch", "pull", "ls-remote"):
        for i, a in enumerate(args[:-1]):
            if a in ("-u", "--upload-pack") and sub != "pull":
                sh.text(plain(args[i + 1]), env.fork(), lenient=True)
            if a in ("-c", "--config"):
                config(sh, *plain(args[i + 1]).partition("=")[::2], env, {})
        for a in args:
            if a.startswith("ext::"):
                sh.text(plain(a[5:]).replace("% ", " "), env.fork(), lenient=True)
        if sub in ("fetch", "pull") and any(_is(a, "--force") or _short(a, "f") for a in args) and any(":" in a and "//" not in a and "@" not in a for a in args):
            sh.hit("medium", "Force-updates local branches from the remote")
    return UQ


def commands(sh: "Shell", sub: str, args: list[str], env: "Env") -> None:
    """Subcommands that take a shell command."""
    for i, a in enumerate(args):
        rest = args[i + 1:]
        if sub == "rebase" and a in ("-x", "--exec") and rest:
            sh.text(plain(rest[0]), env.fork())
        elif sub == "rebase" and a.startswith("--exec="):
            sh.text(plain(a[7:]), env.fork())
        elif sub == "bisect" and a == "run" and rest:
            sh.run(rest, env.fork(), "")
        elif sub == "submodule" and a == "foreach":
            rest = [r for r in rest if r not in ("--recursive", "--quiet")]
            if rest:
                sh.text(" ".join(plain(r) for r in rest), env.fork())
        elif sub == "difftool" and a in ("-x", "--extcmd") and rest:
            sh.text(plain(rest[0]), env.fork())


def reset(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, ops = _split(args)
    if any(a == "--hard" or (len(a) >= 4 and "--hard".startswith(a)) for a in opts):
        sh.hit("high", "Discards uncommitted git work (reset --hard)")
    elif any(_is(a, "--merge") for a in opts):
        sh.hit("high", "Discards uncommitted git work (reset --merge)")
    elif any("-" in a and unknown(a) and fnmatch.fnmatchcase("--hard", "".join("*" if c in UNKNOWN else c for c in a)) for a in args):
        sh.hit("high", "Discards uncommitted git work (reset --hard)", guess=True)
    elif any(a[:1] == UU for a in ops):
        sh.hit("medium", "Resets git to something only known at run time", guess=True)


def clean(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, ops = _split(args, ("-e", "--exclude"))
    if any(_short(a.split("e", 1)[0] if a[:2] != "--" else a, "n") or _is(a, "--dry-run") for a in opts):
        return
    if any(_short(a.split("e", 1)[0] if a[:2] != "--" else a, "f") or _is(a, "--force") for a in opts):
        if sh.from_disk:
            clean_in_script(sh, args, env, opts, ops)
        else:
            sh.hit("high", "Deletes untracked files (git clean -f)")
    elif any(a[:1] == UU for a in ops):
        sh.hit("high", "Deletes untracked files (git clean with run-time options)", guess=True)


def clean_in_script(sh: "Shell", args: list[str], env: "Env", opts: list[str], ops: list[str]) -> None:
    """A script is often run for something else, so stop only if this clean would delete something now."""
    options = [f"-{c}" for c in "dxX" if any(_short(a.split("e", 1)[0], c) for a in opts)]
    for i, a in enumerate(args):
        if a in ("-e", "--exclude") and i + 1 < len(args):
            options += ["-e", plain(args[i + 1])]
        elif a.startswith("--exclude="):
            options.append(plain(a))
    specs = [plain(o) for o in ops if not unknown(o)]
    for cwd in env.cwds:
        # A folder only known at run time is almost always the project (`cd "$(dirname "$0")/.."`).
        folder = real(cwd if cwd is not None and not unknown(cwd) else sh.paths.cwd)
        if env.remote or not os.path.isdir(folder):
            continue
        found = sh.ask_git(gitstate.would_clean, folder, tuple(options), tuple(specs))
        if found is None:
            sh.hit("high", "The script deletes untracked files (git clean -f), and which ones can't be checked", guess=True, checked=True)
        elif found:
            more = f" and {len(found) - 3} more" if len(found) > 3 else ""
            sh.hit("high", f"The script deletes untracked files (git clean -f): {', '.join(found[:3])}{more}", checked=True)
        else:
            continue
        return


def checkout(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, ops = _split(args, ("-b", "-B", "--orphan", "--conflict"))
    if any(_short(a, "f") or _is(a, "--force") for a in opts):
        sh.hit("high", "Discards local changes while switching branch")
    if any(_short(a, "p") or _is(a, "--patch") for a in opts):
        return
    if any(_WHOLE_TREE.match(plain(o)) for o in ops):
        sh.hit("high", "Discards every uncommitted change in the folder")
    elif not any(_short(a, "bfB") or _is(a, "--force", "--orphan") for a in opts):
        named_files(sh, env, args, ops)
    if any(a == "-B" for a in args):
        sh.hit("medium", "Moves an existing branch to another commit")


def named_files(sh: "Shell", env: "Env", args: list[str], ops: list[str]) -> None:
    """`git checkout [commit] [--] file ...`: tell files apart from branch names, as git does."""
    if "--" in args:
        cut = args.index("--")
        files, tree = args[cut + 1:], any(not a.startswith("-") for a in args[:cut])
    elif "--pathspec-from-file" in " ".join(args):
        files, tree = [], False
        overwrites(sh, env, [UU], staged=False)
    else:       # a word is a file if it is there to be overwritten; otherwise it names a branch or commit
        files = [o for o in ops if any(c in GLOBS for c in o) or any(_exists(sh, o, c) for c in env.cwds)]
        tree = bool(files) and ops[0] not in files
    if files:
        overwrites(sh, env, files, staged=tree, untracked=tree)


def _exists(sh: "Shell", word: str, cwd: str | None) -> bool:
    full = None if unknown(word) else sh.paths.resolve(plain(word), cwd)
    return bool(full) and os.path.lexists(real(full))


def overwrites(sh: "Shell", env: "Env", files: list[str], staged: bool, untracked: bool = False) -> None:
    """Stop only if one of `files` holds changes that are not committed. Git is asked, and only asked."""
    names = [plain(f) for f in files if not unknown(f)]
    if len(names) < len(files):
        names = []      # some name is only known when it runs: then any uncommitted change is at risk
    for cwd in env.cwds:
        found: list[str] | None = None
        if cwd is not None and not env.remote:
            folder = real(cwd)
            if not os.path.isdir(folder):
                continue        # git would fail there too
            found = sh.ask_git(gitstate.lost, folder, tuple(names), staged, untracked, sh.own)
        if found is None:
            # In a script already on disk, a guess is not worth a question: the script is often run for something else.
            sh.hit("high", "Overwrites files with git, and whether they hold uncommitted changes can't be checked",
                   guess=True, checked=not sh.from_disk)
        elif found:
            more = f" and {len(found) - 3} more" if len(found) > 3 else ""
            sh.hit("high", f"Discards uncommitted changes in {', '.join(found[:3])}{more}", checked=bool(names) or not sh.from_disk)
        else:
            continue
        return


def switch(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, _ = _split(args, ("-c", "-C", "--create", "--force-create", "--orphan"))
    if any(_short(a, "f") or _is(a, "--force", "--discard-changes") for a in opts if a[:14] != "--force-create"):
        sh.hit("high", "Discards local changes while switching branch")
    if any(a in ("-C", "--force-create") for a in args):
        sh.hit("medium", "Moves an existing branch to another commit")


def restore(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, ops = _split(args, ("-s", "--source"))
    staged = any(_short(a, "S") or _is(a, "--staged") for a in opts)
    worktree = any(_short(a, "W") or _is(a, "--worktree") for a in opts)
    if (staged and not worktree) or any(_short(a, "p") or _is(a, "--patch") for a in opts):
        return
    if any(_WHOLE_TREE.match(plain(o)) for o in ops):
        sh.hit("high", "Discards every uncommitted change in the folder")
        return
    source = any(_short(a, "s") or _is(a, "--source") for a in opts) or any(a in ("-s", "--source") for a in args)
    if any(_is(a, "--pathspec-from-file") for a in opts):
        ops = [UU]
    if ops:
        overwrites(sh, env, ops, staged=staged and worktree, untracked=source or staged)


_BRANCH_LONG = ("--all", "--abbrev", "--color", "--column", "--contains", "--copy", "--create-reflog", "--delete", "--edit-description", "--force",
                "--format", "--ignore-case", "--list", "--merged", "--move", "--no-abbrev", "--no-color", "--no-column", "--no-contains", "--no-delete",
                "--no-force", "--no-format", "--no-merged", "--no-track", "--points-at", "--quiet", "--recurse-submodules", "--remotes",
                "--set-upstream-to", "--show-current", "--sort", "--track", "--unset-upstream", "--verbose", "--help", "--omit-empty")
_BRANCH_VALUE = ("--format", "--sort", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--set-upstream-to")


def branch(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    delete = force = overwrite = move = remote = False
    ops: list[str] = []
    it = iter(args)
    for a in it:
        if a in ("--", "--end-of-options"):
            ops.extend(it)
        elif a.startswith("--"):
            head, eq, _ = a.partition("=")
            names = [head] if head in _BRANCH_LONG else [n for n in _BRANCH_LONG if n.startswith(head)]
            if len(names) != 1:
                if unknown(a) and fnmatch.fnmatchcase("--delete", "".join("*" if c in UNKNOWN else c for c in a)):
                    delete = force = True     # an unknown ending may as well be --delete --force
                continue
            name = names[0]
            if name == "--help":
                return
            if name in _BRANCH_VALUE:
                if not eq:
                    next(it, None)
            elif name in ("--delete", "--no-delete"):
                delete = name == "--delete"
            elif name in ("--force", "--no-force"):
                force = name == "--force"
            elif name in ("--remotes", "--no-remotes"):
                remote = name == "--remotes"
            elif name in ("--move", "--copy"):
                move = True
        elif a.startswith("-") and len(a) > 1:
            if "h" in a:
                return
            delete = delete or "d" in a or "D" in a or unknown(a[1:])
            force = force or "D" in a or unknown(a[1:])
            remote = remote or "r" in a
            overwrite = overwrite or "M" in a or "C" in a
            move = move or "m" in a or "c" in a
            force = force or "f" in a
            if a.endswith("u"):
                next(it, None)
        else:
            ops.append(a)
    # `git branch -d` alone is left to git, which refuses a branch whose commits are not merged.
    if delete and (force or remote):
        sh.hit("high", "Deletes a git branch")
    elif delete and any(UU in o for o in ops):
        sh.hit("high", "Deletes a git branch, with options only known at run time", guess=True)
    elif delete:
        return
    elif overwrite or force:
        sh.hit("high", "Overwrites or force-deletes a branch")
    elif any(o[:1] == UU for o in ops):
        sh.hit("high", "Changes git branches with options only known at run time", guess=True)


def stash(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if args and args[0] in ("clear", "drop"):
        sh.hit("high", "Deletes git stashes")
    elif args and args[0][:1] == UU:
        sh.hit("medium", "Runs a stash command only known at run time", guess=True)


def rm(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, _ = _split(args)
    if any(_short(a, "n") or _is(a, "--dry-run", "--cached") for a in opts):
        return
    if any(_short(a, "f") or _is(a, "--force") for a in opts):
        sh.hit("high", "Force-removes tracked files")


def push(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, ops = _split(args, ("-o", "--push-option", "--repo", "--receive-pack", "--exec"))
    for i, a in enumerate(args[:-1]):
        if a in ("--receive-pack", "--exec"):
            sh.text(plain(args[i + 1]), env.fork(), lenient=True)
    if any(_short(a, "n") or _is(a, "--dry-run") for a in opts):
        return
    force = False
    for a in opts:
        if _is(a, "--no-force"):
            force = False
        elif _short(a, "f") or a.startswith("--force-with-lease") or (_is(a, "--force") and not a.startswith("--force-if")):
            force = True
    if force:
        sh.hit("high", "Force-pushes git history")
    if any(_short(a, "d") or _is(a, "--delete", "--mirror", "--prune") for a in opts) or any(re.match(r"\+.|:.", plain(o)) for o in ops):
        sh.hit("high", "Force-pushes or deletes remote refs")
    elif any(o[:1] == UU for o in ops[2:]):
        sh.hit("medium", "Pushes refs only known at run time", guess=True)


def erase(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    sh.hit("high", "Erases git history objects")


def update_ref(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(_short(a, "d") for a in args) or ("--stdin" in args and ("delete" in stdin or unknown(stdin))):
        erase(sh, args, env, stdin)


def read_tree(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(_is(a, "--reset") for a in args):
        erase(sh, args, env, stdin)


def reflog(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(_short(a, "n") or a == "--dry-run" for a in args):
        return
    if args[:1] in (["delete"], ["drop"]) or (args[:1] == ["expire"] and any(re.match(r"--expire(-unreachable)?=(now|all|0|\d+\.(second|minute)s?)", a) for a in args)):
        erase(sh, args, env, stdin)


def gc(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(re.match(r"--prune=(now|all|0|\d+\.(second|minute)s?)", a) for a in args):
        erase(sh, args, env, stdin)


def prune(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if not any(_short(a, "n") or a == "--dry-run" for a in args):
        erase(sh, args, env, stdin)


def filter_history(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(_is(a, "--dry-run", "--analyze") for a in args):
        return
    sh.hit("high", "Rewrites the whole git history")
    for i, a in enumerate(args[:-1]):
        if a.endswith("-filter"):
            sh.text(plain(args[i + 1]), env.fork(), lenient=True)


def tag(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    opts, _ = _split(args, ("-m", "-F", "-u", "--message", "--file", "--format", "--sort"))
    if any(re.fullmatch(r"-d|--delete", a) for a in opts):
        sh.hit("high", "Deletes a git tag")


def worktree(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if args[:1] == ["remove"] and any(_short(a, "f") or _is(a, "--force") for a in args):
        sh.hit("high", "Removes a worktree and its uncommitted changes")


def submodule(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    commands(sh, "submodule", args, env)
    if "deinit" in args and any(_short(a, "f") or _is(a, "--force") for a in args):
        sh.hit("high", "Removes a submodule and its uncommitted changes")


def checkout_index(sh: "Shell", args: list[str], env: "Env", stdin: str) -> None:
    if any(_short(a, "f") or _is(a, "--force") for a in args):
        sh.hit("high", "Discards every uncommitted change in the folder")


_RULES = {"reset": reset, "clean": clean, "checkout": checkout, "co": checkout, "switch": switch, "restore": restore, "branch": branch, "stash": stash,
          "rm": rm, "push": push, "update-ref": update_ref, "read-tree": read_tree, "reflog": reflog, "gc": gc, "prune": prune,
          "filter-branch": filter_history, "filter-repo": filter_history, "tag": tag, "worktree": worktree, "submodule": submodule,
          "checkout-index": checkout_index}
