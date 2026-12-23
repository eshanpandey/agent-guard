"""Which files a command brings in from the internet, so that running one later can be asked about.

A download and the run are often two separate calls (`curl -o setup.sh ...`, then `bash setup.sh`), so the
paths are kept with the session. A name that ends in `/` means everything under that folder (an unpacked
download). Package installs are not tracked: `pip install` and `npm install` stay quiet.
"""

from __future__ import annotations

import posixpath
from typing import TYPE_CHECKING

from .. import lazyre as re
from .marks import UN, plain, show, unknown

if TYPE_CHECKING:
    from .interp import Env, Shell

MAX_KEPT = 200
_LOCAL = re.compile(r"(?i)^(?:(?:https?|ftp)://)?(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\])(?::\d+)?(?:[/?#]|$)")
_URL = re.compile(r"(?i)^(?:(?:https?|ftps?)://|[\w-]+(?:\.[\w-]+)+(?::\d+)?/)")
# Options of curl and wget that take the next word as their value.
_CURL_VALUE = set("AbcCdDeEFhHKmoPQrtTuUwxXyYz")
_CURL_LONG = {"--header", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--request", "--user", "--user-agent",
              "--referer", "--cookie", "--cookie-jar", "--form", "--upload-file", "--max-time", "--connect-timeout", "--retry",
              "--retry-delay", "--proxy", "--cacert", "--cert", "--key", "--write-out", "--range", "--json", "--url", "--config",
              "--output", "--output-dir", "--resolve"}
_WGET_VALUE = set("aoOtTwQPBUeiADRIXl")
# Folders that many things live in: unpacking a download there must not make all of them downloads.
_SHARED = re.compile(r"(?i)^(?:/usr(?:/local)?|/opt|/etc|/var|/Applications|/Library)$|/(?:s?bin|lib|\.local)$")


def fetches(sh: "Shell", name: str, args: list[str], env: "Env") -> None:
    """Note the files this program saves from a URL."""
    if env.remote:          # saved inside a container or on another machine, not here
        return
    words = [plain(a) for a in args]
    low = [w.lower() for w in words]
    if name in ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod") and "-outfile" in low:
        for i, w in enumerate(low[:-1]):
            if w == "-outfile":
                _keep(sh, args[i + 1], env)
    elif name == "start-bitstransfer" and "-destination" in low[:-1]:
        _keep(sh, args[low.index("-destination") + 1], env)
    elif name == "curl":
        _curl(sh, args, env)
    elif name == "wget":
        _wget(sh, args, env)
    elif name == "certutil" and any(w in ("-urlcache", "/urlcache") for w in low):
        rest = [a for a, w in zip(args, words) if w[:1] not in "-/" or "://" in w]
        if len(rest) == 2:
            _keep(sh, rest[1], env)


def _curl(sh: "Shell", args: list[str], env: "Env") -> None:
    outputs, urls, folder, by_name = [], [], "", False
    it = iter(args)
    for a in it:
        word = plain(a)
        if word.startswith("--"):
            flag, eq, value = word.partition("=")
            if flag in ("--remote-name", "--remote-name-all"):
                by_name = True
            elif flag in _CURL_LONG:
                value = a.partition("=")[2] if eq else next(it, "")
                if flag == "--output":
                    outputs.append(value)
                elif flag == "--output-dir":
                    folder = value
                elif flag == "--url":
                    urls.append(value)
        elif word.startswith("-") and len(word) > 1:
            for i, c in enumerate(word[1:], 1):
                if c == "O":
                    by_name = True
                elif c in _CURL_VALUE:
                    value = a[i + 1:] or next(it, "")
                    if c == "o":
                        outputs.append(value)
                    break
        elif _URL.match(word) or unknown(word):
            urls.append(a)
    if urls and all(_LOCAL.match(plain(u)) for u in urls):
        return
    if by_name:
        outputs += [_name_of(u) for u in urls]
    for out in outputs:
        _keep(sh, out, env, folder)


def _wget(sh: "Shell", args: list[str], env: "Env") -> None:
    output, urls, folder = None, [], ""
    it = iter(args)
    for a in it:
        word = plain(a)
        if word == "--spider":
            return
        if word.startswith("--"):
            flag, eq, _ = word.partition("=")
            if flag in ("--output-document", "--directory-prefix"):
                value = a.partition("=")[2] if eq else next(it, "")
                if flag == "--output-document":
                    output = value
                else:
                    folder = value
        elif word.startswith("-") and len(word) > 1:
            for i, c in enumerate(word[1:], 1):
                if c in _WGET_VALUE:
                    value = a[i + 1:] or next(it, "")
                    if c == "O":
                        output = value
                    elif c == "P":
                        folder = value
                    break
        elif _URL.match(word) or unknown(word):
            urls.append(a)
    if not urls or all(_LOCAL.match(plain(u)) for u in urls):
        return
    if output is not None:
        _keep(sh, output, env)          # wget's -P does not apply to -O
    else:
        for url in urls:
            _keep(sh, _name_of(url), env, folder)


def _name_of(url: str) -> str:
    path = re.sub(r"^[A-Za-z]+://", "", plain(url)).split("?")[0].split("#")[0]
    return path.rsplit("/", 1)[1] if "/" in path else ""


def _keep(sh: "Shell", target: str, env: "Env", folder: str = "") -> None:
    if not target or plain(target) in ("-", "/dev/null", "/dev/stdout", "NUL", "$null"):
        return
    if folder and not plain(target).startswith("/"):
        target = folder.rstrip("/") + "/" + target
    sh.overwrites(target, env)
    sh.env_lost(target, env)
    sh.note("write", env, sh.paths.posix(target))     # an existing file is replaced: undo copies it first
    if path := sh.where(target, env):
        sh.downloads.add(path)


def _overwriting(sh: "Shell", name: str, args: list[str], env: "Env") -> None:
    """Tell undo what an `unzip` or `tar x` would unpack over: (zip?, archive, folder, strip, junk paths)."""
    words = [plain(a) for a in args]
    archive = into = None
    strip, junk, zipped = 0, False, name == "unzip"
    if zipped:
        ops, i = [], 0
        while i < len(args):
            w = words[i]
            if w.startswith("-") and len(w) > 1:
                if "d" in w[1:]:
                    at = w.index("d", 1) + 1
                    into = args[i][at:] if at < len(w) else (args[i + 1] if i + 1 < len(args) else None)
                    i += at >= len(w)
                elif any(c in w[1:] for c in "lntpvzZ"):     # lists, tests or prints, or never overwrites
                    return
                junk = junk or "j" in w[1:].split("d")[0]
            else:
                ops.append(args[i])
            i += 1
        archive = ops[0] if ops else None
        if archive is None:
            return
    elif name in ("tar", "gtar", "bsdtar"):
        extract = False
        for i, w in enumerate(words):
            after = args[i + 1] if i + 1 < len(args) else None
            if w.startswith("--"):
                flag, eq, value = w.partition("=")
                extract = extract or flag in ("--extract", "--get")
                if flag in ("--to-stdout", "--keep-old-files", "--skip-old-files"):
                    return
                if flag == "--file":
                    archive = value if eq else after
                elif flag == "--directory":
                    into = value if eq else after
                elif flag in ("--strip-components", "--strip"):
                    value = value if eq else plain(after or "")
                    strip = int(value) if value.isdigit() else 0
            elif w.startswith("-") or i == 0:
                letters = w.lstrip("-")
                for k, c in enumerate(letters):
                    if c in "fC":
                        value = args[i][len(w) - len(letters) + k + 1:] if w.startswith("-") and letters[k + 1:] else after
                        archive, into = (value, into) if c == "f" else (archive, value)
                        if w.startswith("-") and letters[k + 1:]:
                            break
                        continue
                    if c in "Ok":
                        return
                    extract = extract or c == "x"
        if not extract:
            return
    else:
        return
    spelled = None if archive in (None, "-") else sh.paths.posix(archive)
    sh.note("unpack", env, zipped, spelled, sh.paths.posix(into) if into else ".", strip, junk)


def unpacks(sh: "Shell", name: str, args: list[str], env: "Env", stdin: str) -> None:
    """A downloaded archive unpacked into a folder of its own makes that folder downloaded too."""
    _overwriting(sh, name, args, env)
    words = [plain(a) for a in args]
    if name == "unzip":
        ops = [a for i, a in enumerate(args) if not words[i].startswith("-") and words[i - 1:i] != ["-d"]]
        archive = ops[0] if ops else None
        into = next((args[i + 1] for i, w in enumerate(words[:-1]) if w == "-d"), None)
    elif name in ("tar", "gtar", "bsdtar"):
        mode = words[0] if words else ""
        if not (re.match(r"-?[A-Za-z]*x", mode) or "--extract" in words or "--get" in words):
            return
        archive = next((args[i + 1] for i, w in enumerate(words[:-1]) if re.fullmatch(r"-?[a-zA-Z]*f|--file", w)), None)
        archive = archive or next((w.partition("=")[2] for w in words if w.startswith("--file=")), None)
        into = next((args[i + 1] for i, w in enumerate(words[:-1]) if w in ("-C", "--directory")), None)
        into = into or next((w.partition("=")[2] for w in words if w.startswith("--directory=")), None)
    else:
        return
    piped = UN in stdin and archive in (None, "-")
    if not piped and not (archive and holds(sh, sh.where(archive, env))):
        return
    folder = sh.where(into, env) if into else (env.cwds[0] if env.cwds else None)
    # Not a folder that holds the project, the home folder or all of /tmp: everything in it would be asked about.
    if not folder or folder in ("/", "/tmp", "/var/tmp") or _SHARED.search(folder) or sh.paths.is_home(folder) \
            or folder == sh.paths.workspace or sh.paths.workspace.startswith(folder.rstrip("/") + "/"):
        return
    sh.downloads.add(folder.rstrip("/") + "/")


def holds(sh: "Shell", path: str | None) -> bool:
    """Did this file, or the folder it is in, come from the internet?"""
    if not path or not sh.downloads:
        return False
    if sh.paths.windows:
        path = path.lower()
        kept = {k.lower() for k in sh.downloads}
    else:
        kept = sh.downloads
    return path in kept or any(k.endswith("/") and path.startswith(k) for k in kept)


def follow(sh: "Shell", source: str, dest: str | None, env: "Env") -> None:
    """A copy or a move of a downloaded file is still a downloaded file."""
    if not sh.downloads or not dest or not holds(sh, sh.where(source, env)) or not (to := sh.where(dest, env)):
        return
    if plain(dest).endswith(("/", "\\")) or posixpath.basename(to) in ("bin", ".", "..") or to in env.cwds or to == sh.paths.workspace:
        to = posixpath.join(to, posixpath.basename(plain(source).rstrip("/")))
    sh.downloads.add(to)


def starts(sh: "Shell", name: str, args: list[str], env: "Env") -> None:
    """PowerShell's `Start-Process x.exe` and cmd's `start x.exe` run a program too."""
    if name not in ("start-process", "saps", "start") or not sh.paths.backslash:
        return
    low = [plain(a).lower() for a in args]
    named = next((args[i + 1] for i, w in enumerate(low[:-1]) if w == "-filepath"), None)
    target = named or next((a for a, w in zip(args, low) if w[:1] not in "-/"), None)
    if target:
        runs(sh, target, env)


def runs(sh: "Shell", program: str, env: "Env", script: bool = True) -> None:
    """`program` is about to be run or sourced: ask if it came from the internet.

    `script`: it was handed to a shell or an interpreter, so a plain name means a file in this folder.
    """
    if not sh.downloads or env.remote or unknown(program):
        return
    bare = plain(program)
    named = "/" in bare or "\\" in bare
    path = sh.where(program, env) if named or script else None
    if not holds(sh, path) and not (sh.paths.windows and holds(sh, path := sh.where(program, env))):
        if named:
            return
        # A bare name finds a program on PATH: one that was saved or moved into a bin folder.
        path = next((k for k in sh.downloads if k.endswith("/bin/" + bare)), None)
        if not path:
            return
    sh.hit("high", f"Runs a file that was downloaded from the internet ({show(program)})", rule="supply_chain", path=path)
