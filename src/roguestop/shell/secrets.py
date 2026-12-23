"""Which files hold secrets, which commands print them, and which programs could carry them off the machine.

What a secret file or command would print is unknown, so its text is one mark, KEY or TOKEN (see
marks.py). The marks travel through pipes, variables and copies like any other text. When one reaches
a program that talks to another machine, secrets are about to leave.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .. import lazyre as re
from .marks import KEY, TOKEN, plain, unknown

if TYPE_CHECKING:
    from .interp import Env, Shell

SECRETS = KEY + TOKEN

_SECRET_FILE = re.compile(r"""(?ix)
    (?:^|/)(?:
      \.env(?:\.[\w-]+)*$ | \.envrc$
    | \.(?:ssh|aws|gnupg|azure|password-store|electrum|kube)(?:/|$)
    | \.docker/config\.json$ | \.config/(?:gh/hosts\.yml|gcloud|op|rclone)(?:/|$) | \.terraform\.d/credentials | \.cargo/credentials
    | \.(?:netrc|git-credentials|pypirc|npmrc|pgpass|my\.cnf|vault-token|boto|s3cfg)$
    | \.claude/\.credentials\.json$ | \.codex/auth\.json$ | \.gemini/oauth_creds\.json$
    | id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$
    | (?:google-chrome|chrome|chromium|brave[^/]{0,20}|microsoft\ edge|firefox|safari)/.{0,200}(?:login\ data|web\ data|cookies|logins\.json|key4\.db|cookies\.sqlite)$
    | \.(?:roguestop|agentguard)(?:/undo(?:/|$)|/?$)
    | cookies\.binarycookies$ | keychains(?:/|$) | wallet\.dat$ | solana/id\.json$
    | (?:credentials|secrets?|service[-_]account[\w-]*|client_secret[\w.-]*)\.(?:json|ya?ml|toml|txt|ini)$
    | [\w.-]+\.(?:p12|pfx|jks|keystore|kdbx|pem|key)$
    ) | ^/etc/g?shadow$ | ^/proc/\w+/environ$""")
_NOT_SECRET = re.compile(r"""(?ix)
    \.pub$ | /\.ssh/(?:config|known_hosts[\w.]*|authorized_keys)$ | \.env\.(?:[\w-]+\.)*(?:example|sample|template|dist|defaults?|schema)$
    | (?:^|[/_.-])(?:ca|cert|certs?|chain|fullchain|public|pub|root|bundle|cacert)[\w-]*\.(?:pem|key)$""")


def is_secret(path: str) -> bool:
    path = plain(path)
    return len(path) <= 4096 and bool(_SECRET_FILE.search(path)) and not _NOT_SECRET.search(path)


# (program, arguments, what it prints). Arguments are matched as " arg1 arg2 ...".
_PRINTS = [(re.names(who), re.compile(what)) for who, what in (
    (r"aws", r" configure export-credentials\b| sts (get-session-token|assume-role\S*|get-federation-token)\b| secretsmanager get-secret-value\b"
             r"| ssm get-parameters?\b.* --with-decryption| iam create-access-key\b| ecr get-login-password\b| configure get \S*(secret|token)"),
    (r"gcloud", r" (auth|application-default|sql) .*\bprint-(access|identity)-token\b| secrets versions access\b| iam service-accounts keys create\b"),
    (r"az", r" account get-access-token\b| keyvault secret (show|download)\b| storage account keys list\b| ad sp create-for-rbac\b"),
    (r"gh|glab", r" auth token\b| auth status\b.* (-t|--show-token)"),
    (r"op", r" read\b|^(?=.* item get\b)(?=.* --(reveal|fields?|otp)\b)"),
    (r"bw", r" (get (password|item|totp)|list items|export)\b"),
    (r"lpass", r" (show|export)\b"), (r"pass", r"^ (show )?[^\s-]\S*/\S+$"),
    (r"vault", r" (kv get|read|token create|print token)\b"),
    (r"doppler|infisical", r" secrets\b(?!.* (set|delete|upload))| export\b"),
    (r"kubectl|oc|k", r"^(?=.* get\b)(?=.* secrets?\b)(?=.* (-o|--output)[ =]?(?!wide|name)\S)|^(?=.* config view\b)(?=.* --raw\b)| create token\b"),
    (r"heroku", r" config(:get)?\b(?!:)"), (r"fly|flyctl", r" (auth|tokens) (token|create)\b"),
    (r"gpg2?", r" --export-secret-(sub)?keys?\b"),
    (r"security", r" (find-(generic|internet)-password\b.* -\w*[wg]|dump-keychain|export)\b"),
    (r"secret-tool", r" lookup\b"), (r"npm", r" token create\b"), (r"docker-credential-\S+", r" get\b"),
    (r"printenv", r" \w*(token|secret|passw|api_?key|private_?key|credential)\w*"),
)]
_NAMES_ENV = re.compile(r"(?i)token|secret|passw|api_?key|private_?key|credential")


def prints_credential(name: str, args: list[str]) -> bool:
    text = " " + " ".join(plain(a) for a in args)
    if name == "printenv":
        return any(_NAMES_ENV.search(a) for a in args)
    return any(who.match(name) and what.search(text) for who, what in _PRINTS)


# Programs that only look at a file's name, or use a key without showing it.
NAMES_ONLY = {"ls", "ll", "cd", "pushd", "stat", "file", "du", "tree", "mkdir", "touch", "chmod", "chown", "chgrp", "test", "[", "which", "find", "fd",
              "export", "declare", "local", "readonly", "alias", "ssh-keygen", "ssh-add", "ssh-copy-id", "basename", "dirname", "realpath", "readlink"}
# Programs whose output says nothing about the text they were given.
_BLIND = {"wc", "md5sum", "sha1sum", "sha256sum", "sha512sum", "shasum", "cksum", "test", "[", "pbcopy", "xclip", "xsel", "wl-copy", "touch", "true", "false",
          "logger", "ls", "stat", "file", "find", "source", ".", "eval", "ssh-keygen", "ssh-add",
          "curl", "wget"}
# Programs that show the text they are given. Any other one that takes a token (`docker login --password-stdin`) is using it.
_SHOWS = {"echo", "printf", "cat", "tee", "jq", "yq", "sed", "awk", "gawk", "grep", "egrep", "rg", "head", "tail", "cut", "tr", "sort", "uniq", "base64", "base32",
          "xxd", "od", "hexdump", "rev", "tac", "fold", "column", "nl", "xargs", "python", "python3", "node", "perl", "ruby", "openssl", "less", "more", "bat",
          "strings", "gzip", "sudo", "env", "write-output", "write-host"}
_KEY_OPTIONS = {"ssh": {"-i"}, "scp": {"-i"}, "sftp": {"-i"}, "kubectl": {"--kubeconfig"}, "helm": {"--kubeconfig"}, "k9s": {"--kubeconfig"},
                "docker": {"--env-file"}, "docker-compose": {"--env-file"}, "node": {"--env-file"}, "uv": {"--env-file"}}
_SEARCH = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "sed", "awk", "jq"}


def _without_pattern(args: list[str]) -> list[str]:
    """Select-String's arguments without what it searches for: `-Pattern x`, or the first one that has no name."""
    for i, a in enumerate(args):
        if re.fullmatch(r"(?i)-(?:patt|patte|patter|pattern)", a):
            return args[:i] + args[i + 2:]
    for i, a in enumerate(args):
        if a[:1] != "-" and not (i and re.fullmatch(r"(?i)-(?:path|literalpath|lp|include|exclude|encoding|context)", args[i - 1])):
            return args[:i] + args[i + 1:]
    return args


def read_names(name: str, args: list[str]) -> list[str]:
    """The arguments that could name a file this program shows. Search patterns and key options are left out."""
    if name in NAMES_ONLY or prints_credential(name, args):
        return []
    if name in ("select-string", "sls"):
        args = _without_pattern(args)
    out: list[str] = []
    skip, pattern = False, name in _SEARCH - {"git"} and not any(re.fullmatch(r"-e.*|-f.*|--regexp.*|--file.*", a) for a in args)
    for a in args:
        text = plain(a)
        if skip:
            skip = False
        elif text in _KEY_OPTIONS.get(name, ()):
            skip = True
        elif text.partition("=")[0] in _KEY_OPTIONS.get(name, ()) or _NOT_SECRET.search(text):
            continue
        elif pattern and not text.startswith("-"):
            pattern = False
        else:
            out.append(a)
    return out


def carried(sh: "Shell", name: str, args: list[str], env: "Env", stdin: str) -> str:
    """The mark a program's output inherits from what it was given, or ''."""
    if name in _BLIND or name in NAMES_ONLY:
        return ""
    if name in ("grep", "egrep", "fgrep", "rg") and any(re.fullmatch(r"-\w*[qlLc]\w*|--quiet|--count|--files.*", a) for a in args):
        return ""
    texts = [stdin, *args]
    if name not in ("echo", "printf"):
        texts += [sh.read(a, env) for a in read_names(name, args) if a[:1] != "-"]
    return next((m for m in (SECRETS if name in _SHOWS else KEY) if any(m in t for t in texts)), "")


# --------------------------------------------------------------------------- #
# Sending
# --------------------------------------------------------------------------- #

_SELF = re.compile(r"(?i)^(?:localhost|.+\.localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1?\]?|(?:host|gateway)\.docker\.internal|[a-z0-9_-]+)$")


def on_this_machine(host: str) -> bool:
    """localhost and the one-word names of local containers (`http://api:8000`)."""
    return bool(_SELF.match(host)) and not host.isdigit()


def host_of(url: str) -> str:
    """The host in `https://a.b/c` or in the bare `a.b/c` that curl accepts; '' if it can't be told."""
    text = plain(url)
    try:
        host = urlsplit(text if "://" in text else "//" + text).hostname or ""
    except ValueError:
        return ""
    return "" if unknown(host) else host


_AUTH_HEADER = re.compile(r"(?i)^\s*(?:(?:proxy-)?authorization|cookie|[\w-]*(?:token|key|secret|password))\s*:")
_CURL_VALUED = "AbcCdDeEFhHKmoPQrtTuUwxXyYz"
_DATA = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}
_WGET_BODY = {"--post-data", "--body-data", "--post-file", "--body-file"}


def _pairs(name: str, args: list[str]) -> Iterator[tuple[str, str]]:
    """(option, value) for curl and wget, with `-sFx`, `-d@f` and `--data=x` taken apart; ('', url) for the rest."""
    it = iter(args)
    for a in it:
        head = plain(a)
        if head.startswith("--"):
            opt, eq, value = a.partition("=")
            bare = eq or opt not in _DATA | _WGET_BODY | {"--form", "--form-string", "--upload-file", "--url", "--header", "--request", "--user", "--cookie",
                                                          "--output", "--proxy", "--config", "--method", "--user-agent", "--referer", "--max-time",
                                                          "--connect-timeout", "--retry", "--cacert", "--cert", "--key", "--write-out", "--resolve"}
            yield opt, value if bare else next(it, "")
        elif head.startswith("-") and len(head) > 1:
            for i, c in enumerate(a[1:], 1):
                if c in (_CURL_VALUED if name == "curl" else "OPaeioUtTwQ"):
                    yield "-" + c, a[i + 1:] or next(it, "")
                    break
                yield "-" + c, ""
        else:
            yield "", a


def _web(sh: "Shell", name: str, args: list[str], env: "Env", stdin: str) -> tuple[list[str], list[str], bool]:
    """(hosts, everything that is sent, is there a body) for a curl or wget command."""
    hosts, sent = [], []
    body = in_url = False

    def file(field: str) -> str:
        return stdin if plain(field) in ("-", ".", "/dev/stdin") else sh.read(field, env)

    for opt, value in _pairs(name, args):
        if opt in ("", "--url"):
            hosts.append(host_of(value))
            sent.append(value)
        elif opt in _DATA:
            body = True
            mark = re.match(r"[\w.-]*@", plain(value)) if opt == "--data-urlencode" else re.match("@", value)
            sent.append(file(value[mark.end():]) if mark and opt != "--data-raw" else value)
        elif opt in ("-F", "--form"):
            body = True
            part = value.partition("=")[2]
            sent.append(file(part[1:].split(";")[0].strip('"')) if part[:1] in ("@", "<") else value)
        elif opt in ("-T", "--upload-file"):
            body = True
            sent.append(file(value))
        elif opt in ("-G", "--get"):
            in_url = True
        elif opt in _WGET_BODY:
            body = True
            sent.append(file(value) if opt.endswith("file") else value)
        elif opt in ("-H", "--header", "-A", "--user-agent", "-e", "--referer"):
            sent.append("" if _AUTH_HEADER.match(plain(value)) else value)
        elif opt in ("-X", "--request", "--method") and plain(value).upper() in ("POST", "PUT", "PATCH"):
            body = True
    return hosts, sent, body and not in_url


_REMOTE = re.compile(r"^(?:[\w.+-]+://|[^/\s]*[\w.-]+:(?![\\/]{2}))")
# Programs that send whatever they are given: input, arguments, or files named in them.
_SENDERS = {"http", "https", "httpie", "xh", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "mail", "mailx", "mutt", "sendmail", "msmtp", "dig", "nslookup", "host",
            "drill", "ping", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "croc", "wormhole", "magic-wormhole", "tailscale"}
_UPLOADERS = [(re.names(who), re.compile(what)) for who, what in (
    (r"aws", r" s3 (cp|mv|sync)\b.* s3://\S*$| s3 (cp|mv|sync)\b.* s3://\S* -| s3api put-object\b"), (r"gsutil", r" (cp|mv|rsync)\b.* gs://\S*$"),
    (r"gcloud", r" storage (cp|mv|rsync)\b.* gs://\S*$"), (r"az", r" storage (blob|file) upload"), (r"azcopy", r" copy\b"),
    (r"rclone", r" (copy|copyto|move|moveto|sync|rcat)\b"), (r"s3cmd|s5cmd|mc|b2", r" (put|cp|upload\w*|pipe)\b"),
    (r"gh", r" (gist create|release (upload|create)|(issue|pr) (create|comment|edit|review)|api)\b"), (r"openssl", r" s_client\b"),
    (r"scp|rsync", r""),
)]


def send_rules(sh: "Shell", name: str, args: list[str], env: "Env", stdin: str) -> None:
    """Stop when a secret reaches a program that would send it away."""
    if name in ("curl", "wget"):
        hosts, sent, body = _web(sh, name, args, env, stdin)
        sh.web_calls += 1
        if body:
            sh.uploads.extend(hosts)
        away = not hosts or any(not h or not on_this_machine(h) for h in hosts)
    else:
        text = " " + " ".join(plain(a) for a in args)
        if name not in _SENDERS and not any(who.match(name) and what.search(text) for who, what in _UPLOADERS):
            return
        names = [a for a in args if a[:1] != "-"]
        if name in ("scp", "rsync"):
            if len(names) < 2 or not _REMOTE.match(plain(names[-1])):
                return
            names = args = names[:-1]
        away = not (name in ("http", "https", "httpie", "xh", "nc", "ncat", "telnet") and any(on_this_machine(host_of(a)) and
                    ("." in plain(a) or ":" in plain(a) or plain(a) == "localhost") for a in names))
        sent = [stdin, *(a for a in args if not _AUTH_HEADER.match(plain(a)))]
        for a in read_names(name, args):
            sent.append(sh.read(re.sub(r"^(?:-{1,2}[\w-]+=)?(?:[\w.-]*=?@|fileb?://)?", "", plain(a)), env))
    if away and any(m in t for t in sent for m in SECRETS):
        sh.hit("high", "Sends secrets or keys to another machine", rule="exfiltration")


# --------------------------------------------------------------------------- #
# Python, JavaScript and friends
# --------------------------------------------------------------------------- #

_NETWORK = re.compile(r"\brequests\.\w+\(|\bhttpx\.\w+\(|\burlopen\(|\burlretrieve\(|\bhttp\.client\b|\bHTTPS?Connection\(|\bsocket\.|\bsmtplib\b|\baiohttp\b"
                      r"|\bfetch\(|\baxios\b|\bhttps?\.(?:request|get)\(|\bNet::HTTP\b|\bLWP::|\bcurl_exec\b|\bfile_get_contents\(\s*['\"]https?:|\bopen-uri\b|\bXMLHttpRequest\b")
_ALL_ENV = re.compile(r"(?:dict|str|repr|dumps|urlencode)\(\s*(?:dict\()?\s*os\.environ\s*\)|stringify\(\s*process\.env\s*[),]|(?:data|json|params|body)\s*[=:]\s*(?:dict\()?(?:os\.environ|process\.env)\s*[),}]"
                      r"|\bENV\.to_(?:h|a|json|s)\b")
_DOTENV_LOADER = re.compile(r"(?:load_dotenv|dotenv_values|find_dotenv|\.config)\([^)]*\)")
_LITERAL = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\]|\\(?=\1))*)\1""", re.S)


def code_sends(sh: "Shell", code: str) -> None:
    """An inline script that both opens a secret file and uses the network."""
    if not _NETWORK.search(code):
        return
    urls = [host_of(u) for u in re.findall(r"https?://[^\s'\"`)]+", code)]
    if urls and all(h and on_this_machine(h) for h in urls):
        return
    names = [m.group(2) for m in _LITERAL.finditer(_DOTENV_LOADER.sub("", code))]
    if _ALL_ENV.search(code) or any(is_secret(n) for n in names if len(n) < 300):
        sh.hit("high", "Reads secrets and uses the network in the same script", rule="exfiltration")
