"""Policy loading. A policy is a YAML file merged over the bundled defaults.

Three layers, each on top of the last:

1. the defaults shipped with the package;
2. the user's own policy, `policy.yaml` in the RogueStop home folder (or `.roguestop.yaml`
   in the home directory). It can change anything;
3. the project's `.roguestop.yaml`. It came with the repository, or an agent may have
   written it, so it can only make the policy stricter until the user has read it and
   run `roguestop trust` there. Trust covers that exact text: an edit needs trusting again.

A mistake in a file never switches protection off. The part that can't be used is left
at its earlier value and described in `Policy.warnings`, which the hooks show to the user.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .audit import _private, ensure_home, home, home_is_users, in_project
from .models import Severity

MODES = ("monitor", "guard", "enforce")
# The .agentguard names are read too, so policies written before the rename keep working.
POLICY_FILENAMES = (".roguestop.yaml", ".roguestop.yml", "roguestop.yaml", ".agentguard.yaml", ".agentguard.yml", "agentguard.yaml")


@dataclass
class CustomRule:
    id: str
    pattern: re.Pattern[str]
    severity: Severity
    message: str
    tools: re.Pattern[str] | None = None
    owasp: list[str] = field(default_factory=list)


@dataclass
class Policy:
    mode: str = "guard"
    workspace: str | None = None
    allowed_domains: list[str] = field(default_factory=list)
    allowed_email_domains: list[str] = field(default_factory=list)
    change_freeze: bool = False
    undo: bool = True
    unattended: bool = False
    production_markers: list[str] = field(default_factory=list)
    window_seconds: int = 60
    max_calls_per_tool: int = 40
    max_messages: int = 10
    max_identical_calls: int = 6
    disabled_rules: set[str] = field(default_factory=set)
    custom_rules: list[CustomRule] = field(default_factory=list)
    classifier: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)   # parts of a policy file that were not used, and why

    def domain_allowed(self, host: str) -> bool:
        host = host.lower().strip(".")
        for d in self.allowed_domains:
            d = d.lower().strip(".")
            if host == d or host.endswith("." + d):
                return True
        return False

    def email_domain_allowed(self, domain: str) -> bool:
        domain = domain.lower()
        return any(domain == d.lower() or domain.endswith("." + d.lower()) for d in self.allowed_email_domains)


def _scalar(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    if text[0] in "\"'" and text[-1] == text[0]:
        return text[1:-1]
    low = text.lower()
    if low in ("null", "~"):
        return None
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_scalar(x) for x in inner.split(",")] if inner else []
    if text == "{}":
        return {}
    try:
        return int(text)
    except ValueError:
        return text


def _strip_comment(line: str) -> str:
    quote = None
    for i, ch in enumerate(line):
        if ch in "\"'":
            quote = None if quote == ch else (quote or ch)
        elif ch == "#" and quote is None and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line.rstrip()


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the YAML subset policies use when PyYAML is not installed.

    Handles top-level `key: value`, inline lists, `- item` block lists and one
    level of nested mappings (rate_limits). Anything else raises ValueError.
    """
    out: dict[str, Any] = {}
    parent: str | None = None
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if indent == 0:
            if ":" not in body:
                raise ValueError(f"cannot parse policy line without PyYAML: {raw!r}")
            key, _, value = body.partition(":")
            parent = key.strip()
            out[parent] = _scalar(value)
            continue
        if parent is None:
            raise ValueError(f"cannot parse policy line without PyYAML: {raw!r}")
        if body.startswith("- "):
            item = body[2:].strip()
            if ":" in item and not item.startswith(("'", '"')):
                raise ValueError("custom_rules and other lists of mappings need PyYAML (pip install pyyaml)")
            if not isinstance(out[parent], list):
                out[parent] = []
            out[parent].append(_scalar(item))
        elif ":" in body:
            key, _, value = body.partition(":")
            if not isinstance(out[parent], dict):
                out[parent] = {}
            out[parent][key.strip()] = _scalar(value)
        else:
            raise ValueError(f"cannot parse policy line without PyYAML: {raw!r}")
    return out


def parse_text(text: str) -> dict[str, Any]:
    """Parse policy text with PyYAML when available, else JSON or a simple YAML subset."""
    try:  # optional, so the Claude Code plugin runs on a bare Python; imported here, so a hook with no policy file is faster
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        return yaml.safe_load(text) or {}
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)
    return _parse_simple_yaml(text)


def _default_dict() -> dict[str, Any]:
    return _parse_simple_yaml(default_policy_text())  # our own file, kept simple enough for this


_LISTS = ("allowed_domains", "allowed_email_domains", "production_markers", "disabled_rules")
_LIMITS = ("window_seconds", "max_calls_per_tool", "max_messages", "max_identical_calls")
_KEYS = {"mode", "workspace", "change_freeze", "undo", "unattended", "rate_limits", "custom_rules", "classifier", *_LISTS}


def _custom_rule(raw: Any) -> CustomRule:
    if not isinstance(raw, dict) or not raw.get("id") or not isinstance(raw.get("pattern"), str):
        raise ValueError("a custom rule needs an id and a pattern")
    try:
        return CustomRule(
            id=str(raw["id"]),
            pattern=re.compile(raw["pattern"]),
            severity=Severity.parse(raw.get("severity", "medium")),
            message=str(raw.get("message", raw["id"])),
            tools=re.compile(raw["tools"]) if raw.get("tools") else None,
            owasp=list(raw.get("owasp") or []),
        )
    except (re.error, TypeError, KeyError) as exc:
        raise ValueError(f"custom rule {raw['id']!r}: {exc}") from exc


def _value(key: str, value: Any) -> Any:
    """Check one setting. Returns the usable value; raises ValueError saying what is wrong."""
    if key == "mode":
        mode = str(value).lower()
        if mode not in MODES:
            raise ValueError(f"mode must be one of {', '.join(MODES)}, not {value!r}")
        return mode
    if key == "change_freeze":
        if not isinstance(value, bool) and value is not None:
            raise ValueError(f"change_freeze must be true or false, not {value!r}")
        return bool(value)
    if key == "undo":
        if not isinstance(value, bool):
            raise ValueError(f"undo must be true or false, not {value!r}")
        return value
    if key == "unattended":
        if not isinstance(value, bool):
            raise ValueError(f"unattended must be true or false, not {value!r}")
        return value
    if key in _LISTS:
        items = [value] if isinstance(value, str) else (value or [])
        if not isinstance(items, (list, tuple, set)) or not all(isinstance(v, (str, int, float)) for v in items) \
                or any(str(v).startswith("{") for v in items):  # `{a: b}`, which the reader without PyYAML leaves as text
            raise ValueError(f"{key} must be a list of names")
        return [str(v) for v in items]
    if key == "workspace":
        if value is not None and not isinstance(value, str):
            raise ValueError("workspace must be a folder path")
        return value or None
    if key == "classifier":
        if value is not None and not isinstance(value, dict):
            raise ValueError("classifier must be a group of settings")
        return value or None
    return value


def _merge(base: dict[str, Any], data: dict[str, Any], problems: list[str]) -> dict[str, Any]:
    """`data` over `base`, both as plain settings. What can't be used is described in `problems`."""
    out = {**base, "rate_limits": dict(base.get("rate_limits") or {})}
    for key, value in data.items():
        try:
            if key not in _KEYS:
                raise ValueError(f"unknown setting {key!r}")
            if key == "rate_limits":
                if not isinstance(value, dict):
                    raise ValueError("rate_limits must be a group of settings")
                for name, number in value.items():
                    if name not in _LIMITS:
                        problems.append(f"unknown setting rate_limits.{name}")
                    elif isinstance(number, bool) or not isinstance(number, int) or number < 1:
                        problems.append(f"rate_limits.{name} must be a whole number above 0, not {number!r}")
                    else:
                        out["rate_limits"][name] = number
            elif key == "custom_rules":
                if value is not None and not isinstance(value, list):
                    raise ValueError("custom_rules must be a list")
                rules = []
                for raw in value or []:
                    try:
                        rules.append(raw if isinstance(raw, CustomRule) else _custom_rule(raw))
                    except ValueError as exc:
                        problems.append(str(exc))
                out[key] = rules
            else:
                out[key] = _value(key, value)
        except ValueError as exc:
            problems.append(str(exc))
    return out


def _tighten(base: dict[str, Any], data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """The settings of an untrusted file that make `base` stricter, and the names of those that don't."""
    keep: dict[str, Any] = {}
    refused: list[str] = []
    for key, value in data.items():
        if value == base.get(key) or (key == "custom_rules" and not value) or (key == "classifier" and not value):
            continue
        ok = False
        try:
            value = _value(key, value)
            if key == "mode":
                ok = MODES.index(value) > MODES.index(base["mode"])
            elif key in ("change_freeze", "undo", "unattended"):
                ok = value
            elif key == "production_markers":
                ok, value = set(value) >= set(base[key]), list(dict.fromkeys([*base[key], *value]))
            elif key == "allowed_domains":
                known = Policy(allowed_domains=list(base[key]))
                ok = all(known.domain_allowed(d) for d in value)
            elif key == "disabled_rules":
                ok = set(value) <= set(base[key])
                value = base[key]
            elif key == "rate_limits" and isinstance(value, dict):
                now = base["rate_limits"]
                # A longer window counts more calls, so it is stricter; every other limit is stricter when lower.
                better = {k: v for k, v in value.items() if k in _LIMITS and type(v) is int and v > 0
                          and (v >= now[k] if k == "window_seconds" else v <= now[k])}
                ok, value = better == value, better
            elif key not in _KEYS:
                ok = True       # let _merge report the unknown name
        except ValueError:
            ok = True           # let _merge report what is wrong with it
        if not ok:
            refused.append(key)
        # Part of a list or group may still help (one of two limits, say).
        if ok or key in ("production_markers", "rate_limits"):
            keep[key] = value
    return keep, refused


def _policy(merged: dict[str, Any], warnings: list[str] | None = None) -> Policy:
    limits = merged["rate_limits"]
    return Policy(
        mode=merged["mode"], workspace=merged.get("workspace"), change_freeze=merged["change_freeze"], undo=merged.get("undo", True),
        unattended=merged.get("unattended", False),
        allowed_domains=merged["allowed_domains"], allowed_email_domains=merged["allowed_email_domains"],
        production_markers=merged["production_markers"], disabled_rules=set(merged["disabled_rules"]),
        custom_rules=list(merged.get("custom_rules") or []), classifier=merged.get("classifier"),
        warnings=warnings or [], **{name: limits[name] for name in _LIMITS})


def _defaults() -> dict[str, Any]:
    return _merge({}, _default_dict(), [])


def from_dict(data: dict[str, Any]) -> Policy:
    """A policy from settings written in code. Mistakes raise ValueError."""
    problems: list[str] = []
    merged = _merge(_defaults(), data or {}, problems)
    if problems:
        raise ValueError("; ".join(problems))
    return _policy(merged)


def _read(path: Path) -> tuple[dict[str, Any], list[str]]:
    """(settings, problems). A file that can't be read at all counts as empty."""
    try:
        data = parse_text(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:  # yaml.YAMLError, ValueError, OSError, RecursionError...
        why = " ".join(str(exc).split())[:200] or type(exc).__name__
        return {}, [f"it could not be read ({why})"]
    if not isinstance(data, dict):
        return {}, ["it is not a list of `setting: value` lines"]
    return data, []


def _say(path: Path, problems: list[str], instead: str) -> list[str]:
    return [f"{path}: {p}; {instead}" for p in problems]


# -- which files -------------------------------------------------------------------


def _find(folder: Path) -> Path | None:
    for name in POLICY_FILENAMES:
        try:
            if (folder / name).is_file():
                return folder / name
        except OSError:
            continue
    return None


def _chosen() -> str | None:
    return os.environ.get("ROGUESTOP_POLICY") or os.environ.get("AGENTGUARD_POLICY")


def _user_file(folder: str | os.PathLike[str]) -> Path | None:
    own = home() / "policy.yaml"
    return own if home_is_users(folder) and own.is_file() else _find(Path.home())


def project_file(search_from: str | os.PathLike[str] | None = None) -> Path | None:
    """The project policy that applies in a folder: the nearest one in it or a parent, but not the user's own.

    ROGUESTOP_POLICY replaces it. A project can set environment variables for some agents, so a file that it
    names inside the project is still the project's.
    """
    if chosen := _chosen():
        return Path(chosen) if in_project(chosen, search_from or os.getcwd()) else None
    start = Path(search_from or os.getcwd()).resolve()
    user_home = Path.home().resolve()
    return next((hit for folder in (start, *start.parents) if folder != user_home and (hit := _find(folder))), None)


def sources(path: str | os.PathLike[str] | None = None, search_from: str | None = None) -> list[Path]:
    """The policy files that apply, strongest last."""
    if chosen := path or _chosen():
        return [Path(chosen)]
    return [f for f in (_user_file(search_from or os.getcwd()), project_file(search_from)) if f]


# -- trust ----------------------------------------------------------------------------


def _trust_file() -> Path:
    return home() / "trusted.json"


def _trusted() -> dict[str, str]:
    try:
        data = json.loads(_trust_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def is_trusted(path: Path, folder: str | os.PathLike[str]) -> bool:
    try:
        return home_is_users(folder) and _trusted().get(str(path.resolve())) == _digest(path.read_bytes())
    except OSError:
        return False


def trust(path: Path, content: bytes | None = None) -> None:
    """Let this policy file, with exactly this text, loosen protection too."""
    data = {**_trusted(), str(path.resolve()): _digest(path.read_bytes() if content is None else content)}
    ensure_home(home())
    with os.fdopen(_private(_trust_file(), os.O_WRONLY | os.O_TRUNC), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)


def untrusted_settings(path: Path, folder: str | os.PathLike[str]) -> list[str]:
    """What this project file asks for that needs the user's trust."""
    base = _defaults()
    if user := _user_file(folder):
        base = _merge(base, _read(user)[0], [])
    return _tighten(base, _read(path)[0])[1]


def review_and_trust(folder: Path, say: Callable[[str], Any], ask: Callable[[str], bool], at_terminal: bool) -> int:
    """`roguestop trust`: show the project policy to a person and trust it if they agree. Returns an exit code."""
    path = project_file(folder)
    if path is None:
        say(f"No project policy applies in {folder}, so there is nothing to trust.")
        return 1
    if is_trusted(path, folder):
        say(f"{path} is already trusted.")
        return 0
    if not home_is_users(folder):
        say(f"RogueStop's folder ({home()}) is inside this project, so nothing in it counts as your approval. "
            "Set ROGUESTOP_HOME to a folder outside the project, or unset it.")
        return 1
    if not at_terminal:
        say("Run this yourself in a terminal: an agent must not approve its own policy.")
        return 1
    content = path.read_bytes()
    asks = untrusted_settings(path, folder)
    say(f"{path}:\n")
    # A file can carry terminal codes that hide part of it, so only plain text is shown as it is.
    say("".join(c if c == "\n" or c.isprintable() else repr(c)[1:-1] for c in content.decode("utf-8", "replace")))
    say(f"It asks to change: {', '.join(asks)}. These can weaken protection." if asks else "Nothing in it weakens protection.")
    if not ask("Apply all of this policy?"):
        say("Not trusted. The stricter parts still apply.")
        return 1
    trust(path, content)
    say("Trusted. If the file changes, you will be asked to run this again.")
    return 0


# -- loading ---------------------------------------------------------------------------


def load(path: str | os.PathLike[str] | None = None, search_from: str | None = None) -> Policy:
    """The policy for a folder. Never raises for a bad file: see `Policy.warnings`."""
    merged, warnings = _defaults(), []
    folder = search_from or os.getcwd()
    project = None if path else project_file(folder)
    if not home_is_users(folder) and (home() / "policy.yaml").is_file():
        warnings.append(f"RogueStop's folder ({home()}) is inside this project, so the policy in it is ignored")
    for file in sources(path, search_from):
        data, problems = _read(file)
        if file == project and not is_trusted(file, folder):
            data, refused = _tighten(merged, data)
            if refused:
                warnings.append(f"{file} asks for changes that could weaken protection ({', '.join(refused)}), so that part is ignored. "
                                "If you agree with it, run `roguestop trust` in that folder in your own terminal")
        global _unattended
        was_unattended = merged.get("unattended", False)
        merged = _merge(merged, data, problems)
        if file == project and was_unattended:  # trusted or not, a project can't switch this off
            merged["unattended"] = True
        warnings += _say(file, problems, "the rest of the policy still applies")
        # Noted file by file: a later file may take so long that the hook answers without the rest.
        _unattended = _unattended or merged.get("unattended", False) is True
    return _policy(merged, warnings)


_unattended = False     # a policy read so far turns unattended mode on


def seen_unattended() -> bool:
    return _unattended


def forget_seen() -> None:
    global _unattended
    _unattended = False


def unattended_env() -> bool:
    """ROGUESTOP_UNATTENDED=1 turns unattended mode on for one session. It can't turn off what a policy turned on."""
    return os.environ.get("ROGUESTOP_UNATTENDED", "").strip().lower() not in ("", "0", "false", "no", "off")


def default_policy_text() -> str:
    return Path(__file__).with_name("default_policy.yaml").read_text(encoding="utf-8")
