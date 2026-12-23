"""Core data types shared by the engine, integrations and the audit log."""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).strip().upper()]

    def __str__(self) -> str:  # "high" rather than "Severity.HIGH"
        return self.name.lower()


class Decision(str):
    ALLOW = "allow"
    FLAG = "flag"   # allowed, but recorded as suspicious
    ASK = "ask"     # pause and ask a human
    BLOCK = "block"


@dataclass
class ToolCall:
    """A normalised tool invocation, whatever agent framework produced it."""

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    session_id: str = "default"
    agent: str = "unknown"
    cwd: str | None = None
    timestamp: float = field(default_factory=time.time)
    # Optional tool metadata, e.g. MCP annotations {"readOnlyHint": true, "destructiveHint": false}
    meta: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        """Make odd input safe to check. A value the checks trip over would let the call through."""
        self.tool = str(self.tool).encode("utf-8", "replace").decode()        # half an emoji can't be hashed or logged
        self.session_id = self.session_id if isinstance(self.session_id, str) else str(self.session_id)
        if not isinstance(self.args, dict):
            self.args = {} if self.args is None else {"input": self.args}
        self.args = _shallow(self.args)
        self.cwd = _usable_folder(self.cwd)

    def text(self) -> str:
        """All argument values flattened into one string, for pattern matching."""
        return _flatten(self.args)


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    owasp: list[str] = field(default_factory=list)   # OWASP Agentic Top 10 ids, e.g. ASI02
    atlas: list[str] = field(default_factory=list)   # MITRE ATLAS technique ids
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


@dataclass
class Verdict:
    decision: str
    findings: list[Finding] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)   # what RogueStop itself could not do; for the user, not the log
    allow_code: str | None = None      # what the user can pass to `roguestop allow` (see allow.py)
    allowed_by_user: bool = False      # would have asked, but the user had allowed this exact call

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def summary(self, can_ask: bool = False) -> str:
        if not self.findings:
            return "no findings"
        top = sorted(self.findings, key=lambda f: f.severity, reverse=True)
        from .allow import hint
        return "; ".join(f"[{f.severity}] {f.rule_id}: {f.message}" for f in top) + hint(self, can_ask)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "max_severity": str(self.max_severity) if self.max_severity is not None else None,
            "findings": [f.to_dict() for f in self.findings],
            **({"allowed_by_user": True} if self.allowed_by_user else {}),
        }


_MAX_DEPTH = 40


def _shallow(value: Any, depth: int = 0) -> Any:
    """`value`, with anything nested absurdly deep replaced by its text, so that nothing runs out of stack."""
    if isinstance(value, (dict, list, tuple)):
        if depth >= _MAX_DEPTH:
            found, rest = [], [value]
            while rest:
                item = rest.pop()
                if isinstance(item, dict):
                    rest.extend(reversed(list(item.values())))
                elif isinstance(item, (list, tuple)):
                    rest.extend(reversed(item))
                elif item is not None:
                    found.append(str(item))
            return "\n".join(found)
        if isinstance(value, dict):
            return {k: _shallow(v, depth + 1) for k, v in value.items()}
        return [_shallow(v, depth + 1) for v in value]
    return value


def _usable_folder(cwd: Any) -> str | None:
    """`cwd` if the file system can be asked about it (it need not exist), else None."""
    if not isinstance(cwd, str) or not cwd:
        return None
    try:
        cwd.encode()
        os.stat(cwd)
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        pass
    except (OSError, ValueError):       # too long, a null byte, half an emoji
        return None
    return cwd


def _flatten(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        return "\n".join(_flatten(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return "\n".join(_flatten(v) for v in value)
    try:
        return json.dumps(value, default=str)
    except Exception:  # pragma: no cover - defensive
        return str(value)
