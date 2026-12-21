"""Read-only queries over the audit log for the admin dashboard.

Everything here works on the plain JSONL records that `AuditLog` writes, so the
dashboard sees exactly what `roguestop report` and `log verify` see.
"""

from __future__ import annotations

import os
import time
from calendar import timegm
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from ..audit import AuditLog
from ..models import Severity
from ..report import OWASP_AGENTIC, RULES

DECISIONS = ("block", "ask", "flag", "allow")
SEVERITIES = ("critical", "high", "medium", "low", "info")
RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}


def parse_ts(ts: str | None) -> float:
    if not ts:
        return 0.0
    try:
        return float(timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")))
    except (ValueError, TypeError):
        return 0.0


def _sev_rank(value: str | None) -> int:
    if not value:
        return -1
    try:
        return int(Severity.parse(value))
    except (KeyError, ValueError):
        return -1


class LogReader:
    """Loads the audit log, re-reading only when the file changes."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.log = AuditLog(path)
        self._key: tuple[float, int] | None = None
        self._records: list[dict[str, Any]] = []
        self._verify: tuple[bool, int, str] = (True, 0, "0 records, chain intact")

    @property
    def path(self) -> Path:
        return self.log.path

    def version(self) -> str:
        try:
            st = self.path.stat()
            return f"{st.st_mtime_ns}-{st.st_size}"
        except FileNotFoundError:
            return "empty"

    def records(self) -> list[dict[str, Any]]:
        try:
            st = self.path.stat()
            key = (st.st_mtime, st.st_size)
        except FileNotFoundError:
            self._key, self._records = None, []
            self._verify = (True, 0, "no audit log yet")
            return []
        if key != self._key:
            recs = []
            for i, rec in enumerate(self.log.records()):
                rec = dict(rec)
                rec["_id"] = i
                rec["_t"] = parse_ts(rec.get("ts"))
                recs.append(rec)
            self._records = recs
            self._verify = self.log.verify()
            self._key = key
        return self._records

    def verify(self) -> dict[str, Any]:
        self.records()
        ok, n, msg = self._verify
        return {"ok": ok, "checked": n, "message": msg, "path": str(self.path)}


# -- filtering ---------------------------------------------------------------

def filter_records(records: Iterable[dict[str, Any]], q: dict[str, str], now: float | None = None) -> list[dict[str, Any]]:
    """Apply the dashboard's filter bar. Unknown or empty keys are ignored."""
    now = time.time() if now is None else now
    since = RANGES.get(q.get("range", ""))
    decision = q.get("decision") or ""
    floor = _sev_rank(q.get("severity")) if q.get("severity") else None
    agent = q.get("agent") or ""
    session = q.get("session") or ""
    rule = q.get("rule") or ""
    tool = q.get("tool") or ""
    text = (q.get("q") or "").lower()
    out = []
    for r in records:
        if since and r["_t"] < now - since:
            continue
        if decision and r.get("decision") != decision:
            continue
        if floor is not None and _sev_rank(r.get("max_severity")) < floor:
            continue
        if agent and r.get("agent") != agent:
            continue
        if session and r.get("session") != session:
            continue
        if tool and r.get("tool") != tool:
            continue
        if rule and not any(f.get("rule_id") == rule for f in r.get("findings", [])):
            continue
        if text and text not in _haystack(r):
            continue
        out.append(r)
    return out


def _haystack(r: dict[str, Any]) -> str:
    parts = [str(r.get("tool", "")), str(r.get("session", "")), str(r.get("agent", "")), str(r.get("args", ""))]
    parts += [f.get("message", "") + " " + f.get("rule_id", "") for f in r.get("findings", [])]
    return " ".join(parts).lower()


# -- views -------------------------------------------------------------------

def event_row(r: dict[str, Any]) -> dict[str, Any]:
    findings = r.get("findings", [])
    top = max(findings, key=lambda f: _sev_rank(f.get("severity")), default=None)
    return {
        "id": r["_id"],
        "ts": r.get("ts"),
        "event": r.get("event"),
        "session": r.get("session"),
        "agent": r.get("agent"),
        "tool": r.get("tool"),
        "decision": r.get("decision"),
        "max_severity": r.get("max_severity"),
        "rules": sorted({f.get("rule_id") for f in findings}),
        "message": top.get("message") if top else "",
        "summary": _arg_summary(r.get("args")),
    }


def _arg_summary(args: Any, limit: int = 160) -> str:
    if isinstance(args, dict):
        for key in ("command", "cmd", "file_path", "path", "url", "query", "to", "sql"):
            if key in args and isinstance(args[key], str):
                s = args[key]
                break
        else:
            s = ", ".join(f"{k}={v}" for k, v in args.items())
    else:
        s = "" if args is None else str(args)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def event_detail(records: list[dict[str, Any]], event_id: int) -> dict[str, Any] | None:
    if event_id < 0 or event_id >= len(records):
        return None
    r = records[event_id]
    return {k: v for k, v in r.items() if k != "_t"} | {"id": r["_id"]}


def _bucket_size(span: float) -> int:
    for size in (60, 300, 900, 3600, 6 * 3600, 86400):
        if span / size <= 48:
            return size
    return 7 * 86400


def summary(records: list[dict[str, Any]], q: dict[str, str] | None = None, now: float | None = None) -> dict[str, Any]:
    q = q or {}
    now = time.time() if now is None else now
    decisions: Counter[str] = Counter()
    severities: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    owasp: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    agents: Counter[str] = Counter()
    sessions: set[str] = set()
    for r in records:
        decisions[r.get("decision", "?")] += 1
        tools[r.get("tool", "?")] += 1
        agents[r.get("agent", "?")] += 1
        sessions.add(r.get("session", "?"))
        if r.get("max_severity"):
            severities[r["max_severity"]] += 1
        for f in r.get("findings", []):
            rules[f.get("rule_id", "?")] += 1
            for o in f.get("owasp", []):
                owasp[o] += 1

    # Time series of decisions. A fixed range uses the whole window; "all" spans the data.
    span = RANGES.get(q.get("range", ""))
    times = [r["_t"] for r in records if r["_t"]]
    if span:
        start, end = now - span, now
    elif times:
        start, end = min(times), max(times)
    else:
        start = end = now
    size = _bucket_size(max(end - start, 60))
    first = int(start // size) * size
    n = int((end - first) // size) + 1
    series = [{"t": first + i * size, **{d: 0 for d in DECISIONS}} for i in range(n)]
    for r in records:
        if not r["_t"]:
            continue
        i = int((r["_t"] - first) // size)
        if 0 <= i < n and r.get("decision") in DECISIONS:
            series[i][r["decision"]] += 1

    return {
        "events": len(records),
        "sessions": len(sessions),
        "decisions": {d: decisions.get(d, 0) for d in DECISIONS},
        "severities": {s: severities.get(s, 0) for s in SEVERITIES},
        "rules": [{"id": k, "count": v, "label": RULES.get(k, "Custom rule")} for k, v in rules.most_common()],
        "owasp": [{"id": k, "count": owasp.get(k, 0), "label": v} for k, v in OWASP_AGENTIC.items()],
        "tools": [{"id": k, "count": v} for k, v in tools.most_common(10)],
        "agents": [{"id": k, "count": v} for k, v in agents.most_common()],
        "timeline": {"bucket_seconds": size, "points": series},
    }


def sessions(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by: dict[str, dict[str, Any]] = {}
    rules: dict[str, set[str]] = defaultdict(set)
    for r in records:
        sid = r.get("session", "?")
        s = by.get(sid)
        if s is None:
            s = by[sid] = {"session": sid, "agent": r.get("agent"), "first": r.get("ts"), "last": r.get("ts"),
                           "_last_t": r["_t"], "events": 0, "max_severity": None, **{d: 0 for d in DECISIONS}}
        s["events"] += 1
        s["last"] = r.get("ts")
        s["_last_t"] = r["_t"]
        if r.get("decision") in DECISIONS:
            s[r["decision"]] += 1
        if _sev_rank(r.get("max_severity")) > _sev_rank(s["max_severity"]):
            s["max_severity"] = r.get("max_severity")
        rules[sid].update(f.get("rule_id") for f in r.get("findings", []))
    out = []
    for sid, s in by.items():
        s["rules"] = sorted(rules[sid])
        out.append(s)
    # Riskiest first, then most recent.
    out.sort(key=lambda s: (-_sev_rank(s["max_severity"]), -s["_last_t"]))
    for s in out:
        s.pop("_last_t")
    return out


def facets(records: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Values for the filter dropdowns."""
    return {
        "agents": sorted({str(r.get("agent")) for r in records}),
        "tools": sorted({str(r.get("tool")) for r in records}),
        "rules": sorted({f.get("rule_id") for r in records for f in r.get("findings", [])}),
    }


def policy_view(policy_path: str | None, search_from: str | None) -> dict[str, Any]:
    """The policy the guard would load from here, as data plus its source text."""
    from ..policy import POLICY_FILENAMES, default_policy_text, load

    source = None
    if policy_path:
        source = Path(policy_path)
    elif os.environ.get("ROGUESTOP_POLICY") or os.environ.get("AGENTGUARD_POLICY"):
        source = Path(os.environ.get("ROGUESTOP_POLICY") or os.environ["AGENTGUARD_POLICY"])
    else:
        start = Path(search_from or os.getcwd()).resolve()
        for folder in (start, *start.parents):
            hit = next((folder / n for n in POLICY_FILENAMES if (folder / n).is_file()), None)
            if hit:
                source = hit
                break
    try:
        p = load(str(source)) if source else load(search_from=str(Path(search_from or os.getcwd()).resolve()))
        error = None
    except Exception as exc:  # show a broken policy rather than crash the dashboard
        p, error = None, str(exc)
    text = source.read_text() if source and source.is_file() else default_policy_text()
    view: dict[str, Any] = {"source": str(source) if source else "built-in default policy", "text": text, "error": error}
    if p is not None:
        view["effective"] = {
            "mode": p.mode,
            "workspace": p.workspace,
            "change_freeze": p.change_freeze,
            "allowed_domains": p.allowed_domains,
            "allowed_email_domains": p.allowed_email_domains,
            "production_markers": p.production_markers,
            "rate_limits": {"window_seconds": p.window_seconds, "max_calls_per_tool": p.max_calls_per_tool,
                            "max_messages": p.max_messages, "max_identical_calls": p.max_identical_calls},
            "disabled_rules": sorted(p.disabled_rules),
            "custom_rules": [{"id": c.id, "severity": str(c.severity), "message": c.message} for c in p.custom_rules],
            "classifier": p.classifier,
        }
        view["rules"] = [{"id": k, "label": v, "enabled": k not in p.disabled_rules} for k, v in RULES.items()]
    return view
