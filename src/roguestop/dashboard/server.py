"""A small local web server for the admin dashboard. Standard library only.

It is read-only: it never writes to the audit log or the policy. By default it
listens on 127.0.0.1 and rejects requests whose Host header is not local, which
stops other websites from reading it through DNS rebinding. When bound to any
other address it requires an access token.
"""

from __future__ import annotations

import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..httpserver import LocalServer
from . import data

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class DashboardConfig:
    def __init__(self, log_path: str | None = None, policy_path: str | None = None, policy_from: str | None = None,
                 token: str | None = None, allowed_hosts: set[str] | None = None) -> None:
        self.reader = data.LogReader(log_path)
        self.policy_path = policy_path
        self.policy_from = policy_from
        self.token = token
        self.allowed_hosts = allowed_hosts  # None = any Host header (token required then)


def _page() -> bytes:
    return resources.files("roguestop.dashboard").joinpath("static/index.html").read_bytes()


class Handler(BaseHTTPRequestHandler):
    server_version = "RogueStopDashboard"
    cfg: DashboardConfig

    def log_message(self, fmt: str, *args: Any) -> None:  # keep the terminal quiet
        pass

    # -- plumbing --------------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj: Any, status: int = 200) -> None:
        self._send(status, json.dumps(obj, default=str).encode(), "application/json")

    def _host_ok(self) -> bool:
        if self.cfg.allowed_hosts is None:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            name = host.split("]")[0] + "]"
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in self.cfg.allowed_hosts

    def _token_ok(self, query: dict[str, str]) -> bool:
        if not self.cfg.token:
            return True
        given = self.headers.get("X-RogueStop-Token") or query.get("token") or ""
        return hmac.compare_digest(given.encode(), self.cfg.token.encode())

    # -- routes ----------------------------------------------------------------
    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}
        if not self._host_ok():
            return self._send(421, b"Unexpected Host header", "text/plain")
        if url.path in ("/", "/index.html"):
            # The page itself carries no data; the API calls carry the token.
            return self._send(200, _page(), "text/html; charset=utf-8")
        if not url.path.startswith("/api/"):
            return self._send(404, b"Not found", "text/plain")
        if not self._token_ok(q):
            return self._json({"error": "missing or wrong access token"}, 401)
        try:
            self._api(url.path[len("/api/"):], q)
        except Exception as exc:  # pragma: no cover - surfaced to the UI instead of a dropped connection
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    def _api(self, route: str, q: dict[str, str]) -> None:
        reader = self.cfg.reader
        records = reader.records()
        if route == "version":
            return self._json({"version": reader.version()})
        if route == "overview":
            rows = data.filter_records(records, q)
            return self._json({
                "version": reader.version(),
                "log": str(reader.path),
                "summary": data.summary(rows, q),
                "facets": data.facets(records),
                "integrity": reader.verify(),
            })
        if route == "events":
            rows = data.filter_records(records, q)
            limit = max(1, min(int(q.get("limit", 200) or 200), 2000))
            offset = max(0, int(q.get("offset", 0) or 0))
            newest = list(reversed(rows))
            return self._json({"total": len(rows), "events": [data.event_row(r) for r in newest[offset:offset + limit]]})
        if route == "event":
            detail = data.event_detail(records, int(q.get("id", -1)))
            return self._json(detail) if detail else self._json({"error": "no such event"}, 404)
        if route == "sessions":
            q2 = {k: v for k, v in q.items() if k != "session"}
            return self._json({"sessions": data.sessions(data.filter_records(records, q2))})
        if route == "session":
            sid = q.get("id", "")
            rows = [r for r in records if r.get("session") == sid]
            if not rows:
                return self._json({"error": "no such session"}, 404)
            return self._json({"session": data.sessions(rows)[0], "events": [data.event_row(r) for r in rows]})
        if route == "integrity":
            return self._json(reader.verify())
        if route == "policy":
            return self._json(data.policy_view(self.cfg.policy_path, self.cfg.policy_from))
        return self._json({"error": "unknown endpoint"}, 404)


def make_server(host: str, port: int, cfg: DashboardConfig) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"cfg": cfg})
    srv = LocalServer((host, port), handler)
    srv.daemon_threads = True
    return srv


def configure_access(host: str, token: str | None) -> tuple[str | None, set[str] | None]:
    """Loopback: Host-header check, token optional. Anything else: token required."""
    if host in LOCAL_HOSTS:
        return token, set(LOCAL_HOSTS)
    return token or secrets.token_urlsafe(24), None
