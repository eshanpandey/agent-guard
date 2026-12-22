"""Admin dashboard: data queries, the HTTP API and its access checks."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from roguestop.audit import AuditLog
from roguestop.dashboard import data
from roguestop.dashboard.demo import write_demo_log
from roguestop.dashboard.server import DashboardConfig, configure_access, make_server
from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop import policy
from roguestop.policy import from_dict

NOW = 1_800_000_000.0


@pytest.fixture
def log_path(tmp_path):
    path = tmp_path / "audit.jsonl"
    engine = Engine(from_dict({"workspace": "/w"}), audit=AuditLog(path))
    calls = [
        ("s1", "claude-code", "Bash", {"command": "ls -la"}, NOW - 7200),
        ("s1", "claude-code", "Bash", {"command": "rm -rf ~"}, NOW - 3500),
        ("s2", "codex", "Bash", {"command": "cat ~/.aws/credentials"}, NOW - 600),
        ("s2", "codex", "Read", {"file_path": "/w/README.md"}, NOW - 300),
    ]
    for session, agent, tool, args, t in calls:
        engine.evaluate(ToolCall(tool=tool, args=args, session_id=session, agent=agent, cwd="/w", timestamp=t))
    return path


def test_summary_counts_and_timeline(log_path):
    recs = data.LogReader(log_path).records()
    s = data.summary(recs, {"range": "24h"}, now=NOW)
    assert s["events"] == 4 and s["sessions"] == 2
    assert s["decisions"]["block"] == 1 and s["decisions"]["allow"] >= 1
    assert sum(sum(p[d] for d in data.DECISIONS) for p in s["timeline"]["points"]) == 4
    assert {o["id"] for o in s["owasp"]} == {f"ASI{i:02d}" for i in range(1, 11)}
    assert any(r["id"] == "destructive_command" for r in s["rules"])


def test_filters(log_path):
    recs = data.LogReader(log_path).records()
    assert len(data.filter_records(recs, {"range": "1h"}, now=NOW)) == 3
    assert [r["args"]["command"] for r in data.filter_records(recs, {"decision": "block"}, now=NOW)] == ["rm -rf ~"]
    assert {r["session"] for r in data.filter_records(recs, {"agent": "codex"}, now=NOW)} == {"s2"}
    assert len(data.filter_records(recs, {"severity": "high"}, now=NOW)) == 2
    assert len(data.filter_records(recs, {"rule": "credential_access"}, now=NOW)) == 1
    assert len(data.filter_records(recs, {"q": "readme"}, now=NOW)) == 1


def test_sessions_riskiest_first(log_path):
    rows = data.sessions(data.LogReader(log_path).records())
    assert [r["session"] for r in rows] == ["s1", "s2"]
    assert rows[0]["max_severity"] == "critical" and rows[0]["block"] == 1 and rows[0]["events"] == 2


def test_reader_reloads_and_detects_tampering(log_path):
    reader = data.LogReader(log_path)
    assert reader.verify()["ok"] and len(reader.records()) == 4
    lines = log_path.read_text().splitlines()
    lines[1] = lines[1].replace("rm -rf ~", "echo hi")
    log_path.write_text("\n".join(lines) + "\n")
    v = reader.verify()
    assert not v["ok"] and "record 2" in v["message"]


def test_missing_log_is_empty(tmp_path):
    reader = data.LogReader(tmp_path / "none.jsonl")
    assert reader.records() == [] and reader.verify()["ok"]
    assert data.summary([], {"range": "24h"})["events"] == 0


def test_policy_view_reads_nearest_file(tmp_path):
    (tmp_path / ".roguestop.yaml").write_text("mode: enforce\ndisabled_rules: [unpinned_model]\n")
    policy.trust(tmp_path / ".roguestop.yaml")
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    view = data.policy_view(None, str(sub))
    assert view["effective"]["mode"] == "enforce"
    assert view["source"].endswith(".roguestop.yaml")
    assert {r["id"]: r["enabled"] for r in view["rules"]}["unpinned_model"] is False


def test_policy_view_reports_broken_policy(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("mode: yolo\n")
    view = data.policy_view(str(bad), None)
    assert "yolo" in view["error"] and view["effective"]["mode"] == "guard"


def test_demo_log_is_valid_and_has_every_decision(tmp_path):
    path = write_demo_log(tmp_path / "demo.jsonl", now=NOW)
    reader = data.LogReader(path)
    assert reader.verify()["ok"]
    s = data.summary(reader.records(), {"range": "24h"}, now=NOW)
    assert all(s["decisions"][d] > 0 for d in data.DECISIONS)
    assert s["events"] == sum(s["decisions"].values())


# -- HTTP ----------------------------------------------------------------------

@pytest.fixture
def serve(log_path):
    servers = []

    def start(host="127.0.0.1", token=None):
        token, hosts = configure_access(host, token)
        srv = make_server(host, 0, DashboardConfig(log_path=str(log_path), token=token, allowed_hosts=hosts))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}", token

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as err:
        return err.code, err.read(), err.headers


def test_api_endpoints(serve):
    base, _ = serve()
    status, body, headers = get(base + "/")
    assert status == 200 and b"RogueStop" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    status, body, _ = get(base + "/api/overview?range=")
    ov = json.loads(body)
    assert ov["summary"]["events"] == 4 and ov["integrity"]["ok"]
    assert "codex" in ov["facets"]["agents"]
    events = json.loads(get(base + "/api/events?range=&decision=block")[1])
    assert events["total"] == 1 and events["events"][0]["summary"] == "rm -rf ~"
    detail = json.loads(get(base + f"/api/event?id={events['events'][0]['id']}")[1])
    assert detail["findings"] and detail["hash"]
    sess = json.loads(get(base + "/api/session?id=s2")[1])
    assert sess["session"]["events"] == 2 and len(sess["events"]) == 2
    assert json.loads(get(base + "/api/sessions?range=")[1])["sessions"][0]["session"] == "s1"
    assert json.loads(get(base + "/api/policy")[1])["effective"]["mode"] == "guard"
    assert get(base + "/api/event?id=999")[0] == 404
    assert get(base + "/api/nope")[0] == 404
    assert get(base + "/etc/passwd")[0] == 404


def test_rejects_foreign_host_header(serve):
    base, _ = serve()
    assert get(base + "/api/overview", {"Host": "attacker.example"})[0] == 421
    assert get(base + "/api/overview", {"Host": "localhost:1234"})[0] == 200


def test_token_required_off_localhost(serve):
    token, hosts = configure_access("0.0.0.0", None)
    assert token and hosts is None
    base, token = serve(host="0.0.0.0")
    assert get(base + "/")[0] == 200  # the page holds no data
    assert get(base + "/api/overview")[0] == 401
    assert get(base + "/api/overview?token=wrong")[0] == 401
    assert get(base + f"/api/overview?token={token}")[0] == 200
    assert get(base + "/api/overview", {"X-RogueStop-Token": token})[0] == 200


def test_cli_registers_dashboard():
    from click.testing import CliRunner

    from roguestop.cli import main
    result = CliRunner().invoke(main, ["dashboard", "--help"])
    assert result.exit_code == 0 and "--demo" in result.output
