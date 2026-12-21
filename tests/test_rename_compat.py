"""Policies, variables and log folders from before the Agent Guard -> Keelguard rename keep working."""
from pathlib import Path

from keelguard import audit, policy


def test_legacy_policy_file_is_found(tmp_path):
    (tmp_path / ".agentguard.yaml").write_text("mode: enforce\n")
    assert policy.load(search_from=str(tmp_path)).mode == "enforce"


def test_new_policy_file_wins_over_legacy(tmp_path):
    (tmp_path / ".agentguard.yaml").write_text("mode: enforce\n")
    (tmp_path / ".keelguard.yaml").write_text("mode: monitor\n")
    assert policy.load(search_from=str(tmp_path)).mode == "monitor"


def test_legacy_policy_env(tmp_path, monkeypatch):
    f = tmp_path / "p.yaml"
    f.write_text("mode: monitor\n")
    monkeypatch.setenv("AGENTGUARD_POLICY", str(f))
    assert policy.load(search_from=str(tmp_path)).mode == "monitor"


def test_home_env_and_legacy_folder(tmp_path, monkeypatch):
    monkeypatch.delenv("KEELGUARD_HOME", raising=False)
    monkeypatch.setenv("AGENTGUARD_HOME", str(tmp_path / "old"))
    assert audit.home() == tmp_path / "old"

    monkeypatch.delenv("AGENTGUARD_HOME")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert audit.home() == tmp_path / ".keelguard"
    (tmp_path / ".agentguard").mkdir()
    assert audit.home() == tmp_path / ".agentguard"
    (tmp_path / ".keelguard").mkdir()
    assert audit.home() == tmp_path / ".keelguard"
