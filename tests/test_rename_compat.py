"""Policies, variables and log folders from before the Agent Guard -> RogueStop rename keep working."""
from pathlib import Path

from roguestop import audit, policy


def test_legacy_policy_file_is_found(tmp_path):
    (tmp_path / ".agentguard.yaml").write_text("mode: enforce\n")
    assert policy.load(search_from=str(tmp_path)).mode == "enforce"


def test_new_policy_file_wins_over_legacy(tmp_path):
    (tmp_path / ".agentguard.yaml").write_text("change_freeze: true\n")
    (tmp_path / ".roguestop.yaml").write_text("mode: enforce\n")
    loaded = policy.load(search_from=str(tmp_path))
    assert loaded.mode == "enforce" and not loaded.change_freeze


def test_legacy_policy_env(tmp_path, monkeypatch):
    f = tmp_path / "p.yaml"
    f.write_text("mode: monitor\n")
    monkeypatch.setenv("AGENTGUARD_POLICY", str(f))
    (tmp_path / "project").mkdir()
    assert policy.load(search_from=str(tmp_path / "project")).mode == "monitor"


def test_home_env_and_legacy_folder(tmp_path, monkeypatch):
    monkeypatch.delenv("ROGUESTOP_HOME", raising=False)
    monkeypatch.setenv("AGENTGUARD_HOME", str(tmp_path / "old"))
    assert audit.home() == tmp_path / "old"

    monkeypatch.delenv("AGENTGUARD_HOME")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert audit.home() == tmp_path / ".roguestop"
    (tmp_path / ".agentguard").mkdir()
    assert audit.home() == tmp_path / ".agentguard"
    (tmp_path / ".roguestop").mkdir()
    assert audit.home() == tmp_path / ".roguestop"
