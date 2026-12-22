"""The check that decides whether a push to main publishes a release."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("release_check", ROOT / "scripts" / "release_check.py")
release_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_check)


def test_every_version_number_agrees():
    # Fails on the version bump PR itself, before a half-finished bump can reach main.
    versions = release_check.read_versions()
    assert len(set(versions.values())) == 1, versions
    release_check.parse(versions["pyproject.toml"])


@pytest.mark.parametrize("version, published, expected", [
    ("0.3.6", {"0.3.1", "0.3.3", "0.3.5"}, True),
    ("0.3.10", {"0.3.9"}, True),
    ("0.3.1", set(), True),
    ("0.3.5", {"0.3.3", "0.3.5"}, False),   # ordinary merge, no version bump
    ("0.3.4", {"0.3.3", "0.3.5"}, False),   # a bump was reverted to a skipped version
    ("0.3.9", {"0.3.10"}, False),
])
def test_decide(version, published, expected):
    assert release_check.decide(version, published)[0] is expected


def test_malformed_version_is_rejected():
    with pytest.raises(ValueError):
        release_check.decide("0.3", {"0.3.5"})
