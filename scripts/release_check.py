#!/usr/bin/env python3
"""Decide whether the version in this checkout still needs publishing to PyPI.

Used by .github/workflows/release.yml on every push to main. Prints `version=X` and
`publish=true|false`, and appends them to $GITHUB_OUTPUT when that is set. It compares the
checkout with PyPI rather than with the previous commit, so an interrupted release is
picked up by the next push, and a published version is never published twice.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYPI_URL = "https://pypi.org/pypi/roguestop/json"


def read_versions(root=ROOT):
    """Every place the version is written down. They must all agree."""
    def match(path, pattern):
        found = re.search(pattern, (root / path).read_text(encoding="utf-8"), re.M)
        return found.group(1) if found else None

    plugin = json.loads((root / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    market = json.loads((root / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
    return {
        "pyproject.toml": match("pyproject.toml", r'^version = "(.*)"'),
        "src/roguestop/__init__.py": match("src/roguestop/__init__.py", r'^__version__ = "(.*)"'),
        ".claude-plugin/plugin.json": plugin["version"],
        ".claude-plugin/marketplace.json": market["plugins"][0]["version"],
    }


def parse(version):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version or ""):
        raise ValueError(f"version {version!r} is not in the form X.Y.Z")
    return tuple(int(part) for part in version.split("."))


def decide(version, published):
    """Return (publish, reason) given the versions PyPI already has."""
    current = parse(version)
    if version in published:
        return False, f"{version} is already on PyPI, nothing to publish"
    newer = [v for v in published if re.fullmatch(r"\d+\.\d+\.\d+", v) and parse(v) > current]
    if newer:
        return False, f"{version} is older than {max(newer, key=parse)} on PyPI, not publishing"
    return True, f"{version} is not on PyPI yet, publishing"


def published_versions(url=PYPI_URL):
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return set(json.load(response)["releases"])
    except urllib.error.HTTPError as error:
        if error.code == 404:  # the project has never been published
            return set()
        raise  # anything else: fail the run rather than guess


def main():
    versions = read_versions()
    if len(set(versions.values())) != 1:
        print(f"::error::version numbers disagree: {versions}")
        return 1
    version = versions["pyproject.toml"]
    publish, reason = decide(version, published_versions())
    print(f"::notice::{reason}")
    output = f"version={version}\npublish={str(publish).lower()}\n"
    print(output, end="")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
