# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The optional PEP dependency is pinned to one iya-pep-python commit."""

from __future__ import annotations

import json
import re
import tomllib
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^iya-pep @ git\+https://github\.com/rcbj/iya-pep-python\.git@([0-9a-f]{40})$")


def _pinned_commit() -> str:
    lines = [line.strip() for line in (ROOT / "requirements-pep.txt").read_text(encoding="utf-8").splitlines()]
    pins = [line for line in lines if line and not line.startswith("#")]
    assert len(pins) == 1, pins
    found = PIN.match(pins[0])
    assert found, "requirements-pep.txt must pin iya-pep to a full commit SHA, never a branch: " + pins[0]
    return found.group(1)


def test_the_pep_extra_names_the_package_without_a_url():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # Optional: the library builds and works without it.
    assert not any(dep.startswith("iya-pep") for dep in project.get("dependencies", []))
    # PyPI refuses an upload whose metadata names a direct URL, so the commit
    # lives in requirements-pep.txt.
    assert project["optional-dependencies"]["pep"] == ["iya-pep"]


def test_the_installed_package_is_the_pinned_commit():
    # The test image installs the pin; a hard import, so nothing skips.
    import iya_pep  # noqa: F401

    direct = json.loads(metadata.distribution("iya-pep").read_text("direct_url.json") or "{}")
    assert direct.get("url") == "https://github.com/rcbj/iya-pep-python.git"
    assert direct.get("vcs_info", {}).get("commit_id") == _pinned_commit()
