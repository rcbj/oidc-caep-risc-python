# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The optional PEP dependency is an iya-pep release, named by its version."""

from __future__ import annotations

import re
import tomllib
from importlib import metadata
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^iya-pep==(\d+\.\d+\.\d+)$")


def _pinned_version() -> str:
    lines = [line.strip() for line in (ROOT / "requirements-pep.txt").read_text(encoding="utf-8").splitlines()]
    pins = [line for line in lines if line and not line.startswith("#")]
    assert len(pins) == 1, pins
    found = PIN.match(pins[0])
    assert found, "requirements-pep.txt must pin iya-pep to one released version, never a git commit or a branch: " + pins[0]
    return found.group(1)


def test_the_pep_extra_names_a_release_the_pin_satisfies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # Optional: the library builds and works without it.
    assert not any(dep.startswith("iya-pep") for dep in project.get("dependencies", []))
    extra = project["optional-dependencies"]["pep"]
    assert len(extra) == 1, extra
    requirement = Requirement(extra[0])
    assert requirement.name == "iya-pep"
    # By version from the index, never a direct URL (PyPI refuses one).
    assert requirement.url is None
    assert str(requirement.specifier), "the pep extra must name the lowest iya-pep release that works"
    assert requirement.specifier.contains(_pinned_version())


def test_the_installed_package_is_the_pinned_release():
    # The test image installs the pin; a hard import, so nothing skips.
    import iya_pep  # noqa: F401

    distribution = metadata.distribution("iya-pep")
    assert distribution.version == _pinned_version()
    # Installed from the index: no git URL and no local path.
    assert distribution.read_text("direct_url.json") is None
