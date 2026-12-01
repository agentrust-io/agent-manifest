"""Guard the cbor2 version constraint in pyproject.toml against regressions.

The constraint excludes specific cbor2 releases with known decoder DoS bugs
(GHSA-3c37-wwvx-h642, GHSA-55vx-2phh-7grr, GHSA-6rgc-8hxm-rj7p) rather than
just raising the floor, because manylinux_2_17 only ever gets a cbor2 5.x
wheel and 5.9.0 is the last one (see ADR-0013). A future edit that narrows
or widens this range by hand could silently re-admit a bad version or make
manylinux_2_17 unsatisfiable again - this checks the specifier itself,
without touching the network, so it runs anywhere.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def _cbor2_specifier():
    data = tomllib.loads(PYPROJECT.read_text())
    for dep in data["project"]["dependencies"]:
        if dep.startswith("cbor2"):
            return Requirement(dep).specifier
    pytest.fail("cbor2 is not declared in [project.dependencies]")


@pytest.mark.parametrize(
    "version",
    ["5.9.0", "5.9.1", "6.2.1", "6.3.0", "6.9.9"],
)
def test_known_good_versions_are_allowed(version):
    assert _cbor2_specifier().contains(Version(version))


@pytest.mark.parametrize(
    "version",
    [
        # Below the floor: pre-5.9 decoder DoS bugs (GHSA-3c37-wwvx-h642).
        "5.6.0",
        "5.8.0",
        # GHSA-55vx-2phh-7grr: shared-reference stack overflow, <=6.1.5.
        "6.0.0",
        "6.1.0",
        "6.1.5",
        # GHSA-6rgc-8hxm-rj7p, fixed 6.2.1 - 6.2.0 itself is still bad.
        "6.2.0",
        "6.2.0.post1",
        "6.2.0.post2",
        # Ceiling: a new major needs its own review (see ADR-0013).
        "7.0.0",
    ],
)
def test_known_bad_or_unreviewed_versions_are_excluded(version):
    assert not _cbor2_specifier().contains(Version(version))
