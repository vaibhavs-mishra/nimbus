# SPDX-License-Identifier: Apache-2.0
"""The release version has one source (`nimbus.__version__`); the TUI and the installed metadata must agree."""
import tomllib
from importlib.metadata import version
from pathlib import Path

from packaging.version import Version

import nimbus

ROOT = Path(__file__).resolve().parents[2]


def test_installed_distribution_matches_package_version() -> None:
    assert Version(version("nimbus-iac")) == Version(nimbus.__version__)


def test_tui_version_matches_package_version() -> None:
    manifest = tomllib.loads((ROOT / "tui" / "Cargo.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((ROOT / "tui" / "Cargo.lock").read_text(encoding="utf-8"))
    locked = [p["version"] for p in lock["package"] if p["name"] == manifest["package"]["name"]]
    assert locked == [manifest["package"]["version"]]
    assert Version(manifest["package"]["version"]) == Version(nimbus.__version__)
