# SPDX-License-Identifier: Apache-2.0
import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    shutil.copytree(FIXTURES, tmp_path / "fixtures")
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def use_rules(monkeypatch):
    """Run the engine with exactly the given rule instances (independent of the registry)."""
    def install(*rules):
        monkeypatch.setattr("nimbus.engine.RULES", tuple(rules))
        monkeypatch.setattr("nimbus.engine.SUPPORTED_CHECKS",
                            frozenset(c for rule in rules for c in rule.check_ids))
    return install
