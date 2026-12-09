# SPDX-License-Identifier: Apache-2.0
"""The documented catalog must match the code: README table, rule sections and rule/check counts."""
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nimbus.cli import app
from nimbus.rules.registry import RULES, SUPPORTED_CHECKS, catalog

ROOT = Path(__file__).resolve().parents[2]
COUNT_DOCS = [
    "README.md", "AGENTS.md", "docs/data-contract.md", "docs/security-model.md", "docs/rules.md", "docs/architecture.md",
]
_HISTORY = re.compile(r"<!--\s*history\s*-->.*?<!--\s*/history\s*-->", re.DOTALL)


def test_readme_catalog_is_generated_from_the_registry():
    readme = (ROOT / "README.md").read_text()
    block = readme.split("<!-- rules:start -->\n", 1)[1].split("<!-- rules:end -->", 1)[0]
    result = CliRunner().invoke(app, ["rules", "--format", "markdown"])
    assert result.exit_code == 0
    assert block == result.stdout, "README catalog is stale: regenerate it with `nimbus rules --format markdown`"


@pytest.mark.parametrize("rule_id", sorted(rule.rule_id for rule in RULES))
def test_every_rule_has_a_section_in_the_rule_catalog_doc(rule_id):
    doc = (ROOT / "docs/rules.md").read_text()
    assert re.search(rf"^## {re.escape(rule_id)}:", doc, re.MULTILINE), f"docs/rules.md has no section for {rule_id}"


@pytest.mark.parametrize("path", COUNT_DOCS)
def test_documented_counts_match_the_catalog(path):
    text = _HISTORY.sub("", (ROOT / path).read_text())
    for number in re.findall(r"\b(\d+) rules\b", text):
        assert int(number) == len(RULES), f"{path}: '{number} rules' but the catalog has {len(RULES)}"
    for number in re.findall(r"\b(\d+) (?:Prowler )?checks\b", text):
        assert int(number) == len(SUPPORTED_CHECKS), f"{path}: '{number} checks' but {len(SUPPORTED_CHECKS)} are supported"


def _summary_rows():
    doc = (ROOT / "docs/rules.md").read_text()
    table = doc.split("## 1. Summary\n", 1)[1].strip("\n").split("\n\n", 1)[0]
    header, _, *rows = table.splitlines()
    names = [cell.strip() for cell in header.strip("|").split("|")]
    return {row["Rule"]: row for row in (dict(zip(names, (c.strip() for c in line.strip("|").split("|")),
                                                   strict=True)) for line in rows)}


def _tokens(text, values):
    return {value for value in values if re.search(rf"\b{value}\b", text)}


@pytest.mark.parametrize("entry", catalog(), ids=lambda entry: entry["rule_id"])
def test_rule_catalog_summary_table_matches_the_rule_metadata(entry):
    row = _summary_rows()[entry["rule_id"]]
    assert _tokens(row["Impact"], ("ADDITIVE", "IN_PLACE", "MIGRATION")) == set(entry["impacts"])
    assert _tokens(row["Disruption"], ("NONE", "MAINTENANCE_WINDOW", "CLIENT_IMPACT")) == set(entry["disruptions"])
    assert bool(re.search(r"state[ -]only", row["Match"])) == entry["state_only"]
    assert ("singleton" in row["Match"]) == (entry["match_basis"] == ["SINGLETON"])
    assert (entry["parameter"] or "") in row["Fix"]
    assert ("parameter" in row["Fix"] or "nimbus.toml" in row["Fix"]) == (entry["parameter"] is not None)
    assert ("needs `[parameters" in row["Fix"]) == entry["parameter_required"]


def test_rule_catalog_summary_table_lists_every_rule_once():
    assert sorted(_summary_rows()) == sorted(rule.rule_id for rule in RULES)
