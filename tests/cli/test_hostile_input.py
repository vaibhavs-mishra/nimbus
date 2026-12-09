# SPDX-License-Identifier: Apache-2.0
"""v0.7.1 hardening: hostile files and values must degrade to visible, bounded results, never to crashes or raw text."""
import copy
import json

import pytest
from typer.testing import CliRunner

from conftest import FIXTURES
from nimbus.cli import app
from nimbus.deliver import terminal_safe
from nimbus.engine import analyze
from nimbus.models import State
from nimbus.render import render_summary

TEMPLATE = json.loads((FIXTURES / "ocsf" / "v06_sns_codebuild_fail.json").read_text())[0]
runner = CliRunner()


def event(code, name):
    found = copy.deepcopy(TEMPLATE)
    found["metadata"]["event_code"] = code
    found["finding_info"]["analytic"]["uid"] = code
    found["resources"][0]["name"] = name
    return found


def run(root, *events):
    return analyze(json.dumps(list(events)).encode(), root)


# --- rules: absurd numbers are refused or ignored, never an INTERNAL_ERROR --------------------------------------------

@pytest.mark.parametrize("code, name, resource, attribute, value", [
    ("cloudwatch_log_group_retention_policy_specific_days_enabled", "grp", 'resource "aws_cloudwatch_log_group" "g" {\n  name = "grp"\n',
     "retention_in_days", "1e999"),
    ("documentdb_cluster_backup_enabled", "c1", 'resource "aws_docdb_cluster" "c" {\n  cluster_identifier = "c1"\n',
     "backup_retention_period", '"\u00b2"'),
    ("documentdb_cluster_backup_enabled", "c1", 'resource "aws_docdb_cluster" "c" {\n  cluster_identifier = "c1"\n',
     "backup_retention_period", '"' + "9" * 5000 + '"'),
])
def test_absurd_numeric_values_never_crash_the_run(workspace, code, name, resource, attribute, value):
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text(f"{resource}  {attribute} = {value}\n}}\n")
    report = run("root", event(code, name))
    assert report.reason_code != "INTERNAL_ERROR"
    assert len(report.results) == 1 and report.results[0].status in (State.REFUSED, State.PROPOSED)


def test_a_compliant_retention_message_does_not_echo_the_value(workspace):
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_docdb_cluster" "c" {\n  cluster_identifier = "c1"\n'
                                  "  backup_retention_period = 35\n}\n")
    report = run("root", event("documentdb_cluster_backup_enabled", "c1"))
    assert report.results[0].status == State.NO_CHANGE
    assert "35" not in report.results[0].message


# --- output: untrusted text never reaches a terminal or a Markdown table as markup ----------------------------------

def test_terminal_safe_replaces_control_characters_only():
    assert terminal_safe("a\x1b]0;x\x07b\x9bc\x7fd\te") == "a?]0;x?b?c?d\te"
    assert terminal_safe("plain, ünïcode ✓") == "plain, ünïcode ✓"


def test_a_hostile_config_key_never_reaches_the_terminal_raw(workspace):
    (workspace / "nimbus.toml").write_text('[defaults]\n"\\u001b]0;pwned\\u0007" = 1\n')
    result = runner.invoke(app, ["fix", "--findings", "fixtures/ocsf/s3_public_access_fail.json",
                                 "--terraform-dir", "fixtures/terraform/insecure", "--output-dir", "out"])
    assert result.exit_code == 2
    assert "\x1b" not in result.output and "\x07" not in result.output
    assert "Unknown key" in result.output


def test_summary_table_keeps_hostile_resource_names_inert(workspace):
    hostile = "a|b `c` ![x](https://evil.example/p.png) @org/team <img src=x> [l](u)"
    report = run("fixtures/terraform/insecure", event("s3_bucket_level_public_access_block", hostile))
    summary = render_summary(report)
    lines = summary.splitlines()
    row = next(line for line in lines if "s3_bucket_level_public_access_block" in line)
    header = next(line for line in lines if line.startswith("| Check"))
    assert len(row.replace("\\|", "").split("|")) == len(header.replace("\\|", "").split("|"))  # no extra column
    for escaped in ("\\!\\[x\\]", "\\@org", "\\<img", "\\`c\\`", "\\[l\\]"):
        assert escaped in row
    # a bidi or other format character in a required finding string refuses the input before any rendering
    bidi = run("fixtures/terraform/insecure", event("s3_bucket_level_public_access_block", hostile + "\u202e"))
    assert (bidi.reason_code, bidi.results) == ("INVALID_OCSF_PROFILE", [])
