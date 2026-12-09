# SPDX-License-Identifier: Apache-2.0
import json
import re

import pytest
from typer.testing import CliRunner

from nimbus.cli import app
from nimbus.errors import NimbusError

runner = CliRunner()


@pytest.mark.parametrize("finding,root,exit_code,state", [
    ("s3_public_access_fail", "insecure", 0, "PROPOSED"),
    ("s3_public_access_pass", "insecure", 0, "NO_CHANGE"),
    ("s3_public_access_suppressed", "insecure", 0, "NO_CHANGE"),
    ("s3_public_access_fail", "ambiguous", 2, "REFUSED"),
    ("s3_public_access_fail", "secure", 0, "NO_CHANGE"),
    ("missing_status_code", "insecure", 2, "REFUSED"),
    ("wrong_class", "insecure", 2, "REFUSED"),
])
def test_cli_contract(workspace, finding, root, exit_code, state):
    result = runner.invoke(app, ["analyze", "--findings", f"fixtures/ocsf/{finding}.json", "--terraform-dir", f"fixtures/terraform/{root}", "--output-dir", "out"])
    assert result.exit_code == exit_code, result.output
    data = json.loads(result.stdout)
    assert data["status"] == state
    assert "Traceback" not in result.output
    assert json.loads((workspace / "out/report.json").read_text()) == data


def test_cli_write_error_exit_three(workspace, monkeypatch):
    def fail(*args, **kwargs):
        raise NimbusError("INTERNAL_ERROR", "Artifact write failed.", 3)
    monkeypatch.setattr("nimbus.deliver.write_artifacts", fail)
    result = runner.invoke(app, ["analyze", "--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure", "--output-dir", "out"])
    assert result.exit_code == 3
    assert json.loads(result.stdout)["reason_code"] == "INTERNAL_ERROR"


def test_cli_invalid_json(workspace):
    (workspace / "broken.json").write_bytes(b"\xff")
    result = runner.invoke(app, ["analyze", "--findings", "broken.json", "--terraform-dir", "fixtures/terraform/insecure", "--output-dir", "out"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["reason_code"] == "INVALID_JSON"


def plain(output: str) -> str:
    """Typer forces ANSI styling when GITHUB_ACTIONS/FORCE_COLOR is set (as on CI runners)."""
    return re.sub(r"\x1b\[[0-9;]*m", "", output)


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert all(command in plain(result.output) for command in ("analyze", "verify-plan", "rules"))
    result = runner.invoke(app, ["analyze", "--help"])
    assert result.exit_code == 0 and "format-check" in plain(result.output) and "--state" in plain(result.output)
    assert "not used by analyze" in re.sub(r"[\s│]+", " ", plain(result.output))


MODULE_BUCKET = "nimbus-module-logs"
MODULE_ARN = f"arn:aws:s3:::{MODULE_BUCKET}"


def write_module_inputs(workspace):
    finding = {"class_uid": 2004, "metadata": {"event_code": "s3_bucket_level_public_access_block"},
               "status_code": "FAIL", "resources": [{"name": MODULE_BUCKET, "uid": MODULE_ARN}]}
    state = {"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": "module.storage",
        "resources": [{"address": "module.storage.aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket",
                       "name": "logs", "values": {"id": MODULE_BUCKET, "arn": MODULE_ARN,
                                                  "tags": {"secret": "nimbus-state-secret"}}}],
    }]}}}
    (workspace / "module_finding.json").write_text(json.dumps([finding]))
    (workspace / "state.json").write_text(json.dumps(state))


def test_cli_state_option(workspace):
    write_module_inputs(workspace)
    result = runner.invoke(app, ["analyze", "--findings", "module_finding.json", "--terraform-dir",
                                 "fixtures/terraform/modules_local", "--output-dir", "out", "--state", "state.json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    target = data["results"][0]["target"]
    assert (target["terraform_address"], target["match_basis"]) == ("module.storage.aws_s3_bucket.logs", "STATE_ID")
    assert "nimbus-state-secret" not in result.output


def test_cli_state_option_refuses_bad_state(workspace):
    write_module_inputs(workspace)
    (workspace / "state.json").write_text("[]")
    result = runner.invoke(app, ["analyze", "--findings", "module_finding.json", "--terraform-dir",
                                 "fixtures/terraform/modules_local", "--output-dir", "out", "--state", "state.json"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["reason_code"] == "INVALID_STATE"


@pytest.mark.parametrize("plan,exit_code,status", [
    ("create_only", 0, "PASS"),
    ("create_and_update", 0, "WARN"),
    ("replace_forced", 2, "FAIL"),
    ("forget", 2, "FAIL"),
    ("format_v2", 2, "REFUSED"),
])
def test_cli_verify_plan(workspace, plan, exit_code, status):
    analyzed = runner.invoke(app, ["analyze", "--findings", "fixtures/ocsf/s3_public_access_fail.json",
                                   "--terraform-dir", "fixtures/terraform/insecure", "--output-dir", "out"])
    assert analyzed.exit_code == 0, analyzed.output
    result = runner.invoke(app, ["verify-plan", "--report", "out/report.json", "--plan", f"fixtures/plans/{plan}.json"])
    assert result.exit_code == exit_code, result.output
    data = json.loads(result.stdout)
    assert data["status"] == status
    assert "nimbus-fake-secret-7f3a" not in result.output and "Traceback" not in result.output


def test_cli_verify_plan_missing_input(workspace):
    result = runner.invoke(app, ["verify-plan", "--report", "nope.json", "--plan", "fixtures/plans/create_only.json"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["status"] == "REFUSED"


def test_cli_rules():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0, result.output
    catalog = json.loads(result.stdout)
    assert [entry["rule_id"] for entry in catalog] == sorted(entry["rule_id"] for entry in catalog)
    pab = next(entry for entry in catalog if entry["rule_id"] == "S3-PAB")
    assert pab["title"] == "S3 bucket-level public access block"
    assert pab["check_ids"] == ["s3_bucket_level_public_access_block"]
    assert pab["match_basis"] == ["LITERAL_NAME", "STATE_ID"]
    assert pab["impacts"] == ["ADDITIVE", "IN_PLACE"]
    assert pab["disruptions"] == ["CLIENT_IMPACT"]
    assert pab["parameter"] is None and pab["parameter_required"] is False and pab["state_only"] is False
    assert all(entry["check_ids"] == sorted(entry["check_ids"]) for entry in catalog)


def test_cli_rules_markdown():
    result = runner.invoke(app, ["rules", "--format", "markdown"])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[:2] == ["| Rule | Title | Prowler check(s) | Match | Impact | Disruption | Parameter |",
                         "|---|---|---|---|---|---|---|"]
    assert ("| S3-PAB | S3 bucket-level public access block | `s3_bucket_level_public_access_block` "
            "| LITERAL_NAME, STATE_ID | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |") in lines
    assert lines[2:] == sorted(lines[2:])
    assert runner.invoke(app, ["rules", "--format", "yaml"]).exit_code == 2


FAIL = ["--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure"]


def test_control_characters_never_reach_stdout_raw(workspace, monkeypatch):
    event = json.loads((workspace / "fixtures/ocsf/s3_public_access_fail.json").read_text())
    event = event[0] if isinstance(event, list) else event
    event["finding_info"]["title"] = "evil\u009b31m title \u202e"
    event["message"] = "evil\u009b31m"
    (workspace / "evil.json").write_text(json.dumps([event]))
    for args in (["analyze", "--output-dir", "o1"], ["fix", "--json", "--output-dir", "o2"],
                 ["fix", "--output-dir", "o3"]):
        result = runner.invoke(app, [*args, "--findings", "evil.json", "--terraform-dir", "fixtures/terraform/insecure"])
        assert result.exit_code == 0, result.output
        assert "\x9b" not in result.output and "\u202e" not in result.output
    from nimbus.plan_verify import PlanCheck, PlanVerdict
    verdict = PlanVerdict(status="WARN", reason_code="UNRELATED_CHANGES", message="m\u009b",
                          checks=[PlanCheck(address="a\u009b", actions=["update"], verdict="WARN", note="n\u202e")])
    monkeypatch.setattr("nimbus.cli.check_plan", lambda *_: verdict)
    result = runner.invoke(app, ["verify-plan", "--report", "r.json", "--plan", "p.json"])
    assert result.exit_code == 0
    assert result.stdout.isascii() and "\\u009b" in result.stdout and "\\u202e" in result.stdout
    assert json.loads(result.stdout)["checks"][0]["address"] == "a\u009b"


def test_analyze_json_flag_is_a_no_op(workspace):
    plain_run = runner.invoke(app, ["analyze", *FAIL, "--output-dir", "o1"])
    flagged = runner.invoke(app, ["analyze", *FAIL, "--output-dir", "o2", "--json"])
    assert plain_run.exit_code == flagged.exit_code == 0
    assert json.loads(plain_run.stdout) == json.loads(flagged.stdout)
    for command in (["verify-plan", "--report", "o1/report.json", "--plan", "fixtures/plans/create_only.json"],
                    ["confirm", "--report", "o1/report.json", "--rescan", "fixtures/ocsf/s3_public_access_pass.json"]):
        assert json.loads(runner.invoke(app, command).stdout) == json.loads(runner.invoke(app, [*command, "--json"]).stdout)


def test_refusals_print_one_error_line_on_stderr(workspace):
    result = runner.invoke(app, ["analyze", *FAIL, "--output-dir", "fixtures/terraform/insecure/out"])
    assert result.exit_code == 2 and json.loads(result.stdout)["reason_code"] == "UNSAFE_PATH"
    assert re.fullmatch(r"UNSAFE_PATH: [^\n]+\n", result.stderr)
    result = runner.invoke(app, ["verify-plan", "--report", "nope.json", "--plan", "fixtures/plans/create_only.json"])
    assert result.exit_code == 2 and re.fullmatch(r"INPUT_NOT_FOUND: [^\n]+\n", result.stderr)
    result = runner.invoke(app, ["confirm", "--report", "nope.json", "--rescan", "fixtures/ocsf/s3_public_access_pass.json"])
    assert result.exit_code == 2 and re.fullmatch(r"[A-Z_]+: [^\n]+\n", result.stderr)
    ok = runner.invoke(app, ["analyze", *FAIL, "--output-dir", "o1"])
    assert ok.exit_code == 0 and ok.stderr == ""


def test_analyze_has_the_filter_var_file_and_html_flags_of_fix(workspace):
    (workspace / "tf").mkdir()
    (workspace / "tf/main.tf").write_text('variable "env" {\n  default = "dev"\n}\n\n'
                                          'resource "aws_s3_bucket" "assets" {\n  bucket = "${var.env}-assets"\n}\n')
    (workspace / "prod.tfvars").write_text('env = "prod"\n')
    event = json.loads((workspace / "fixtures/ocsf/s3_public_access_fail.json").read_text())
    event = event[0] if isinstance(event, list) else event
    event["resources"][0]["name"], event["resources"][0]["uid"] = "prod-assets", "arn:aws:s3:::prod-assets"
    (workspace / "f.json").write_text(json.dumps([event]))
    base = ["analyze", "--findings", "f.json", "--terraform-dir", "tf"]
    assert json.loads(runner.invoke(app, [*base, "--output-dir", "o1"]).stdout)["results"][0]["reason_code"] == (
        "NO_MATCHING_RESOURCE")
    result = runner.invoke(app, [*base, "--output-dir", "o2", "--var-file", "prod.tfvars", "--html"])
    data = json.loads(result.stdout)
    assert result.exit_code == 0 and data["results"][0]["status"] == "PROPOSED"
    assert "report.html" in data["artifacts"] and (workspace / "o2/report.html").is_file()
    skipped = json.loads(runner.invoke(app, [*base, "--output-dir", "o3", "--exclude-check",
                                             "s3_bucket_level_public_access_block"]).stdout)
    assert [r["reason_code"] for r in skipped["results"]] == ["EXCLUDED_BY_FILTER"]
    assert runner.invoke(app, [*base, "--output-dir", "o4", "--min-severity", "severe"]).exit_code == 2
    assert not (workspace / "o4").exists()


def test_fix_min_severity_is_a_choice():
    result = runner.invoke(app, ["fix", *FAIL, "--min-severity", "urgent"])
    assert result.exit_code == 2 and "urgent" in plain(result.output)


def test_hints_are_human_text_by_default_and_json_with_the_flag():
    from nimbus.hints import HINTS
    text = runner.invoke(app, ["hints"])
    assert text.exit_code == 0
    lines = text.stdout.splitlines()
    assert len(lines) == len(HINTS) and lines == sorted(lines)
    assert any(line.startswith("NO_MATCHING_RESOURCE ") and HINTS["NO_MATCHING_RESOURCE"] in line for line in lines)
    data = runner.invoke(app, ["hints", "--json"])
    assert data.exit_code == 0 and json.loads(data.stdout) == HINTS
