# SPDX-License-Identifier: Apache-2.0
"""`nimbus.toml`: validation, precedence, filters, exceptions and their effect on confirm."""
import json
import os
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nimbus.cli import app
from nimbus.config import Exemption, Policy, load_policy, override, parse_policy
from nimbus.engine import analyze
from nimbus.errors import NimbusError
from nimbus.models import State
from nimbus.rescan import confirm

FINDINGS = "fixtures/ocsf/estate.json"
ROOT = "fixtures/terraform/estate"
STATE = "fixtures/state/estate.json"
TODAY = date(2026, 1, 1)
ROOT_DIR = Path(__file__).resolve().parents[2]
ARN = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
runner = CliRunner()

FULL = f"""
[defaults]
max_disruption = "maintenance"
branch = "nimbus/prod"
base = "develop"

[filters]
min_severity = "medium"
include_checks = ["s3_bucket_kms_encryption"]
exclude_checks = ["vpc_flow_logs_enabled"]
regions = ["eu-west-1"]
accounts = ["123456789012"]

[terraform]
var_files = ["env/prod.tfvars"]

[parameters]
log_retention_days = 365

[parameters.kms_key_arn]
default = "{ARN}"
"SNS-ENC" = "{ARN}"

[[exceptions]]
check = "ec2_instance_imdsv2_enabled"
resource = "i-0abc1234def567890"
reason = "Legacy agent needs IMDSv1"
expires = 2027-03-01
"""


def parse(text: str) -> Policy:
    return parse_policy(text.encode(), today=TODAY)


def test_full_file_parses():
    policy = parse(FULL)
    assert (policy.max_disruption, policy.branch, policy.base) == ("maintenance", "nimbus/prod", "develop")
    assert policy.min_severity == "medium" and policy.regions == {"eu-west-1"}
    assert policy.var_files == ("env/prod.tfvars",)
    assert policy.params() == {"kms_key_arn": {"default": ARN, "SNS-ENC": ARN}, "log_retention_days": 365}
    assert policy.exemptions[0].expires == date(2027, 3, 1) and policy.today == TODAY


def test_empty_file_is_the_default_policy():
    assert parse("") == Policy(today=TODAY)
    assert parse("").params() == {}


@pytest.mark.parametrize("text", [
    "[surprise]\nx = 1",
    "[defaults]\nunknown = 1",
    '[defaults]\nmax_disruption = "everything"',
    '[filters]\nmin_severity = "urgent"',
    '[filters]\nregions = ["mars-1"]',
    '[filters]\naccounts = ["123"]',
    '[filters]\ninclude_checks = ["Not A Check"]',
    '[parameters]\nlog_retention_days = 30',
    '[parameters]\nlog_retention_days = "365"',
    '[parameters.kms_key_arn]\ndefault = "alias/aws/s3"',
    '[parameters.kms_key_arn]\nNO-SUCH-RULE = "' + ARN + '"',
    '[[exceptions]]\ncheck = "a"\nresource = "*"\nreason = "r"\nexpires = "2027-01-01"',
    '[[exceptions]]\ncheck = "a"\nresource = "*"\nreason = "r"',
    '[[exceptions]]\ncheck = "a"\nresource = "*"\nreason = "bad \\u0007"\nexpires = 2027-01-01',
    '[terraform]\nvar_files = "a.tfvars"',
    "this is = = not toml",
])
def test_invalid_shapes_are_refused(text):
    with pytest.raises(NimbusError) as error:
        parse(text)
    assert error.value.code == "INVALID_CONFIG"
    assert "surprise" not in error.value.message or text.startswith("[surprise]")


def test_non_utf8_and_oversize_files_are_refused(workspace):
    (workspace / "nimbus.toml").write_bytes(b"\xff\xfe")
    with pytest.raises(NimbusError) as error:
        load_policy(None, today=TODAY)
    assert error.value.code == "INVALID_CONFIG"
    (workspace / "big.toml").write_text("# " + "x" * (256 * 1024 + 1))
    with pytest.raises(NimbusError):
        load_policy("big.toml", today=TODAY)


def test_symlinked_config_is_refused(workspace):
    (workspace / "real.toml").write_text("")
    (workspace / "nimbus.toml").symlink_to("real.toml")
    with pytest.raises(NimbusError) as error:
        load_policy(None, today=TODAY)
    assert error.value.code == "UNSAFE_PATH"


def test_workspace_file_is_picked_up_only_when_it_exists(workspace):
    assert load_policy(None, today=TODAY) == Policy(today=TODAY)
    (workspace / "nimbus.toml").write_text('[defaults]\nbase = "develop"\n')
    assert load_policy(None, today=TODAY).base == "develop"


def test_override_replaces_lists_and_keeps_the_rest():
    policy = override(parse(FULL), min_severity="high", regions=["us-east-1"], max_disruption="none")
    assert policy.min_severity == "high" and policy.regions == {"us-east-1"} and policy.max_disruption == "none"
    assert policy.include_checks == {"s3_bucket_kms_encryption"}  # untouched
    with pytest.raises(NimbusError):
        override(Policy(), min_severity="urgent")


def run(policy: Policy | None, **kwargs):
    return analyze(FINDINGS, ROOT, state=STATE, policy=policy, **kwargs)


def test_default_policy_changes_nothing(workspace):
    assert run(None).json_text() == run(Policy(today=TODAY)).json_text()


def test_min_severity_leaves_only_high_proposals_and_shows_the_rest(workspace):
    baseline = run(None)
    report = run(parse('[filters]\nmin_severity = "high"'))
    assert report.summary.eligible == baseline.summary.eligible
    for result in report.results:
        if (result.finding.severity or "").lower() in ("informational", "low", "medium"):
            assert (result.status, result.reason_code, result.rule_id) == (
                State.NO_CHANGE, "EXCLUDED_BY_FILTER", None)
            assert result.target is None and result.remediation is None
        else:
            assert result.reason_code != "EXCLUDED_BY_FILTER"
    assert report.summary.no_change == sum(r.reason_code == "EXCLUDED_BY_FILTER" for r in report.results) > 0
    assert report.bundle is not None and report.bundle.changes


def test_filters_combine(workspace):
    report = run(parse('[filters]\ninclude_checks = ["s3_bucket_kms_encryption", "vpc_flow_logs_enabled"]\n'
                       'exclude_checks = ["vpc_flow_logs_enabled"]\nregions = ["eu-west-1"]\n'
                       'accounts = ["999999999999"]'))
    assert {r.reason_code for r in report.results} == {"EXCLUDED_BY_FILTER"}
    assert report.status == State.NO_CHANGE and report.reason_code == "EXCLUDED_BY_FILTER"
    only = run(parse('[filters]\ninclude_checks = ["s3_bucket_kms_encryption"]'))
    assert {r.finding.check_id for r in only.results if r.reason_code != "EXCLUDED_BY_FILTER"} == {
        "s3_bucket_kms_encryption"}


@pytest.mark.parametrize("resource", ["nimbus-estate-assets", "*"])
def test_exception_matches_resource_name_or_wildcard(workspace, resource):
    report = run(parse(f'[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "{resource}"\n'
                       'reason = "Tracked in RISK-12"\nexpires = 2026-06-30'))
    accepted = [r for r in report.results if r.reason_code == "ACCEPTED_BY_EXCEPTION"]
    assert accepted and {r.finding.check_id for r in accepted} == {"s3_bucket_kms_encryption"}
    assert {r.finding.resource_name for r in accepted} == (
        {"nimbus-estate-assets"} if resource != "*" else {"nimbus-estate-assets", "nimbus-estate-reports"})
    assert all(r.status == State.NO_CHANGE and r.rule_id is None for r in accepted)
    assert all("Tracked in RISK-12" in r.message and "2026-06-30" in r.message for r in accepted)
    assert not any(r.finding.check_id == "s3_bucket_kms_encryption" and r.reason_code != "ACCEPTED_BY_EXCEPTION"
                   and r.finding.resource_name in {a.finding.resource_name for a in accepted} for r in report.results)


def test_exception_expires_after_its_last_day(workspace):
    text = ('[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "*"\nreason = "r"\n'
            'expires = 2026-01-01')
    last_day = run(parse(text))
    assert any(r.reason_code == "ACCEPTED_BY_EXCEPTION" for r in last_day.results)
    expired = analyze(FINDINGS, ROOT, state=STATE, policy=parse_policy(text.encode(), today=date(2026, 1, 2)))
    assert not any(r.reason_code == "ACCEPTED_BY_EXCEPTION" for r in expired.results)
    assert any("expired on 2026-01-01" in c for c in expired.caveats)
    assert run(None).summary == expired.summary


def test_exception_does_not_match_other_checks_or_resources(workspace):
    report = run(parse('[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "other-bucket"\n'
                       'reason = "r"\nexpires = 2027-01-01'))
    assert not any(r.reason_code == "ACCEPTED_BY_EXCEPTION" for r in report.results)


def test_policy_results_are_confirm_not_evaluated(workspace):
    policy = parse('[filters]\nmin_severity = "high"\n[[exceptions]]\ncheck = "ec2_instance_imdsv2_enabled"\n'
                   'resource = "*"\nreason = "r"\nexpires = 2027-01-01')
    report = run(policy)
    verdict = confirm(report.json_text().encode(), (workspace / FINDINGS).read_bytes())
    skipped = [i for i in verdict.items if i.verdict == "NOT_EVALUATED"]
    assert len(skipped) == sum(r.reason_code in ("EXCLUDED_BY_FILTER", "ACCEPTED_BY_EXCEPTION")
                               for r in report.results)
    assert verdict.status == "FAIL"  # remaining proposals still fail in the unchanged rescan
    only_skipped = analyze(FINDINGS, ROOT, state=STATE, policy=parse('[filters]\nexclude_checks = ["s3_bucket_kms_encryption"]'
                                                                      '\ninclude_checks = ["x"]'))
    assert confirm(only_skipped.json_text().encode(), (workspace / FINDINGS).read_bytes()).reason_code == "NOTHING_TO_CONFIRM"


def test_same_inputs_give_identical_bytes(workspace):
    policy = parse(FULL.replace('include_checks = ["s3_bucket_kms_encryption"]', "include_checks = []"))
    assert run(policy).json_text() == run(policy).json_text()


def test_cli_flag_beats_file_and_lists_replace(workspace):
    (workspace / "nimbus.toml").write_text('[defaults]\nmax_disruption = "none"\n[filters]\nmin_severity = "high"\n')
    base = ["fix", "--findings", FINDINGS, "--terraform-dir", ROOT, "--state", STATE, "--json"]
    from_file = runner.invoke(app, [*base, "--output-dir", "o1"])
    assert from_file.exit_code in (0, 2), from_file.output
    data = json.loads(from_file.stdout)
    assert any(r["reason_code"] == "EXCLUDED_BY_FILTER" for r in data["results"])
    flag = runner.invoke(app, [*base, "--output-dir", "o2", "--min-severity", "informational",
                               "--max-disruption", "client"])
    flagged = json.loads(flag.stdout)
    assert not any(r["reason_code"] == "EXCLUDED_BY_FILTER" for r in flagged["results"])
    listed = runner.invoke(app, [*base, "--output-dir", "o3", "--min-severity", "low",
                                 "--include-check", "s3_bucket_kms_encryption"])
    assert {r["finding"]["check_id"] for r in json.loads(listed.stdout)["results"]
            if r["reason_code"] != "EXCLUDED_BY_FILTER"} == {"s3_bucket_kms_encryption"}


@pytest.mark.parametrize("content", ['[defaults]\nmax_disruption = "x"', "not = = toml", '[defaults]\nbranch = "a..b"'])
def test_cli_invalid_config_is_a_refusal_without_artifacts(workspace, content):
    (workspace / "nimbus.toml").write_text(content)
    result = runner.invoke(app, ["fix", "--findings", FINDINGS, "--terraform-dir", ROOT, "--output-dir", "o", "--json"])
    assert result.exit_code == 2
    data = json.loads(result.stdout)
    assert (data["status"], data["reason_code"]) == ("REFUSED", "INVALID_CONFIG")
    assert not (workspace / "o").exists()
    again = runner.invoke(app, ["analyze", "--findings", FINDINGS, "--terraform-dir", ROOT, "--output-dir", "o2"])
    assert again.exit_code == 2 and json.loads(again.stdout)["reason_code"] == "INVALID_CONFIG"
    assert "Traceback" not in result.output


# --- 0.9.0 ------------------------------------------------------------------------------------------------------

def test_unreadable_config_files_are_invalid_config_and_missing_is_not_found(workspace):
    (workspace / "big.toml").write_text("# " + "x" * (256 * 1024 + 1))
    (workspace / "real.toml").write_text("")
    os.link(workspace / "real.toml", workspace / "hard.toml")
    os.mkfifo(workspace / "pipe.toml")
    for name in ("big.toml", "hard.toml", "pipe.toml"):
        with pytest.raises(NimbusError) as error:
            load_policy(name, today=TODAY)
        assert error.value.code == "INVALID_CONFIG", name
    os.link(workspace / "real.toml", workspace / "nimbus.toml")
    with pytest.raises(NimbusError) as error:
        load_policy(None, today=TODAY)
    assert error.value.code == "INVALID_CONFIG"
    with pytest.raises(NimbusError) as error:
        load_policy("missing.toml", today=TODAY)
    assert error.value.code == "INPUT_NOT_FOUND"


@pytest.mark.parametrize("text", ["[defaults]\nsecret_name_42 = 1", "[secret_name_42]\nx = 1",
                                  "[filters]\nsecret_name_42 = []", "[[exceptions]]\nsecret_name_42 = 1"])
def test_unknown_key_and_section_names_are_not_echoed(text):
    with pytest.raises(NimbusError) as error:
        parse(text)
    assert error.value.code == "INVALID_CONFIG"
    assert "secret_name_42" not in error.value.message and error.value.message.startswith("Unknown")


def test_exception_resource_is_never_echoed(workspace):
    distinctive = "zz-distinctive-resource-7f3e"
    report = run(parse(
        f'[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "{distinctive}"\nreason = "r1"\n'
        'expires = 2027-01-01\n'
        f'[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "{distinctive}-old"\nreason = "r2"\n'
        'expires = 2025-01-01\n'
        '[[exceptions]]\ncheck = "s3_bucket_kms_encryption"\nresource = "*"\nreason = "r3"\nexpires = 2025-06-30'))
    assert "Exception for s3_bucket_kms_encryption expired on 2025-06-30; the finding was processed." in report.caveats
    assert distinctive not in report.json_text()
    assert all(distinctive not in text for text in report.bundle.files.values())


def test_excluded_by_filter_message_names_both_sources_and_matches_the_contract(workspace):
    message = "Excluded by the policy filters (nimbus.toml or command line)."
    report = run(override(Policy(today=TODAY), min_severity="critical"))
    excluded = [r for r in report.results if r.reason_code == "EXCLUDED_BY_FILTER"]
    assert excluded and {r.message for r in excluded} == {message}
    assert f"`{message}`" in (ROOT_DIR / "docs/data-contract.md").read_text(encoding="utf-8")


def test_policy_without_a_date_expires_exceptions_against_today(workspace):
    old = Exemption("s3_bucket_kms_encryption", "*", "r", date(2000, 1, 1))
    report = run(Policy(exemptions=(old,)))
    assert not any(r.reason_code == "ACCEPTED_BY_EXCEPTION" for r in report.results)
    assert any("expired on 2000-01-01" in c for c in report.caveats)


@pytest.mark.parametrize("region", ["ap-southeast-10", "us-gov-west-1", "eu-central-2"])
def test_regions_accept_multi_digit_numbers(region):
    assert parse(f'[filters]\nregions = ["{region}"]').regions == {region}
    assert override(Policy(), regions=[region]).regions == {region}


@pytest.mark.parametrize("changes,flag", [
    ({"include_checks": ["Not A Check"]}, "--include-check"), ({"exclude_checks": ["x y"]}, "--exclude-check"),
    ({"regions": ["mars-1"]}, "--region"), ({"accounts": ["123"]}, "--account"),
    ({"branch": "a\tb"}, "--branch"), ({"base": ""}, "--base"),
])
def test_override_messages_name_the_command_line_flag(changes, flag):
    with pytest.raises(NimbusError) as error:
        override(Policy(), **changes)
    assert error.value.code == "INVALID_CONFIG" and error.value.message.startswith(flag + " ")
