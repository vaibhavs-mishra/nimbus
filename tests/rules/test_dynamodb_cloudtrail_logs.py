# SPDX-License-Identifier: Apache-2.0
"""DDB-DEL, CT-MULTI and CWL-RET: patches, no-ops, refusals, state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.cloudtrail import CloudTrailMultiRegion
from nimbus.rules.cloudwatch import CloudWatchLogRetention
from nimbus.rules.dynamodb import DynamoDbDeletionProtection

DDB, CT, CWL = ("dynamodb_table_deletion_protection_enabled", "cloudtrail_multi_region_enabled",
                "cloudwatch_log_group_retention_policy_specific_days_enabled")
TABLE_ARN = "arn:aws:dynamodb:us-east-1:123456789012:table/orders"
GROUP_ARN = "arn:aws:logs:us-east-1:123456789012:log-group:/cfx/app"

TABLE = '''resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}
'''
TRAIL = '''resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = "trail-logs"
}
'''
GROUP = '''resource "aws_cloudwatch_log_group" "app" {
  name              = "/cfx/app"
  retention_in_days = 7
}
'''


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(DynamoDbDeletionProtection(), CloudTrailMultiRegion(), CloudWatchLogRetention())


def events(check, count=1, **fields):
    found = [e for e in json.loads((FIXTURES / "ocsf/v03_data_fail.json").read_text())
             if e["metadata"]["event_code"] == check]
    out = []
    for n in range(count):
        event = copy.deepcopy(found[0])
        event.update(fields)
        if n:
            event["finding_info"]["uid"] += f"-{n}"
            event["resources"][0]["region"] = f"eu-west-{n}"
        out.append(event)
    return json.dumps(out).encode()


def root_with(workspace, text):
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text(text)
    return root


def state_of(address, rid, arn):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": kind, "name": name, "values": {"id": rid, "arn": arn}},
    ]}}}).encode()


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def with_attr(text, extra):
    return text.replace("}\n", extra + "}\n", 1) if text.count("}\n") == 1 else text[:text.rindex("}\n")] + extra + "}\n"


def lifecycle(attr):
    return f"  lifecycle {{\n    ignore_changes = [{attr}]\n  }}\n"


# --- DDB-DEL ---------------------------------------------------------------

def test_ddb_del_patch(workspace):
    report = analyze(events(DDB), root_with(workspace, TABLE))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "DYNAMODB_DELETION_PROTECTION_DISABLED"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    assert any("DeleteTable" in n for n in result.remediation.notes)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -7,4 +7,6 @@\n"
        '     name = "id"\n'
        '     type = "S"\n'
        "   }\n"
        "+\n"
        "+  deletion_protection_enabled = true\n"
        " }\n"
    )


def test_ddb_del_replaces_false_and_compliant(workspace):
    text = TABLE.replace('  hash_key     = "id"\n', '  hash_key     = "id"\n  deletion_protection_enabled = false\n')
    patch = analyze(events(DDB), root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "-  deletion_protection_enabled = false\n+  deletion_protection_enabled = true\n" in patch


def test_ddb_del_already_compliant(workspace):
    text = TABLE.replace('  hash_key     = "id"\n', '  hash_key     = "id"\n  deletion_protection_enabled = true\n')
    report = analyze(events(DDB), root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


@pytest.mark.parametrize("extra,code", [
    ("  deletion_protection_enabled = var.protect\n", "NON_LITERAL_ATTRIBUTE"),
    (lifecycle("deletion_protection_enabled"), "IGNORED_BY_LIFECYCLE"),
    ("  count = 1\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_ddb_del_refusals(workspace, extra, code):
    text = TABLE.replace('  hash_key     = "id"\n', '  hash_key     = "id"\n' + extra)
    report = analyze(events(DDB), root_with(workspace, text))
    assert only(report).reason_code == code and report.bundle.files == {}


def test_ddb_del_ambiguous_state_pass(workspace):
    twin = TABLE.replace('"orders" {', '"twin" {')
    assert only(analyze(events(DDB), root_with(workspace, TABLE + "\n" + twin))).reason_code == "AMBIGUOUS_RESOURCE"
    report = analyze(events(DDB, status_code="PASS"), "absent-root")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


def test_ddb_del_state_match_by_arn(workspace):
    root = root_with(workspace, TABLE.replace('"orders"\n', "local.table_name\n", 1))
    report = analyze(events(DDB), root, state=state_of("aws_dynamodb_table.orders", "orders", TABLE_ARN))
    assert only(report).target.match_basis == MatchBasis.STATE_ID
    assert "+  deletion_protection_enabled = true\n" in report.bundle.files["nimbus.patch"]


# --- CT-MULTI --------------------------------------------------------------

def test_ct_multi_patch_and_singleton(workspace):
    report = analyze(events(CT), root_with(workspace, TRAIL))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "CLOUDTRAIL_NOT_MULTI_REGION"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.terraform_address == "aws_cloudtrail.main"
    assert result.target.match_basis == MatchBasis.SINGLETON
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,4 +1,6 @@\n"
        ' resource "aws_cloudtrail" "main" {\n'
        '   name           = "main"\n'
        '   s3_bucket_name = "trail-logs"\n'
        "+\n"
        "+  is_multi_region_trail = true\n"
        " }\n"
    )


def test_ct_multi_enable_logging_false_one_hunk(workspace):
    text = with_attr(TRAIL, "  enable_logging = false\n")
    patch = analyze(events(CT), root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "-  enable_logging = false\n+  enable_logging = true\n" in patch
    assert "+  is_multi_region_trail = true\n" in patch and patch.count("@@ ") == 1


def test_ct_multi_enable_logging_true_untouched(workspace):
    text = with_attr(TRAIL, "  enable_logging = true\n")
    patch = analyze(events(CT), root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "enable_logging" not in patch.replace(" enable_logging = true", "")


@pytest.mark.parametrize("value", ["false", '"false"'])
def test_ct_multi_refuses_when_global_events_are_off(workspace, value):
    """AWS requires include_global_service_events = true on a multi-Region trail (D55)."""
    text = with_attr(TRAIL, f"  include_global_service_events = {value}\n")
    report = analyze(events(CT), root_with(workspace, text))
    result = only(report)
    assert result.status == State.REFUSED and result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    assert "include_global_service_events = false" in result.message and report.bundle.files == {}


def test_ct_multi_global_events_true_is_left_alone(workspace):
    text = with_attr(TRAIL, "  include_global_service_events = true\n")
    patch = analyze(events(CT), root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "include_global_service_events" not in "".join(
        line for line in patch.splitlines(True) if line[:1] in "+-")


def test_ct_multi_three_regions_one_patch(workspace):
    report = analyze(events(CT, count=3), root_with(workspace, TRAIL))
    assert [r.status for r in report.results] == [State.PROPOSED] * 3
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("@@ ") == 1 and patch.count("is_multi_region_trail") == 1


def test_ct_multi_already_compliant(workspace):
    report = analyze(events(CT), root_with(workspace, with_attr(TRAIL, "  is_multi_region_trail = true\n")))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_ct_multi_no_trail_and_two_trails(workspace):
    root = root_with(workspace, TABLE)
    result = only(analyze(events(CT), root))
    assert result.reason_code == "NO_MATCHING_RESOURCE"
    assert result.message == ("No aws_cloudtrail is declared; creating a trail needs an S3 bucket Nimbus cannot choose.")
    (root / "main.tf").write_text(TRAIL + "\n" + TRAIL.replace('"main" {', '"other" {'))
    assert only(analyze(events(CT), root)).reason_code == "AMBIGUOUS_RESOURCE"


@pytest.mark.parametrize("extra,code", [
    ("  is_multi_region_trail = var.multi\n", "NON_LITERAL_ATTRIBUTE"),
    ("  enable_logging = var.logging\n", "NON_LITERAL_ATTRIBUTE"),
    (lifecycle("is_multi_region_trail"), "IGNORED_BY_LIFECYCLE"),
    ("  count = 1\n", "MULTI_INSTANCE_RESOURCE"),
])
def test_ct_multi_refusals(workspace, extra, code):
    report = analyze(events(CT), root_with(workspace, with_attr(TRAIL, extra)))
    assert only(report).reason_code == code and report.bundle.files == {}


def test_ct_multi_pass_ignored(workspace):
    assert analyze(events(CT, status_code="PASS"), "absent-root").reason_code == "NO_ELIGIBLE_FINDINGS"


# --- CWL-RET ---------------------------------------------------------------

def test_cwl_ret_7_to_365(workspace):
    report = analyze(events(CWL), root_with(workspace, GROUP))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "CLOUDWATCH_RETENTION_TOO_SHORT"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,4 +1,4 @@\n"
        ' resource "aws_cloudwatch_log_group" "app" {\n'
        '   name              = "/cfx/app"\n'
        "-  retention_in_days = 7\n"
        "+  retention_in_days = 365\n"
        " }\n"
    )


@pytest.mark.parametrize("days", ["400", '"400"', "365"])
def test_cwl_ret_long_enough_is_no_change(workspace, days):
    report = analyze(events(CWL), root_with(workspace, GROUP.replace("= 7", f"= {days}")))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("text", [GROUP.replace("  retention_in_days = 7\n", ""), GROUP.replace("= 7", "= 0")])
def test_cwl_ret_never_expires_is_drift(workspace, text):
    report = analyze(events(CWL), root_with(workspace, text))
    assert only(report).reason_code == "DRIFT_DETECTED" and report.bundle.files == {}


@pytest.mark.parametrize("text,code", [
    (GROUP.replace("= 7", "= var.days"), "NON_LITERAL_ATTRIBUTE"),
    (with_attr(GROUP, lifecycle("retention_in_days")), "IGNORED_BY_LIFECYCLE"),
    (with_attr(GROUP, "  count = 1\n"), "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_cwl_ret_refusals(workspace, text, code):
    report = analyze(events(CWL), root_with(workspace, text))
    assert only(report).reason_code == code and report.bundle.files == {}


def test_cwl_ret_ambiguous_and_pass(workspace):
    twin = GROUP.replace('"app" {', '"twin" {')
    assert only(analyze(events(CWL), root_with(workspace, GROUP + "\n" + twin))).reason_code == "AMBIGUOUS_RESOURCE"
    assert analyze(events(CWL, status_code="PASS"), "absent-root").reason_code == "NO_ELIGIBLE_FINDINGS"


def test_cwl_ret_state_match_by_arn(workspace):
    root = root_with(workspace, GROUP.replace('"/cfx/app"', "var.group_name"))
    report = analyze(events(CWL), root, state=state_of("aws_cloudwatch_log_group.app", "/cfx/app", GROUP_ARN))
    assert only(report).target.match_basis == MatchBasis.STATE_ID
    assert "+  retention_in_days = 365\n" in report.bundle.files["nimbus.patch"]
