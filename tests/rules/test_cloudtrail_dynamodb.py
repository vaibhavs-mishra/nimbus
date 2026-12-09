# SPDX-License-Identifier: Apache-2.0
"""CT-VAL and DDB-PITR: literal and state matching, insert/replace patches and refusals."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.cloudtrail import CloudTrailLogValidation
from nimbus.rules.dynamodb import DynamoDbPitr

TRAIL_JSON = "fixtures/ocsf/cloudtrail_log_validation_fail.json"
TABLE_JSON = "fixtures/ocsf/dynamodb_pitr_fail.json"
TRAIL_ARN = "arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-trail"
TABLE_ARN = "arn:aws:dynamodb:eu-west-1:123456789012:table/orders"

TRAIL = '''resource "aws_cloudtrail" "org" {
  name           = "org-trail"
  s3_bucket_name = "trail-logs" # central bucket
}
'''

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


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(CloudTrailLogValidation(), DynamoDbPitr())


def variant(fixture, **fields):
    event = copy.deepcopy(json.loads((FIXTURES / fixture.removeprefix("fixtures/")).read_text())[0])
    event.update(fields)
    return json.dumps([event]).encode()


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


def test_trail_validation_insert(workspace):
    report = analyze(TRAIL_JSON, root_with(workspace, TRAIL))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "CLOUDTRAIL_LOG_VALIDATION_DISABLED"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.terraform_address == "aws_cloudtrail.org"
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [("aws_cloudtrail.org", ["update"])]
    assert any("digest" in n for n in result.remediation.notes)
    assert any("not retroactive" in n for n in result.remediation.notes)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,4 +1,6 @@\n"
        ' resource "aws_cloudtrail" "org" {\n'
        '   name           = "org-trail"\n'
        '   s3_bucket_name = "trail-logs" # central bucket\n'
        "+\n"
        "+  enable_log_file_validation = true\n"
        " }\n"
    )


def test_trail_validation_replaces_false(workspace):
    text = TRAIL.replace("}\n", "  enable_log_file_validation = false\n}\n")
    patch = analyze(TRAIL_JSON, root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "-  enable_log_file_validation = false\n+  enable_log_file_validation = true\n" in patch
    assert patch.count("\n+") == 2  # `+++ b/main.tf` and the one replaced line


def test_trail_already_valid_is_no_change(workspace):
    text = TRAIL.replace("}\n", "  enable_log_file_validation = true\n}\n")
    report = analyze(TRAIL_JSON, root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("extra,code", [
    ("  enable_log_file_validation = var.validate\n", "NON_LITERAL_ATTRIBUTE"),
    ("  lifecycle {\n    ignore_changes = [enable_log_file_validation]\n  }\n", "IGNORED_BY_LIFECYCLE"),
    ("  count = 1\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
    ("  provider = aws.other\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_trail_refusals(workspace, extra, code):
    report = analyze(TRAIL_JSON, root_with(workspace, TRAIL.replace("}\n", extra + "}\n")))
    assert only(report).reason_code == code and report.exit_code == 2
    assert report.bundle.files == {}


def test_trail_ambiguous_and_missing(workspace):
    twin = TRAIL.replace('"org"', '"twin"')
    assert only(analyze(TRAIL_JSON, root_with(workspace, TRAIL + "\n" + twin))).reason_code == "AMBIGUOUS_RESOURCE"
    (workspace / "root/main.tf").write_text(TRAIL.replace("org-trail", "other-trail"))
    assert only(analyze(TRAIL_JSON, workspace / "root")).reason_code == "NO_MATCHING_RESOURCE"


def test_trail_state_match_by_arn(workspace):
    root = root_with(workspace, TRAIL.replace('"org-trail"', "var.trail_name"))
    assert only(analyze(TRAIL_JSON, root)).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    report = analyze(TRAIL_JSON, root, state=state_of("aws_cloudtrail.org", TRAIL_ARN, TRAIL_ARN))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert "+  enable_log_file_validation = true\n" in report.bundle.files["nimbus.patch"]


@pytest.mark.parametrize("fixture,status_code,status", [
    (TRAIL_JSON, "PASS", "New"), (TRAIL_JSON, "FAIL", "Suppressed"), (TABLE_JSON, "PASS", "New"),
    (TABLE_JSON, "MANUAL", "New"),
])
def test_pass_suppressed_manual_no_change(workspace, fixture, status_code, status):
    report = analyze(variant(fixture, status_code=status_code, status=status), "absent-root")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


def test_table_pitr_nested_block_insert(workspace):
    report = analyze(TABLE_JSON, root_with(workspace, TABLE))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "DYNAMODB_PITR_DISABLED"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_dynamodb_table.orders", ["update"])]
    assert any("local secondary" in n for n in result.remediation.notes)
    assert not any("replica" in n for n in result.remediation.notes)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -7,4 +7,8 @@\n"
        '     name = "id"\n'
        '     type = "S"\n'
        "   }\n"
        "+\n"
        "+  point_in_time_recovery {\n"
        "+    enabled = true\n"
        "+  }\n"
        " }\n"
    )


def test_table_pitr_block_without_enabled_gets_attribute(workspace):
    text = TABLE.replace("  }\n}\n", "  }\n\n  point_in_time_recovery {\n    recovery_period_in_days = 7\n  }\n}\n")
    patch = analyze(TABLE_JSON, root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert ("     recovery_period_in_days = 7\n"
            "+\n"
            "+    enabled = true\n"
            "   }\n") in patch


def test_table_pitr_false_replaced(workspace):
    text = TABLE.replace("  }\n}\n", "  }\n\n  point_in_time_recovery {\n    enabled = false\n  }\n}\n")
    patch = analyze(TABLE_JSON, root_with(workspace, text)).bundle.files["nimbus.patch"]
    assert "-    enabled = false\n+    enabled = true\n" in patch and patch.count("\n+") == 2


def test_table_pitr_already_enabled_is_no_change(workspace):
    text = TABLE.replace("  }\n}\n", "  }\n\n  point_in_time_recovery {\n    enabled = true\n  }\n}\n")
    report = analyze(TABLE_JSON, root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


@pytest.mark.parametrize("extra,code", [
    ("  point_in_time_recovery {\n    enabled = var.pitr\n  }\n", "NON_LITERAL_ATTRIBUTE"),
    ('  dynamic "point_in_time_recovery" {\n    for_each = [1]\n    content {\n      enabled = true\n    }\n  }\n',
     "UNSUPPORTED_TERRAFORM_STRUCTURE"),
    ("  lifecycle {\n    ignore_changes = [point_in_time_recovery]\n  }\n", "IGNORED_BY_LIFECYCLE"),
    ("  for_each = toset([\"a\"])\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_table_refusals(workspace, extra, code):
    text = TABLE.replace("  }\n}\n", "  }\n\n" + extra + "}\n")
    report = analyze(TABLE_JSON, root_with(workspace, text))
    assert only(report).reason_code == code and report.bundle.files == {}


def test_table_count_via_state_refuses(workspace):
    root = root_with(workspace, TABLE.replace('  name         = "orders"\n', '  count        = 1\n  name         = "orders"\n'))
    state = json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": "aws_dynamodb_table.orders[0]", "mode": "managed", "type": "aws_dynamodb_table",
         "name": "orders", "index": 0, "values": {"id": "orders", "arn": TABLE_ARN}},
    ]}}}).encode()
    assert only(analyze(TABLE_JSON, root, state=state)).reason_code == "MULTI_INSTANCE_RESOURCE"


def test_global_table_gets_replica_note(workspace):
    text = TABLE.replace("  }\n}\n", '  }\n\n  replica {\n    region_name = "eu-central-1"\n  }\n}\n')
    result = only(analyze(TABLE_JSON, root_with(workspace, text)))
    assert result.status == State.PROPOSED
    assert any("replica { point_in_time_recovery = true }" in n for n in result.remediation.notes)


def test_table_state_match(workspace):
    root = root_with(workspace, TABLE.replace('name         = "orders"', "name         = local.table_name"))
    report = analyze(TABLE_JSON, root, state=state_of("aws_dynamodb_table.orders", "orders", TABLE_ARN))
    result = only(report)
    assert result.target.match_basis == MatchBasis.STATE_ID
    assert "+  point_in_time_recovery {\n+    enabled = true\n+  }\n" in report.bundle.files["nimbus.patch"]


def test_table_state_address_not_declared(workspace):
    root = root_with(workspace, TABLE)
    report = analyze(TABLE_JSON, root, state=state_of("aws_dynamodb_table.gone", "orders", TABLE_ARN))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE"


def test_both_rules_in_one_batch_share_one_patch(workspace):
    root = root_with(workspace, TRAIL + "\n" + TABLE)
    events = [json.loads((FIXTURES / name).read_text())[0]
              for name in ("ocsf/cloudtrail_log_validation_fail.json", "ocsf/dynamodb_pitr_fail.json")]
    report = analyze(json.dumps(events).encode(), root)
    assert [r.status for r in report.results] == [State.PROPOSED] * 2
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("--- a/main.tf") == 1 and patch.count("@@ ") == 2
