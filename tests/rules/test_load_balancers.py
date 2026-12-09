# SPDX-License-Identifier: Apache-2.0
"""ELB-CZ, ELB-DRAIN, ELB-DESYNC, ELBV2-DESYNC and KIN-ENC: patches, no-ops, drift, refusals and state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.elb import ElbConnectionDraining, ElbCrossZone, ElbDesyncMode
from nimbus.rules.elbv2 import AlbDesyncMode
from nimbus.rules.kinesis import KinesisEncryption

CLASSIC_ARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/cfx-classic"
ALB_ARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/cfx-alb/50dc6c495c0c9188"
STREAM_ARN = "arn:aws:kinesis:us-east-1:123456789012:stream/cfx-orders"
NOT_DEFENSIVE = '  desync_mitigation_mode = "monitor"\n'


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(ElbCrossZone(), ElbConnectionDraining(), ElbDesyncMode(), AlbDesyncMode(), KinesisEncryption())


def findings(code, **fields):
    events = json.loads((FIXTURES / "ocsf" / "v04_net_fail.json").read_text())
    event = copy.deepcopy(next(e for e in events if e["metadata"]["event_code"] == code))
    event.update(fields)
    return json.dumps([event]).encode()


def root_with(workspace, text):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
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


def patch_of(report):
    return report.bundle.files["nimbus.patch"]


# case -> (check id, rule id, resource type, label, name literal, state ARN, reason, disruption,
#          declared non-compliant lines, compliant lines, expression lines, ignore_changes entry,
#          exact patch for the declared lines, patch lines added)
CASES = {
    "cz": ("elb_cross_zone_load_balancing_enabled", "ELB-CZ", "aws_elb", "classic", "cfx-classic", CLASSIC_ARN,
           "ELB_CROSS_ZONE_DISABLED", Disruption.NONE,
           "  cross_zone_load_balancing = false\n", "  cross_zone_load_balancing = true\n",
           "  cross_zone_load_balancing = var.cz\n", "cross_zone_load_balancing",
           '--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,4 @@\n resource "aws_elb" "classic" {\n'
           '   name = "cfx-classic"\n-  cross_zone_load_balancing = false\n+  cross_zone_load_balancing = true\n }\n',
           "+  cross_zone_load_balancing = true\n"),
    "drain": ("elb_connection_draining_enabled", "ELB-DRAIN", "aws_elb", "classic", "cfx-classic", CLASSIC_ARN,
              "ELB_CONNECTION_DRAINING_DISABLED", Disruption.NONE,
              "", "  connection_draining = true\n", "  connection_draining = var.drain\n", "connection_draining",
              '--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,5 @@\n resource "aws_elb" "classic" {\n'
              '   name = "cfx-classic"\n+\n+  connection_draining = true\n }\n',
              "+  connection_draining = true\n"),
    "desync": ("elb_desync_mitigation_mode", "ELB-DESYNC", "aws_elb", "classic", "cfx-classic", CLASSIC_ARN,
               "ELB_DESYNC_MODE_MONITOR", Disruption.NONE,
               NOT_DEFENSIVE, '  desync_mitigation_mode = "defensive"\n', "  desync_mitigation_mode = var.mode\n",
               "desync_mitigation_mode",
               '--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,4 @@\n resource "aws_elb" "classic" {\n'
               '   name = "cfx-classic"\n-  desync_mitigation_mode = "monitor"\n+  desync_mitigation_mode = "defensive"\n }\n',
               '+  desync_mitigation_mode = "defensive"\n'),
    "alb": ("elbv2_desync_mitigation_mode", "ELBV2-DESYNC", "aws_lb", "app", "cfx-alb", ALB_ARN,
            "ELBV2_DESYNC_MODE_MONITOR", Disruption.NONE,
            NOT_DEFENSIVE, '  desync_mitigation_mode = "defensive"\n', "  desync_mitigation_mode = var.mode\n",
            "desync_mitigation_mode",
            '--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,4 @@\n resource "aws_lb" "app" {\n'
            '   name = "cfx-alb"\n-  desync_mitigation_mode = "monitor"\n+  desync_mitigation_mode = "defensive"\n }\n',
            '+  desync_mitigation_mode = "defensive"\n'),
    "kin": ("kinesis_stream_encrypted_at_rest", "KIN-ENC", "aws_kinesis_stream", "orders", "cfx-orders", STREAM_ARN,
            "KINESIS_STREAM_UNENCRYPTED", Disruption.CLIENT_IMPACT,
            "  shard_count = 1\n", '  encryption_type = "KMS"\n', "  encryption_type = var.enc\n", "encryption_type",
            '--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,7 @@\n resource "aws_kinesis_stream" "orders" {\n'
            '   name = "cfx-orders"\n   shard_count = 1\n+\n+  encryption_type = "KMS"\n'
            '+  kms_key_id      = "alias/aws/kinesis"\n }\n',
            '+  encryption_type = "KMS"\n'),
}
DRIFT = ["cz", "desync", "alb"]


def block(case, extra=None, label=None, name=None):
    rtype, lbl, literal = CASES[case][2:5]
    body = CASES[case][8] if extra is None else extra
    return f'resource "{rtype}" "{label or lbl}" {{\n  name = "{name or literal}"\n{body}}}\n'


def analyze_case(workspace, case, text, state=None, **fields):
    return analyze(findings(CASES[case][0], **fields), root_with(workspace, text), state=state)


@pytest.mark.parametrize("case", CASES)
def test_inplace_patch(workspace, case):
    _, rule_id, rtype, label, _, _, reason, disruption, *_, patch, _ = CASES[case]
    report = analyze_case(workspace, case, block(case))
    result = only(report)
    assert result.rule_id == rule_id and result.status == State.PROPOSED and result.reason_code == reason
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == disruption
    assert result.target.terraform_address == f"{rtype}.{label}"
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [(f"{rtype}.{label}", ["update"])]
    assert result.message.endswith("no cloud change was applied.")
    assert result.remediation.notes
    assert patch_of(report) == patch


@pytest.mark.parametrize("case", CASES)
def test_already_compliant(workspace, case):
    report = analyze_case(workspace, case, block(case, CASES[case][9]))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_expression_refused(workspace, case):
    report = analyze_case(workspace, case, block(case, CASES[case][10]))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_lifecycle_ignore_refused(workspace, case):
    extra = f"{CASES[case][8]}\n  lifecycle {{\n    ignore_changes = [{CASES[case][11]}]\n  }}\n"
    report = analyze_case(workspace, case, block(case, extra))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_count_refused(workspace, case):
    report = analyze_case(workspace, case, block(case, CASES[case][8] + "  count = 2\n"))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_ambiguous(workspace, case):
    report = analyze_case(workspace, case, block(case) + "\n" + block(case, label="twin"))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_pass_finding_suppressed(workspace, case):
    report = analyze_case(workspace, case, block(case), status_code="PASS", status="Suppressed")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


@pytest.mark.parametrize("case", CASES)
def test_state_match_by_arn(workspace, case):
    rtype, label, arn = CASES[case][2], CASES[case][3], CASES[case][5]
    text = block(case).replace(f'name = "{CASES[case][4]}"', "name = var.resource_name")
    report = analyze_case(workspace, case, text, state=state_of(f"{rtype}.{label}", "opaque-id", arn))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert CASES[case][13] in patch_of(report)


@pytest.mark.parametrize("case", CASES)
def test_name_mismatch_has_no_match(workspace, case):
    report = analyze_case(workspace, case, block(case, name="someone-else"))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


# --- drift: the provider default already passes, so an absent attribute means the live value differs ----------

@pytest.mark.parametrize("case", DRIFT)
def test_absent_attribute_is_drift(workspace, case):
    report = analyze_case(workspace, case, block(case, ""))
    result = only(report)
    assert result.status == State.REFUSED and result.reason_code == "DRIFT_DETECTED"
    assert "does not declare" in result.message and report.bundle.files == {}


def test_absent_drift_names_provider_default(workspace):
    report = analyze_case(workspace, "alb", block("alb", ""))
    assert "provider default (defensive)" in only(report).message


# --- ELB-CZ / ELB-DRAIN ----------------------------------------------------------------------------------

def test_cz_note_is_exact(workspace):
    report = analyze_case(workspace, "cz", block("cz"))
    assert only(report).remediation.notes == [
        "Traffic is distributed across the registered instances of all enabled Availability Zones."]


def test_drain_false_is_replaced(workspace):
    report = analyze_case(workspace, "drain", block("drain", "  connection_draining = false\n"))
    assert "-  connection_draining = false\n+  connection_draining = true\n" in patch_of(report)


def test_drain_declared_timeout_is_untouched(workspace):
    report = analyze_case(workspace, "drain", block("drain", "  connection_draining_timeout = 60\n"))
    assert "connection_draining_timeout" not in "".join(
        line for line in patch_of(report).splitlines(True) if line.startswith(("+", "-")))
    assert "+  connection_draining = true\n" in patch_of(report)


# --- ELB-DESYNC / ELBV2-DESYNC ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", ["desync", "alb"])
@pytest.mark.parametrize("mode", ["strictest", "defensive"])
def test_desync_passing_modes_are_no_change(workspace, case, mode):
    report = analyze_case(workspace, case, block(case, f'  desync_mitigation_mode = "{mode}"\n'))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", ["desync", "alb"])
def test_desync_monitor_becomes_defensive_not_strictest(workspace, case):
    patch = patch_of(analyze_case(workspace, case, block(case)))
    assert 'defensive' in patch and "strictest" not in patch


@pytest.mark.parametrize("kind", ["network", "gateway"])
def test_alb_non_application_refused(workspace, kind):
    report = analyze_case(workspace, "alb", block("alb", NOT_DEFENSIVE + f'  load_balancer_type = "{kind}"\n'))
    result = only(report)
    assert result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_alb_application_type_is_patched(workspace):
    report = analyze_case(workspace, "alb", block("alb", NOT_DEFENSIVE + '  load_balancer_type = "application"\n'))
    assert '+  desync_mitigation_mode = "defensive"\n' in patch_of(report)


def test_alb_type_expression_refused(workspace):
    report = analyze_case(workspace, "alb", block("alb", NOT_DEFENSIVE + "  load_balancer_type = var.t\n"))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE"


def test_alb_patch_leaves_header_dropping_untouched(workspace):
    extra = NOT_DEFENSIVE + "  drop_invalid_header_fields = false\n"
    report = analyze_case(workspace, "alb", block("alb", extra))
    assert "drop_invalid_header_fields" not in "".join(
        line for line in patch_of(report).splitlines(True) if line.startswith(("+", "-")))


# --- KIN-ENC ---------------------------------------------------------------------------------------------

def test_kin_none_type_and_absent_key_get_both_attributes(workspace):
    extra = '  encryption_type = "NONE"\n'
    report = analyze_case(workspace, "kin", block("kin", extra))
    patch = patch_of(report)
    assert '-  encryption_type = "NONE"\n+  encryption_type = "KMS"\n' in patch
    assert '+\n+  kms_key_id = "alias/aws/kinesis"\n' in patch


def test_kin_empty_key_is_replaced(workspace):
    report = analyze_case(workspace, "kin", block("kin", '  kms_key_id = ""\n'))
    patch = patch_of(report)
    assert '-  kms_key_id = ""\n+  kms_key_id = "alias/aws/kinesis"\n' in patch
    assert '+  encryption_type = "KMS"\n' in patch


def test_kin_customer_key_literal_is_kept(workspace):
    report = analyze_case(workspace, "kin", block("kin", '  kms_key_id = "alias/my-key"\n'))
    patch = patch_of(report)
    assert '\n+\n+  encryption_type = "KMS"\n }\n' in patch and patch.count("\n+") == 3
    assert "alias/my-key" in patch and "alias/aws/kinesis" not in patch
    assert "-  kms_key_id" not in patch


def test_kin_kms_type_with_customer_key_is_no_change(workspace):
    extra = '  encryption_type = "KMS"\n  kms_key_id = "alias/my-key"\n'
    report = analyze_case(workspace, "kin", block("kin", extra))
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}


def test_kin_key_expression_refused(workspace):
    report = analyze_case(workspace, "kin", block("kin", "  kms_key_id = var.key\n"))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_kin_lifecycle_ignoring_the_key_is_refused(workspace):
    extra = "\n  lifecycle {\n    ignore_changes = [kms_key_id]\n  }\n"
    report = analyze_case(workspace, "kin", block("kin", extra))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_kin_notes_state_only_documented_facts(workspace):
    notes = only(analyze_case(workspace, "kin", block("kin"))).remediation.notes
    assert len(notes) == 4
    assert "alias/aws/kinesis" in notes[0] and "customer-managed `kms_key_id`" in notes[0]
    assert "UPDATING" in notes[1] and "reads and writes continue" in notes[1]
    assert "5 seconds" in notes[2]
    assert "25 times in a rolling 24-hour period" in notes[3]
