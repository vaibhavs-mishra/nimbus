# SPDX-License-Identifier: Apache-2.0
"""S3-OWN, SQS-SSE, ECR-SCAN, ECR-IMM, ELB-DEL and ELB-HDR: patches, no-ops, refusals and state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.ecr import EcrScanOnPush, EcrTagImmutability
from nimbus.rules.elbv2 import AlbDropInvalidHeaders, LbDeletionProtection
from nimbus.rules.s3_ownership import S3OwnershipEnforced
from nimbus.rules.sqs import SqsEncryption

FINDINGS = "fixtures/ocsf/v03_edge_fail.json"
LB_ARN = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188"
# Real Prowler output names an SQS queue by its URL, so SQS-SSE matches through `--state` only.
SQS_URL = "https://sqs.eu-west-1.amazonaws.com/123456789012/jobs"

OWN_BUCKET = 'resource "aws_s3_bucket" "data" {\n  bucket = "acme-data-bucket"\n}\n'
OWN_NEW_FILE = (
    'resource "aws_s3_bucket_ownership_controls" "nimbus_data" {\n'
    "  bucket = aws_s3_bucket.data.id\n"
    "\n"
    "  rule {\n"
    '    object_ownership = "BucketOwnerEnforced"\n'
    "  }\n"
    "}\n"
)
OWN_EXISTING = (
    'resource "aws_s3_bucket_ownership_controls" "data" {\n'
    "  bucket = aws_s3_bucket.data.id\n"
    "\n"
    "  rule {\n"
    '    object_ownership = "BucketOwnerPreferred"\n'
    "  }\n"
    "}\n"
)


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(S3OwnershipEnforced(), SqsEncryption(), EcrScanOnPush(), EcrTagImmutability(),
              LbDeletionProtection(), AlbDropInvalidHeaders())


def findings(code, **fields):
    events = json.loads((FIXTURES / "ocsf" / "v03_edge_fail.json").read_text())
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


# code, rule id, resource type, label, name literal, state id, state ARN, reason, impact, disruption,
# compliant lines, expression lines, ignore_changes entry, inserted lines (patch)
CASES = {
    "sqs": ("sqs_queues_server_side_encryption_enabled", "SQS-SSE", "aws_sqs_queue", "jobs", "jobs", SQS_URL,
            "arn:aws:sqs:eu-west-1:123456789012:jobs", "SQS_SSE_DISABLED", Disruption.CLIENT_IMPACT,
            "  sqs_managed_sse_enabled = true\n", "  sqs_managed_sse_enabled = var.sse\n",
            "sqs_managed_sse_enabled", "+  sqs_managed_sse_enabled = true\n"),
    "scan": ("ecr_repositories_scan_images_on_push_enabled", "ECR-SCAN", "aws_ecr_repository", "app", "app", "app",
             "arn:aws:ecr:eu-west-1:123456789012:repository/app", "ECR_SCAN_ON_PUSH_DISABLED", Disruption.NONE,
             "  image_scanning_configuration {\n    scan_on_push = true\n  }\n",
             "  image_scanning_configuration {\n    scan_on_push = var.scan\n  }\n",
             "image_scanning_configuration",
             "+  image_scanning_configuration {\n+    scan_on_push = true\n+  }\n"),
    "imm": ("ecr_repositories_tag_immutability", "ECR-IMM", "aws_ecr_repository", "app", "app", "app",
            "arn:aws:ecr:eu-west-1:123456789012:repository/app", "ECR_TAGS_MUTABLE", Disruption.CLIENT_IMPACT,
            '  image_tag_mutability = "IMMUTABLE"\n', "  image_tag_mutability = var.mutability\n",
            "image_tag_mutability", '+  image_tag_mutability = "IMMUTABLE"\n'),
    "del": ("elbv2_deletion_protection", "ELB-DEL", "aws_lb", "web", "web", "web", LB_ARN,
            "ELBV2_DELETION_PROTECTION_DISABLED", Disruption.NONE,
            "  enable_deletion_protection = true\n", "  enable_deletion_protection = var.protect\n",
            "enable_deletion_protection", "+  enable_deletion_protection = true\n"),
    "hdr": ("elbv2_alb_drop_invalid_header_fields_enabled", "ELB-HDR", "aws_lb", "web", "web", "web", LB_ARN,
            "ELBV2_DROP_INVALID_HEADERS_DISABLED", Disruption.CLIENT_IMPACT,
            "  drop_invalid_header_fields = true\n", "  drop_invalid_header_fields = var.drop\n",
            "drop_invalid_header_fields", "+  drop_invalid_header_fields = true\n"),
}


STATE_ONLY = {"sqs"}
LITERAL = [case for case in CASES if case not in STATE_ONLY]


def state_for(case):
    """Inline state for rules that cannot match a literal name; `None` for the others."""
    if case not in STATE_ONLY:
        return None
    _, _, rtype, label, _, rid, arn, *_ = CASES[case]
    return state_of(f"{rtype}.{label}", rid, arn)


def block(case, extra="", label=None, name=None):
    _, _, rtype, lbl, literal, *_ = CASES[case]
    return f'resource "{rtype}" "{label or lbl}" {{\n  name = "{name or literal}"\n{extra}}}\n'


@pytest.mark.parametrize("case", CASES)
def test_inplace_patch(workspace, case):
    code, rule_id, rtype, label, _, _, _, reason, disruption, *_, inserted = CASES[case]
    report = analyze(findings(code), root_with(workspace, block(case)), state=state_for(case))
    result = only(report)
    assert result.rule_id == rule_id and result.status == State.PROPOSED and result.reason_code == reason
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == disruption
    assert result.target.terraform_address == f"{rtype}.{label}"
    assert result.target.match_basis == (MatchBasis.STATE_ID if case in STATE_ONLY else MatchBasis.LITERAL_NAME)
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [(f"{rtype}.{label}", ["update"])]
    patch = report.bundle.files["nimbus.patch"]
    assert patch.startswith("--- a/main.tf\n+++ b/main.tf\n") and inserted in patch
    assert result.remediation.notes


@pytest.mark.parametrize("case", CASES)
def test_already_compliant(workspace, case):
    compliant = CASES[case][9]
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, compliant)), state=state_for(case))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_expression_refused(workspace, case):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, CASES[case][10])),
                     state=state_for(case))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_lifecycle_ignore_refused(workspace, case):
    extra = f"\n  lifecycle {{\n    ignore_changes = [{CASES[case][11]}]\n  }}\n"
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, extra)), state=state_for(case))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_count_refused(workspace, case):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, "  count = 2\n")),
                     state=state_for(case))
    result = only(report)
    assert result.status == State.REFUSED and report.bundle.files == {}


@pytest.mark.parametrize("case", LITERAL)
def test_ambiguous(workspace, case):
    text = block(case) + "\n" + block(case, label="twin")
    report = analyze(findings(CASES[case][0]), root_with(workspace, text))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_pass_finding_suppressed(workspace, case):
    data = findings(CASES[case][0], status_code="PASS", status="Suppressed")
    report = analyze(data, root_with(workspace, block(case)))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


@pytest.mark.parametrize("case", CASES)
def test_state_match_by_arn(workspace, case):
    rtype, label, arn = CASES[case][2], CASES[case][3], CASES[case][6]
    root = root_with(workspace, block(case).replace(f'name = "{CASES[case][4]}"', "name = var.resource_name"))
    report = analyze(findings(CASES[case][0]), root, state=state_of(f"{rtype}.{label}", "opaque-id", arn))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert CASES[case][12] in report.bundle.files["nimbus.patch"]


# --- SQS ------------------------------------------------------------------------------------------

def test_sqs_false_is_replaced(workspace):
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs", "  sqs_managed_sse_enabled = false\n")),
                     state=state_for("sqs"))
    patch = report.bundle.files["nimbus.patch"]
    assert "-  sqs_managed_sse_enabled = false\n+  sqs_managed_sse_enabled = true\n" in patch
    assert patch.count("\n+") == 2


def test_sqs_exact_insert_patch(workspace):
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs")), state=state_for("sqs"))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,5 @@\n"
        ' resource "aws_sqs_queue" "jobs" {\n'
        '   name = "jobs"\n'
        "+\n"
        "+  sqs_managed_sse_enabled = true\n"
        " }\n"
    )
    notes = only(report).remediation.notes
    assert any("Anonymous" in n for n in notes) and any("conflicts with" in n for n in notes)


def test_sqs_kms_key_is_no_change(workspace):
    extra = '  kms_master_key_id = "alias/aws/sqs"\n'
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs", extra)), state=state_for("sqs"))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_sqs_kms_expression_refused(workspace):
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs", "  kms_master_key_id = var.key\n")),
                     state=state_for("sqs"))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE"


def test_sqs_requires_state(workspace):
    """The real Prowler name is the queue URL, so a literal Terraform `name` can never match it."""
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs")))
    assert only(report).reason_code == "STATE_REQUIRED" and report.bundle.files == {}


def test_sqs_matches_state_by_url_name(workspace):
    """The state `id` of `aws_sqs_queue` is the queue URL; an ARN that differs must not match."""
    state = state_of("aws_sqs_queue.jobs", SQS_URL, "arn:aws:sqs:eu-west-1:123456789012:other")
    report = analyze(findings(CASES["sqs"][0]), root_with(workspace, block("sqs")), state=state)
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID


# --- ECR ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra", ['  image_tag_mutability = "MUTABLE"\n', ""])
def test_imm_mutable_and_absent_are_patched(workspace, extra):
    report = analyze(findings(CASES["imm"][0]), root_with(workspace, block("imm", extra)))
    patch = report.bundle.files["nimbus.patch"]
    assert '+  image_tag_mutability = "IMMUTABLE"\n' in patch
    assert ('-  image_tag_mutability = "MUTABLE"\n' in patch) == bool(extra)


@pytest.mark.parametrize("value", ["IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION"])
def test_imm_variants_are_no_change(workspace, value):
    extra = f'  image_tag_mutability = "{value}"\n'
    report = analyze(findings(CASES["imm"][0]), root_with(workspace, block("imm", extra)))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_scan_false_is_replaced(workspace):
    extra = "  image_scanning_configuration {\n    scan_on_push = false\n  }\n"
    report = analyze(findings(CASES["scan"][0]), root_with(workspace, block("scan", extra)))
    assert "-    scan_on_push = false\n+    scan_on_push = true\n" in report.bundle.files["nimbus.patch"]


# --- ELB ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["network", "gateway"])
def test_hdr_non_alb_refused(workspace, kind):
    extra = f'  load_balancer_type = "{kind}"\n'
    report = analyze(findings(CASES["hdr"][0]), root_with(workspace, block("hdr", extra)))
    result = only(report)
    assert result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_hdr_application_type_is_patched(workspace):
    extra = '  load_balancer_type = "application"\n'
    report = analyze(findings(CASES["hdr"][0]), root_with(workspace, block("hdr", extra)))
    assert "+  drop_invalid_header_fields = true\n" in report.bundle.files["nimbus.patch"]


def test_hdr_type_expression_refused(workspace):
    report = analyze(findings(CASES["hdr"][0]), root_with(workspace, block("hdr", "  load_balancer_type = var.t\n")))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE"


def test_del_false_is_replaced(workspace):
    report = analyze(findings(CASES["del"][0]), root_with(workspace, block("del", "  enable_deletion_protection = false\n")))
    assert "-  enable_deletion_protection = false\n+  enable_deletion_protection = true\n" in \
        report.bundle.files["nimbus.patch"]


# --- S3-OWN ---------------------------------------------------------------------------------------

S3_CODE = "s3_bucket_acl_prohibited"


def test_own_new_file(workspace):
    report = analyze(findings(S3_CODE), root_with(workspace, OWN_BUCKET))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "S3_ACLS_ENABLED"
    assert result.remediation.impact == Impact.ADDITIVE and result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert result.remediation.remote_overwrite is True
    assert result.target.terraform_address == "aws_s3_bucket.data"
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_s3_bucket_ownership_controls.nimbus_data", ["create"])]
    patch = report.bundle.files["nimbus.patch"]
    assert "+++ b/nimbus_s3_ownership.tf\n" in patch
    body = "".join(line[1:] + "\n" for line in patch.split("\n") if line.startswith("+") and not line.startswith("+++"))
    assert OWN_NEW_FILE in body
    assert any("ACL grants stop affecting access" in n for n in result.remediation.notes)


def test_own_two_buckets_share_one_file(workspace):
    second = OWN_BUCKET.replace('"data"', '"logs"').replace("acme-data-bucket", "acme-logs-bucket")
    events = json.loads(findings(S3_CODE))
    other = copy.deepcopy(events[0])
    other["resources"][0].update(name="acme-logs-bucket", uid="arn:aws:s3:::acme-logs-bucket")
    other["finding_info"]["uid"] += "-logs"
    report = analyze(json.dumps(events + [other]).encode(), root_with(workspace, OWN_BUCKET + second))
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("+++ b/nimbus_s3_ownership.tf") == 1
    assert "nimbus_data" in patch and "nimbus_logs" in patch


def test_own_convergence(workspace):
    root = root_with(workspace, OWN_BUCKET + "\n" + OWN_NEW_FILE)
    report = analyze(findings(S3_CODE), root)
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_own_preferred_is_patched_in_place(workspace):
    report = analyze(findings(S3_CODE), root_with(workspace, OWN_BUCKET + "\n" + OWN_EXISTING))
    result = only(report)
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert result.remediation.remote_overwrite is False
    patch = report.bundle.files["nimbus.patch"]
    assert '-    object_ownership = "BucketOwnerPreferred"\n+    object_ownership = "BucketOwnerEnforced"\n' in patch
    assert patch.count("\n+") == 2


ACL_RESOURCE = (
    'resource "aws_s3_bucket_acl" "data" {\n  bucket = aws_s3_bucket.data.id\n  acl    = "private"\n}\n'
)


@pytest.mark.parametrize("text", [
    OWN_BUCKET + "\n" + ACL_RESOURCE,
    'resource "aws_s3_bucket" "data" {\n  bucket = "acme-data-bucket"\n  acl    = "private"\n}\n',
    'resource "aws_s3_bucket" "data" {\n  bucket = "acme-data-bucket"\n\n  grant {\n    type = "Group"\n  }\n}\n',
    OWN_BUCKET + '\nresource "aws_s3_bucket_acl" "x" {\n  bucket = var.b\n  acl    = "private"\n}\n',
], ids=["acl-resource", "inline-acl", "inline-grant", "unknown-acl"])
def test_own_acl_guard(workspace, text):
    report = analyze(findings(S3_CODE), root_with(workspace, text))
    assert only(report).reason_code == "EXISTING_ACL_CONFIGURATION" and report.bundle.files == {}


@pytest.mark.parametrize("extra", [
    OWN_EXISTING + "\n" + OWN_EXISTING.replace('"data"', '"twin"'),
    'resource "aws_s3_bucket_ownership_controls" "data" {\n  bucket = aws_s3_bucket.data.id\n}\n',
    'resource "aws_s3_bucket_ownership_controls" "x" {\n  bucket = var.b\n\n  rule {\n'
    '    object_ownership = "BucketOwnerPreferred"\n  }\n}\n',
], ids=["two", "no-rule-block", "unknown-binding"])
def test_own_ownership_guard(workspace, extra):
    report = analyze(findings(S3_CODE), root_with(workspace, OWN_BUCKET + "\n" + extra))
    assert only(report).reason_code == "EXISTING_OWNERSHIP_CONFIGURATION" and report.bundle.files == {}


def test_own_expression_refused(workspace):
    text = OWN_BUCKET + "\n" + OWN_EXISTING.replace('"BucketOwnerPreferred"', "var.ownership")
    assert only(analyze(findings(S3_CODE), root_with(workspace, text))).reason_code == "NON_LITERAL_ATTRIBUTE"


def test_own_lifecycle_ignore_refused(workspace):
    own = OWN_EXISTING[:-2] + "\n  lifecycle {\n    ignore_changes = [rule]\n  }\n}\n"
    text = OWN_BUCKET + "\n" + own
    report = analyze(findings(S3_CODE), root_with(workspace, text))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE"


def test_own_ambiguous_buckets(workspace):
    text = OWN_BUCKET + "\n" + OWN_BUCKET.replace('"data"', '"twin"')
    assert only(analyze(findings(S3_CODE), root_with(workspace, text))).reason_code == "AMBIGUOUS_RESOURCE"


def test_own_pass_finding_suppressed(workspace):
    report = analyze(findings(S3_CODE, status_code="PASS", status="Suppressed"), root_with(workspace, OWN_BUCKET))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


def test_own_count_refused(workspace):
    text = OWN_BUCKET.replace("  bucket", "  count  = 2\n  bucket")
    assert only(analyze(findings(S3_CODE), root_with(workspace, text))).status == State.REFUSED


def test_own_state_match_by_arn(workspace):
    root = root_with(workspace, OWN_BUCKET.replace('"acme-data-bucket"', "var.bucket_name"))
    state = state_of("aws_s3_bucket.data", "acme-data-bucket", "arn:aws:s3:::acme-data-bucket")
    report = analyze(findings(S3_CODE), root, state=state)
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert "+++ b/nimbus_s3_ownership.tf" in report.bundle.files["nimbus.patch"]
