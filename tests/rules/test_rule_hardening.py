# SPDX-License-Identifier: Apache-2.0
"""0.9.0 rule hardening: singleton scope, region arguments, module refusals, apply_immediately timing, SNS service
publishers, retention literals, S3-PAB binding, the parameterized KMS fixtures and the impact.py citations."""
import copy
import json
import re
from datetime import date
from pathlib import Path

import pytest

from conftest import FIXTURES
from nimbus.config import parse_policy
from nimbus.deliver import apply_patch
from nimbus.engine import analyze
from nimbus.impact import CREATABLE, FORCE_NEW, IN_PLACE
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.cloudtrail import (
    CloudTrailKms,
    CloudTrailLogValidation,
    CloudTrailMultiRegion,
)
from nimbus.rules.cloudwatch import CloudWatchLogKms, CloudWatchLogRetention
from nimbus.rules.dynamodb import DynamoDbKms
from nimbus.rules.ebs_default import EbsDefaultEncryption
from nimbus.rules.ec2_account import (
    AmiBlockPublicAccess,
    EbsSnapshotBlockPublic,
    Ec2ImdsDefault,
)
from nimbus.rules.iam_password import IamPasswordPolicy
from nimbus.rules.rds import RdsBackupEnabled, RdsClusterCopyTags, RdsIamAuth
from nimbus.rules.s3_account import S3AccountPublicAccessBlock
from nimbus.rules.s3_public_access import S3PublicAccessBlock
from nimbus.rules.sns import SnsEncryption

TEMPLATE = json.loads((FIXTURES / "ocsf" / "v04_account_fail.json").read_text())[0]
ACCOUNT = "123456789012"
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
PROVIDER = 'provider "aws" {\n  region = "us-east-1"\n}\n'
TRAIL = 'resource "aws_cloudtrail" "main" {\n  name           = "main"\n  s3_bucket_name = "trail-logs"\n}\n'
SKIPPED_MODULE = 'module "baseline" {\n  source = "./missing"\n}\n'


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(CloudTrailLogValidation(), CloudTrailMultiRegion(), CloudTrailKms(), CloudWatchLogRetention(),
              CloudWatchLogKms(), DynamoDbKms(), EbsDefaultEncryption(), Ec2ImdsDefault(), EbsSnapshotBlockPublic(),
              AmiBlockPublicAccess(), IamPasswordPolicy(), RdsBackupEnabled(), RdsIamAuth(), RdsClusterCopyTags(),
              S3AccountPublicAccessBlock(), S3PublicAccessBlock(), SnsEncryption())


def event(code, name=ACCOUNT, uid=None):
    found = copy.deepcopy(TEMPLATE)
    found["metadata"]["event_code"] = code
    found["finding_info"]["analytic"]["uid"] = code
    found["finding_info"]["uid"] = f"prowler-aws-{code}-{ACCOUNT}-us-east-1-{name.strip('/')}"
    found["resources"][0]["name"] = name
    found["resources"][0]["uid"] = uid or f"arn:aws:test:us-east-1:{ACCOUNT}:{name.strip('/')}"
    return found


def run(root, *events, state=None, policy=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state, policy=policy)


def make_root(workspace, files):
    root = workspace / "root"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def state_of(address, rid, arn):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": kind, "name": name, "values": {"id": rid, "arn": arn}},
    ]}}}).encode()


def keys():
    return parse_policy(f'[parameters.kms_key_arn]\ndefault = "{KEY_ARN}"\n'.encode(), today=date(2026, 1, 1))


# --- B05: CT-MULTI and IAM-PWD refuse a singleton that may target another account or Region ------------------

POLICY = 'resource "aws_iam_account_password_policy" "main" {\n  minimum_password_length = 8\n{extra}}\n'
SINGLETONS = {
    "ct-multi": ("cloudtrail_multi_region_enabled", TRAIL.replace("}\n", "{extra}}\n")),
    "iam-pwd": ("iam_password_policy_minimum_length_14", POLICY),
}


@pytest.mark.parametrize("case", SINGLETONS)
@pytest.mark.parametrize("extra", ["  provider = aws.audit\n", '  region = "eu-west-1"\n'])
def test_singleton_with_own_provider_or_region_is_refused(workspace, case, extra):
    code, text = SINGLETONS[case]
    report = run(make_root(workspace, {"main.tf": text.replace("{extra}", extra)}), event(code))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_inside_a_module_is_refused(workspace, case):
    code, text = SINGLETONS[case]
    files = {"main.tf": 'module "audit" {\n  source = "./modules/audit"\n}\n',
             "modules/audit/main.tf": text.replace("{extra}", "")}
    report = run(make_root(workspace, files), event(code))
    result = only(report)
    assert result.reason_code == "AMBIGUOUS_RESOURCE" and "module" in result.message
    assert report.bundle.files == {}


# --- B06: a per-resource `region` argument (provider v6) blocks a name match ------------------------------------

def test_resource_with_its_own_region_never_matches_by_name(workspace):
    text = TRAIL.replace("}\n", '  region         = "eu-west-1"\n}\n')
    report = run(make_root(workspace, {"main.tf": text}), event("cloudtrail_log_file_validation_enabled", "main"))
    result = only(report)
    assert result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and "region" in result.message
    assert report.bundle.files == {}


def test_resource_with_its_own_region_matches_through_state(workspace):
    text = TRAIL.replace("}\n", '  region         = "us-east-1"\n}\n')
    arn = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main"
    report = run(make_root(workspace, {"main.tf": text}), event("cloudtrail_log_file_validation_enabled", "main", arn),
                 state=state_of("aws_cloudtrail.main", arn, arn))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID


# --- B07: creators distinguish remote modules from skipped local ones -------------------------------------------

CREATORS = {
    "s3-acct": "s3_account_level_public_access_blocks",
    "iam-pwd": "iam_password_policy_minimum_length_14",
    "ebs-def": "ec2_ebs_default_encryption",
    "ec2-imdsd": "ec2_instance_account_imdsv2_enabled",
    "ebs-snap": "ec2_ebs_snapshot_account_block_public_access",
    "ami-bpa": "ec2_ami_account_block_public_access",
    "ct-multi": "cloudtrail_multi_region_enabled",
}


@pytest.mark.parametrize("case", CREATORS)
def test_skipped_local_module_is_module_not_followed(workspace, case):
    report = run(make_root(workspace, {"providers.tf": PROVIDER, "main.tf": SKIPPED_MODULE}), event(CREATORS[case]))
    result = only(report)
    assert result.reason_code == "MODULE_NOT_FOLLOWED" and "module.baseline" in result.message
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", CREATORS)
def test_remote_module_is_remote_module(workspace, case):
    files = {"providers.tf": PROVIDER, "main.tf": 'module "baseline" {\n  source = "acme/baseline/aws"\n}\n'}
    assert only(run(make_root(workspace, files), event(CREATORS[case]))).reason_code == "REMOTE_MODULE"


# --- B03: apply_immediately decides when RDS changes happen ------------------------------------------------------

DB = 'resource "aws_db_instance" "app" {\n  identifier = "app-db"\n{extra}}\n'
CLUSTER = 'resource "aws_rds_cluster" "orders" {\n  cluster_identifier = "orders-aurora"\n{extra}}\n'
TIMED = {
    "rds-iam": ("rds_instance_iam_authentication_enabled", "app-db", DB, Disruption.NONE),
    "rds-ctag": ("rds_cluster_copy_tags_to_snapshots", "orders-aurora", CLUSTER, Disruption.NONE),
    "rds-bak": ("rds_instance_backup_enabled", "app-db", DB, Disruption.CLIENT_IMPACT),
}


@pytest.mark.parametrize("case", TIMED)
@pytest.mark.parametrize("value", ["true", '"true"'])
def test_apply_immediately_true_applies_during_apply(workspace, case, value):
    code, name, text, immediate = TIMED[case]
    root = make_root(workspace, {"main.tf": text.replace("{extra}", f"  apply_immediately = {value}\n")})
    result = only(run(root, event(code, name)))
    assert result.status == State.PROPOSED and result.remediation.disruption == immediate
    assert any("apply_immediately = true on this resource" in n for n in result.remediation.notes)


@pytest.mark.parametrize("case", TIMED)
@pytest.mark.parametrize("extra", ["", "  apply_immediately = false\n"])
def test_without_apply_immediately_the_change_waits(workspace, case, extra):
    code, name, text, _ = TIMED[case]
    result = only(run(make_root(workspace, {"main.tf": text.replace("{extra}", extra)}), event(code, name)))
    assert result.remediation.disruption == Disruption.MAINTENANCE_WINDOW
    assert any("next maintenance window" in n for n in result.remediation.notes)


@pytest.mark.parametrize("case", TIMED)
def test_apply_immediately_expression_reports_the_higher_disruption(workspace, case):
    code, name, text, immediate = TIMED[case]
    extra = 'variable "now" {}\n'
    root = make_root(workspace, {"main.tf": extra + text.replace("{extra}", "  apply_immediately = var.now\n")})
    result = only(run(root, event(code, name)))
    worst = Disruption.CLIENT_IMPACT if immediate == Disruption.CLIENT_IMPACT else Disruption.MAINTENANCE_WINDOW
    assert result.remediation.disruption == worst
    assert any("apply_immediately is an expression" in n for n in result.remediation.notes)


# --- B09: retention literals --------------------------------------------------------------------------------------

GROUP = 'resource "aws_cloudwatch_log_group" "app" {\n  name              = "/cfx/app"\n  retention_in_days = {days}\n}\n'


@pytest.mark.parametrize("days", ["true", "30.5", '"thirty"'])
def test_cwl_ret_refuses_a_non_numeric_retention(workspace, days):
    report = run(make_root(workspace, {"main.tf": GROUP.replace("{days}", days)}),
                 event("cloudwatch_log_group_retention_policy_specific_days_enabled", "/cfx/app"))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("days,status", [('"30"', State.PROPOSED), ('"400"', State.NO_CHANGE), ("0", State.REFUSED)])
def test_cwl_ret_reads_numeric_strings(workspace, days, status):
    report = run(make_root(workspace, {"main.tf": GROUP.replace("{days}", days)}),
                 event("cloudwatch_log_group_retention_policy_specific_days_enabled", "/cfx/app"))
    assert only(report).status == status


# --- B04 / B20: S3-PAB binding through s3_common, CLIENT_IMPACT ------------------------------------------------

BUCKET = 'variable "prefix" {}\n\nresource "aws_s3_bucket" "assets" {\n  bucket = "${var.prefix}-assets"\n}\n'
BUCKET_ARN = "arn:aws:s3:::acme-assets"


def pab_run(workspace, extra=""):
    root = make_root(workspace, {"main.tf": BUCKET + extra})
    return run(root, event("s3_bucket_level_public_access_block", "acme-assets", BUCKET_ARN),
               state=state_of("aws_s3_bucket.assets", "acme-assets", BUCKET_ARN))


def test_s3_pab_computed_bucket_name_without_block_is_proposed(workspace):
    report = pab_run(workspace)
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "S3_PUBLIC_ACCESS_BLOCK_MISSING"
    assert result.target.match_basis == MatchBasis.STATE_ID
    assert result.remediation.impact == Impact.ADDITIVE
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT


def test_s3_pab_block_of_another_bucket_does_not_block(workspace):
    other = ('\nresource "aws_s3_bucket_public_access_block" "logs" {\n  bucket = "acme-logs"\n'
             "  ignore_public_acls = true\n}\n")
    assert only(pab_run(workspace, other)).reason_code == "S3_PUBLIC_ACCESS_BLOCK_MISSING"


def test_s3_pab_block_bound_by_reference_is_completed_in_place(workspace):
    owned = ('\nresource "aws_s3_bucket_public_access_block" "assets" {\n  bucket = aws_s3_bucket.assets.id\n'
             "  ignore_public_acls = false\n}\n")
    result = only(pab_run(workspace, owned))
    assert result.reason_code == "S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.CLIENT_IMPACT


def test_s3_pab_block_with_unprovable_binding_is_refused(workspace):
    unknown = ('\nvariable "name" {}\n\nresource "aws_s3_bucket_public_access_block" "x" {\n'
               "  bucket = var.name\n}\n")
    assert only(pab_run(workspace, unknown)).reason_code == "EXISTING_PUBLIC_ACCESS_BLOCK"


# --- B12: SNS-ENC never falls back to alias/aws/sns for AWS service publishers ---------------------------------------

TOPIC = 'resource "aws_sns_topic" "alerts" {\n  name = "alerts-topic"\n}\n'
TOPIC_ARN = f"arn:aws:sns:us-east-1:{ACCOUNT}:alerts-topic"
PUBLISHERS = {
    "alarm": ('resource "aws_cloudwatch_metric_alarm" "cpu" {\n  alarm_name    = "cpu"\n'
              "  alarm_actions = [aws_sns_topic.alerts.arn]\n}\n", "aws_cloudwatch_metric_alarm.cpu"),
    "alarm-ok": ('resource "aws_cloudwatch_metric_alarm" "cpu" {\n  alarm_name = "cpu"\n'
                 f'  ok_actions = ["{TOPIC_ARN}"]\n}}\n', "aws_cloudwatch_metric_alarm.cpu"),
    "s3": ('resource "aws_s3_bucket_notification" "uploads" {\n  bucket = "uploads"\n\n  topic {\n'
           "    topic_arn = aws_sns_topic.alerts.arn\n    events    = [\"s3:ObjectCreated:*\"]\n  }\n}\n",
           "aws_s3_bucket_notification.uploads"),
    "eventbridge": ('resource "aws_cloudwatch_event_target" "sns" {\n  rule = "daily"\n'
                    "  arn  = aws_sns_topic.alerts.arn\n}\n", "aws_cloudwatch_event_target.sns"),
}


def sns_run(workspace, extra, policy=None):
    root = make_root(workspace, {"main.tf": TOPIC + "\n" + extra})
    return run(root, event("sns_topics_kms_encryption_at_rest_enabled", "alerts-topic", TOPIC_ARN), policy=policy)


@pytest.mark.parametrize("case", PUBLISHERS)
def test_sns_service_publisher_needs_a_customer_key(workspace, case):
    text, address = PUBLISHERS[case]
    report = sns_run(workspace, text)
    result = only(report)
    assert result.reason_code == "PARAMETER_REQUIRED" and address in result.message
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", PUBLISHERS)
def test_sns_service_publisher_with_a_configured_key_is_proposed(workspace, case):
    report = sns_run(workspace, PUBLISHERS[case][0], policy=keys())
    assert only(report).status == State.PROPOSED
    assert f'kms_master_key_id = "{KEY_ARN}"' in report.bundle.files["nimbus.patch"]


def test_sns_publisher_of_another_topic_keeps_the_fallback(workspace):
    other = ('resource "aws_sns_topic" "other" {\n  name = "other"\n}\n\n'
             + PUBLISHERS["alarm"][0].replace("aws_sns_topic.alerts.arn", "aws_sns_topic.other.arn"))
    report = sns_run(workspace, other)
    assert only(report).status == State.PROPOSED
    assert 'kms_master_key_id = "alias/aws/sns"' in report.bundle.files["nimbus.patch"]


# --- B22 / B26: the parameterized KMS rules on committed fixtures ------------------------------------------------

KMS_FINDINGS = FIXTURES / "ocsf" / "v07_kms_fail.json"
KMS_ROOT = "fixtures/terraform/v07_kms"


def test_kms_fixture_has_one_finding_per_parameterized_rule():
    codes = sorted(e["metadata"]["event_code"] for e in json.loads(KMS_FINDINGS.read_text()))
    assert codes == sorted(CloudWatchLogKms.check_ids | CloudTrailKms.check_ids | DynamoDbKms.check_ids)


def test_kms_fixture_without_a_key_parameter_is_refused(workspace):
    report = analyze(KMS_FINDINGS.read_bytes(), KMS_ROOT)
    assert [r.reason_code for r in report.results] == ["PARAMETER_REQUIRED"] * 3
    assert report.bundle.files == {}


def test_kms_fixture_with_a_key_is_proposed_and_converges(workspace):
    report = analyze(KMS_FINDINGS.read_bytes(), KMS_ROOT, policy=keys())
    by_rule = {r.rule_id: r for r in report.results}
    assert set(by_rule) == {"CWL-KMS", "CT-KMS", "DDB-KMS"}
    assert all(r.status == State.PROPOSED and r.remediation.impact == Impact.IN_PLACE
               and r.remediation.disruption == Disruption.CLIENT_IMPACT for r in report.results)
    assert all(r.target.match_basis == MatchBasis.LITERAL_NAME for r in report.results)
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count(f'"{KEY_ARN}"') == 3
    assert "-    enabled = false\n+    enabled = true\n" in patch
    assert any("archives the table" in n for n in by_rule["DDB-KMS"].remediation.notes)
    root = workspace / KMS_ROOT
    for name, text in apply_patch({"main.tf": (root / "main.tf").read_text()}, patch).items():
        (root / name).write_text(text)
    again = analyze(KMS_FINDINGS.read_bytes(), KMS_ROOT, policy=keys())
    assert [r.reason_code for r in again.results] == ["CONFIG_ALREADY_COMPLIANT"] * 3


# --- B15: every impact.py entry cites the pinned provider source -------------------------------------------------

CITATION = re.compile(
    r"https://github\.com/hashicorp/terraform-provider-aws/blob/v6\.74\.0/internal/service/[a-z0-9_]+/[a-z0-9_]+\.go"
    r"#L\d+(-L\d+)?")
IMPACT_SOURCE = (Path(__file__).resolve().parents[2] / "src/nimbus/impact.py").read_text().splitlines()


def _cited_entries(section):
    start = next(n for n, line in enumerate(IMPACT_SOURCE) if line.startswith(f"{section}:"))
    end = next(n for n in range(start + 1, len(IMPACT_SOURCE)) if IMPACT_SOURCE[n].startswith(("}", "})")))
    cited = {}
    for n in range(start + 1, end):
        entry = re.match(r'    "(aws_[a-z0-9_]+)"[:,]', IMPACT_SOURCE[n])
        if entry is None:
            continue
        comments = []
        above = n - 1
        while IMPACT_SOURCE[above].startswith("    #"):
            comments.append(IMPACT_SOURCE[above])
            above -= 1
        cited[entry[1]] = any(CITATION.search(line) for line in comments)
    return cited


@pytest.mark.parametrize("section,entries", [("IN_PLACE", IN_PLACE), ("FORCE_NEW", FORCE_NEW),
                                             ("CREATABLE", CREATABLE)])
def test_every_impact_entry_cites_the_pinned_provider_source(section, entries):
    cited = _cited_entries(section)
    assert set(cited) == set(entries)
    assert [name for name, ok in cited.items() if not ok] == []
