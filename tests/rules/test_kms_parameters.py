# SPDX-License-Identifier: Apache-2.0
"""v0.7 parameterized rules (CWL-KMS, CT-KMS, DDB-KMS) and the CWL-RET/SNS-ENC/S3-KMS/KIN-ENC extensions."""
import copy
import json
from datetime import date

import pytest

from conftest import FIXTURES
from nimbus.config import parse_policy
from nimbus.deliver import apply_patch
from nimbus.engine import analyze
from nimbus.impact import in_place_allowed
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.base import RuleContext
from nimbus.rules.cloudtrail import CloudTrailKms
from nimbus.rules.cloudwatch import CloudWatchLogKms, CloudWatchLogRetention
from nimbus.rules.dynamodb import DynamoDbKms
from nimbus.rules.kinesis import KinesisEncryption
from nimbus.rules.registry import RULES, SUPPORTED_CHECKS
from nimbus.rules.s3_kms import S3KmsEncryption
from nimbus.rules.sns import SnsEncryption

TEMPLATE = json.loads((FIXTURES / "ocsf" / "v06_sns_codebuild_fail.json").read_text())[0]
ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
OTHER_ARN = "arn:aws:kms:us-east-1:123456789012:key/ffffffff-12ab-34cd-56ef-1234567890ab"

CWL = "cloudwatch_log_group_kms_encryption_enabled"
CT = "cloudtrail_kms_encryption_enabled"
DDB = "dynamodb_tables_kms_cmk_encryption_enabled"
RET = "cloudwatch_log_group_retention_policy_specific_days_enabled"
SNS = "sns_topics_kms_encryption_at_rest_enabled"
S3 = "s3_bucket_kms_encryption"
KIN = "kinesis_stream_encrypted_at_rest"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(CloudWatchLogKms(), CloudTrailKms(), DynamoDbKms(), CloudWatchLogRetention(), SnsEncryption(),
              S3KmsEncryption(), KinesisEncryption())


def event(code, name):
    found = copy.deepcopy(TEMPLATE)
    found["metadata"]["event_code"] = code
    found["finding_info"]["analytic"]["uid"] = code
    found["resources"][0]["name"] = name
    return found


def policy(text):
    return parse_policy(text.encode(), today=date(2026, 1, 1))


KEYS = policy(f'[parameters.kms_key_arn]\ndefault = "{ARN}"\n')


def run(root, *events, policy=None, state=None):
    return analyze(json.dumps(list(events)).encode(), root, policy=policy, state=state)


def make_root(workspace, files):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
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


def module_state(module, address, rid, arn):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": module,
        "resources": [{"address": f"{module}.{address}", "mode": "managed", "type": kind, "name": name,
                       "values": {"id": rid, "arn": arn}}],
    }]}}}).encode()


def converge(root, report):
    """Apply the patch in memory and write the result back."""
    sources = {str(p.relative_to(root)): p.read_text() for p in root.rglob("*.tf")}
    for name, text in apply_patch(sources, report.bundle.files["nimbus.patch"]).items():
        (root / name).write_text(text)


def resource(kind, label, body):
    return f'resource "{kind}" "{label}" {{\n{body}}}\n'


GROUP_FAMILY = ("aws_cloudwatch_log_group", "app", "app", CWL, "CWL-KMS", "CLOUDWATCH_LOG_GROUP_UNENCRYPTED")
TRAIL_FAMILY = ("aws_cloudtrail", "main", "main", CT, "CT-KMS", "CLOUDTRAIL_UNENCRYPTED")
FAMILIES = pytest.mark.parametrize("kind,label,name,code,rule,reason", [GROUP_FAMILY, TRAIL_FAMILY])


def body_of(name, extra=""):
    return f'  name = "{name}"\n{extra}'


def test_catalog_counts_and_allowlist():
    assert len(RULES) == 55 and len(SUPPORTED_CHECKS) == 67
    assert in_place_allowed("aws_cloudwatch_log_group", ("kms_key_id",))
    assert in_place_allowed("aws_cloudtrail", ("kms_key_id",))
    assert in_place_allowed("aws_dynamodb_table", ("server_side_encryption", "enabled"))
    assert in_place_allowed("aws_dynamodb_table", ("server_side_encryption", "kms_key_arn"))


# --- CWL-KMS and CT-KMS ---------------------------------------------------------------------------------

def test_cwl_proposed_exact_patch_and_notes(workspace):
    root = make_root(workspace, {"main.tf": resource("aws_cloudwatch_log_group", "app", body_of("app"))})
    report = run(root, event(CWL, "app"), policy=KEYS)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,5 @@\n"
        ' resource "aws_cloudwatch_log_group" "app" {\n'
        '   name = "app"\n'
        "+\n"
        f'+  kms_key_id = "{ARN}"\n'
        " }\n"
    )
    result = only(report)
    assert (result.status, result.rule_id, result.reason_code) == (
        State.PROPOSED, "CWL-KMS", "CLOUDWATCH_LOG_GROUP_UNENCRYPTED")
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    remediation = result.remediation
    assert remediation.impact == Impact.IN_PLACE and remediation.disruption == Disruption.CLIENT_IMPACT
    notes = " ".join(remediation.notes)
    for text in ("logs.<region>.amazonaws.com", "kms:EncryptionContext:aws:logs:arn", "5 minutes",
                 "newly ingested", "unreadable"):
        assert text in notes


def test_ct_proposed_exact_patch_and_notes(workspace):
    root = make_root(workspace, {"main.tf": resource("aws_cloudtrail", "main", body_of("main"))})
    report = run(root, event(CT, "main"), policy=KEYS)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,5 @@\n"
        ' resource "aws_cloudtrail" "main" {\n'
        '   name = "main"\n'
        "+\n"
        f'+  kms_key_id = "{ARN}"\n'
        " }\n"
    )
    result = only(report)
    assert (result.status, result.rule_id, result.reason_code) == (State.PROPOSED, "CT-KMS", "CLOUDTRAIL_UNENCRYPTED")
    remediation = result.remediation
    assert remediation.impact == Impact.IN_PLACE and remediation.disruption == Disruption.CLIENT_IMPACT
    notes = " ".join(remediation.notes)
    for text in ("cloudtrail.amazonaws.com", "kms:GenerateDataKey*", "kms:DescribeKey", "kms:Decrypt",
                 "stops log delivery"):
        assert text in notes


@FAMILIES
def test_parameter_required_without_key(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name))})
    for given in (None, policy("[parameters]\nlog_retention_days = 365\n")):
        report = run(root, event(code, name), policy=given)
        result = only(report)
        assert (result.status, result.reason_code, result.rule_id) == (State.REFUSED, "PARAMETER_REQUIRED", rule)
        assert report.bundle.files == {}


@FAMILIES
def test_rule_specific_key_overrides_default(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name))})
    chosen = policy(f'[parameters.kms_key_arn]\ndefault = "{ARN}"\n"{rule}" = "{OTHER_ARN}"\n')
    patch = run(root, event(code, name), policy=chosen).bundle.files["nimbus.patch"]
    assert f'kms_key_id = "{OTHER_ARN}"' in patch and ARN not in patch


@FAMILIES
def test_rule_key_without_default_is_enough(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name))})
    only_rule = policy(f'[parameters.kms_key_arn]\n"{rule}" = "{ARN}"\n')
    assert only(run(root, event(code, name), policy=only_rule)).status == State.PROPOSED


@FAMILIES
@pytest.mark.parametrize("given", [None, KEYS])
def test_already_compliant_with_or_without_parameter(workspace, kind, label, name, code, rule, reason, given):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name, f'  kms_key_id = "{OTHER_ARN}"\n'))})
    report = run(root, event(code, name), policy=given)
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@FAMILIES
def test_empty_key_is_replaced(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name, '  kms_key_id = ""\n'))})
    patch = run(root, event(code, name), policy=KEYS).bundle.files["nimbus.patch"]
    assert f'-  kms_key_id = ""\n+  kms_key_id = "{ARN}"\n' in patch


@FAMILIES
def test_non_literal_key_refused(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name, "  kms_key_id = var.key\n"))})
    for given in (None, KEYS):
        report = run(root, event(code, name), policy=given)
        assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@FAMILIES
def test_ignore_changes_refused(workspace, kind, label, name, code, rule, reason):
    extra = "\n  lifecycle {\n    ignore_changes = [kms_key_id]\n  }\n"
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name, extra))})
    report = run(root, event(code, name), policy=KEYS)
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@FAMILIES
def test_count_refused(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name, "  count = 2\n"))})
    report = run(root, event(code, name), policy=KEYS)
    assert only(report).status == State.REFUSED and report.bundle.files == {}


@FAMILIES
def test_state_match_by_arn(workspace, kind, label, name, code, rule, reason):
    arn = f"arn:aws:logs:us-east-1:123456789012:thing:{name}"
    root = make_root(workspace, {"main.tf": resource(kind, label, '  name_prefix = "x-"\n')})
    found = event(code, name)
    found["resources"][0]["uid"] = arn
    report = run(root, found, policy=KEYS, state=state_of(f"{kind}.{label}", arn, arn))
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID


@FAMILIES
def test_no_matching_resource(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of("other"))})
    report = run(root, event(code, name), policy=KEYS)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


@FAMILIES
def test_module_called_once_is_patched_in_the_module_file(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {
        "main.tf": 'module "m" {\n  source = "./modules/x"\n}\n',
        "modules/x/main.tf": resource(kind, label, body_of(name)),
    })
    report = run(root, event(code, name), policy=KEYS)
    assert only(report).status == State.PROPOSED
    assert only(report).target.terraform_address == f"module.m.{kind}.{label}"
    assert "+++ b/modules/x/main.tf" in report.bundle.files["nimbus.patch"]


@FAMILIES
def test_module_called_twice_gets_a_guide_not_a_patch(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {
        "main.tf": ('module "a" {\n  source = "./modules/x"\n}\n\n'
                    'module "b" {\n  source = "./modules/x"\n}\n'),
        "modules/x/main.tf": resource(kind, label, body_of(name)),
    })
    arn = f"arn:aws:x:us-east-1:123456789012:thing/{name}"
    found = event(code, name)
    found["resources"][0]["uid"] = arn
    report = run(root, found, policy=KEYS, state=module_state("module.a", f"{kind}.{label}", arn, arn))
    result = only(report)
    assert (result.status, result.reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert result.remediation.impact == Impact.MIGRATION and "nimbus.patch" not in report.bundle.files


@FAMILIES
def test_convergence(workspace, kind, label, name, code, rule, reason):
    root = make_root(workspace, {"main.tf": resource(kind, label, body_of(name))})
    first = run(root, event(code, name), policy=KEYS)
    assert only(first).status == State.PROPOSED
    converge(root, first)
    again = run(root, event(code, name), policy=KEYS)
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"


# --- DDB-KMS ----------------------------------------------------------------------------------------------

def table(extra=""):
    return resource("aws_dynamodb_table", "orders", body_of("orders", extra))


def test_ddb_missing_block_is_created_with_both_attributes(workspace):
    report = run(make_root(workspace, {"main.tf": table()}), event(DDB, "orders"), policy=KEYS)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,8 @@\n"
        ' resource "aws_dynamodb_table" "orders" {\n'
        '   name = "orders"\n'
        "+\n"
        "+  server_side_encryption {\n"
        "+    enabled     = true\n"
        f'+    kms_key_arn = "{ARN}"\n'
        "+  }\n"
        " }\n"
    )
    result = only(report)
    assert (result.status, result.rule_id, result.reason_code) == (
        State.PROPOSED, "DDB-KMS", "DYNAMODB_TABLE_NOT_CMK_ENCRYPTED")
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    remediation = result.remediation
    assert remediation.impact == Impact.IN_PLACE and remediation.disruption == Disruption.CLIENT_IMPACT
    notes = " ".join(remediation.notes)
    for text in ("kms:CreateGrant", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey",
                 "previous key enabled", "any KMS key, including the AWS-managed key"):
        assert text in notes


def test_ddb_existing_block_without_key_gets_only_the_key(workspace):
    extra = "\n  server_side_encryption {\n    enabled = true\n  }\n"
    report = run(make_root(workspace, {"main.tf": table(extra)}), event(DDB, "orders"), policy=KEYS)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -3,5 +3,7 @@\n"
        " \n"
        "   server_side_encryption {\n"
        "     enabled = true\n"
        "+\n"
        f'+    kms_key_arn = "{ARN}"\n'
        "   }\n"
        " }\n"
    )


def test_ddb_disabled_block_is_enabled_and_keyed(workspace):
    extra = "\n  server_side_encryption {\n    enabled = false\n  }\n"
    patch = run(make_root(workspace, {"main.tf": table(extra)}), event(DDB, "orders"),
                policy=KEYS).bundle.files["nimbus.patch"]
    assert "-    enabled = false\n+    enabled = true\n" in patch and f'kms_key_arn = "{ARN}"' in patch


def test_ddb_enabled_with_key_is_no_change_with_or_without_parameter(workspace):
    extra = f'\n  server_side_encryption {{\n    enabled     = true\n    kms_key_arn = "{OTHER_ARN}"\n  }}\n'
    root = make_root(workspace, {"main.tf": table(extra)})
    for given in (None, KEYS):
        report = run(root, event(DDB, "orders"), policy=given)
        assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
        assert report.bundle.files == {}


def test_ddb_parameter_required(workspace):
    report = run(make_root(workspace, {"main.tf": table()}), event(DDB, "orders"))
    assert only(report).reason_code == "PARAMETER_REQUIRED" and report.bundle.files == {}


@pytest.mark.parametrize("extra", [
    "\n  replica {\n    region_name = \"us-west-2\"\n  }\n",
    "\n  dynamic \"replica\" {\n    for_each = var.regions\n    content {\n      region_name = replica.value\n    }\n  }\n",
])
def test_ddb_replica_refused(workspace, extra):
    report = run(make_root(workspace, {"main.tf": table(extra)}), event(DDB, "orders"), policy=KEYS)
    result = only(report)
    assert result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and "replica" in result.message
    assert report.bundle.files == {}


def test_ddb_non_literal_key_refused(workspace):
    extra = "\n  server_side_encryption {\n    enabled     = true\n    kms_key_arn = var.key\n  }\n"
    report = run(make_root(workspace, {"main.tf": table(extra)}), event(DDB, "orders"), policy=KEYS)
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_ddb_ignore_changes_refused(workspace):
    extra = "\n  lifecycle {\n    ignore_changes = [server_side_encryption]\n  }\n"
    report = run(make_root(workspace, {"main.tf": table(extra)}), event(DDB, "orders"), policy=KEYS)
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_ddb_count_refused(workspace):
    report = run(make_root(workspace, {"main.tf": table("  count = 2\n")}), event(DDB, "orders"), policy=KEYS)
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_ddb_state_match(workspace):
    arn = "arn:aws:dynamodb:us-east-1:123456789012:table/orders"
    root = make_root(workspace, {"main.tf": resource("aws_dynamodb_table", "orders", '  name_prefix = "o-"\n')})
    found = event(DDB, "orders")
    found["resources"][0]["uid"] = arn
    report = run(root, found, policy=KEYS, state=state_of("aws_dynamodb_table.orders", "orders", arn))
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID


def test_ddb_module_once_and_twice(workspace):
    once = make_root(workspace, {"main.tf": 'module "m" {\n  source = "./modules/x"\n}\n',
                                 "modules/x/main.tf": table()})
    report = run(once, event(DDB, "orders"), policy=KEYS)
    assert only(report).status == State.PROPOSED and "+++ b/modules/x/main.tf" in report.bundle.files["nimbus.patch"]
    twice = workspace / "twice"
    twice.mkdir()
    (twice / "modules" / "x").mkdir(parents=True)
    (twice / "main.tf").write_text('module "a" {\n  source = "./modules/x"\n}\n\nmodule "b" {\n  source = "./modules/x"\n}\n')
    (twice / "modules" / "x" / "main.tf").write_text(table())
    arn = "arn:aws:dynamodb:us-east-1:123456789012:table/orders"
    found = event(DDB, "orders")
    found["resources"][0]["uid"] = arn
    report = run(twice, found, policy=KEYS, state=module_state("module.a", "aws_dynamodb_table.orders", "orders", arn))
    assert only(report).reason_code == "SHARED_MODULE" and "nimbus.patch" not in report.bundle.files


@pytest.mark.parametrize("extra", ["", "\n  server_side_encryption {\n    enabled = true\n  }\n",
                                   "\n  server_side_encryption {\n    enabled = false\n  }\n"])
def test_ddb_convergence(workspace, extra):
    root = make_root(workspace, {"main.tf": table(extra)})
    first = run(root, event(DDB, "orders"), policy=KEYS)
    assert only(first).status == State.PROPOSED
    converge(root, first)
    again = run(root, event(DDB, "orders"), policy=KEYS)
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"


# --- CWL-RET extension ------------------------------------------------------------------------------------

def group(days):
    return resource("aws_cloudwatch_log_group", "app", body_of("app", f"  retention_in_days = {days}\n"))


def test_cwl_ret_without_parameter_is_unchanged(workspace):
    report = run(make_root(workspace, {"main.tf": group(7)}), event(RET, "app"))
    assert "+  retention_in_days = 365\n" in report.bundle.files["nimbus.patch"]
    assert any("default threshold of 365 days" in n for n in only(report).remediation.notes)
    assert only(run(make_root(workspace, {"main.tf": group(365)}), event(RET, "app"))).status == State.NO_CHANGE


def test_cwl_ret_with_parameter_raises_the_threshold(workspace):
    given = policy("[parameters]\nlog_retention_days = 731\n")
    report = run(make_root(workspace, {"main.tf": group(365)}), event(RET, "app"), policy=given)
    assert only(report).status == State.PROPOSED
    assert "-  retention_in_days = 365\n+  retention_in_days = 731\n" in report.bundle.files["nimbus.patch"]
    assert any("configured threshold of 731 days" in n for n in only(report).remediation.notes)
    done = run(make_root(workspace, {"main.tf": group(1827)}), event(RET, "app"), policy=given)
    assert only(done).status == State.NO_CHANGE and done.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_cwl_ret_parameter_never_shortens(workspace):
    given = policy("[parameters]\nlog_retention_days = 365\n")
    report = run(make_root(workspace, {"main.tf": group(731)}), event(RET, "app"), policy=given)
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}


def test_cwl_ret_parameter_keeps_drift_refusal(workspace):
    given = policy("[parameters]\nlog_retention_days = 731\n")
    report = run(make_root(workspace, {"main.tf": resource("aws_cloudwatch_log_group", "app", body_of("app"))}),
                 event(RET, "app"), policy=given)
    assert only(report).reason_code == "DRIFT_DETECTED"


# --- SNS-ENC extension ------------------------------------------------------------------------------------

def topic(extra=""):
    return resource("aws_sns_topic", "alerts", body_of("alerts-topic", extra))


def test_sns_without_parameter_writes_the_aws_managed_key(workspace):
    for given in (None, policy("[parameters]\nlog_retention_days = 365\n")):
        report = run(make_root(workspace, {"main.tf": topic()}), event(SNS, "alerts-topic"), policy=given)
        assert 'kms_master_key_id = "alias/aws/sns"' in report.bundle.files["nimbus.patch"]


def test_sns_with_parameter_writes_the_key(workspace):
    report = run(make_root(workspace, {"main.tf": topic()}), event(SNS, "alerts-topic"), policy=KEYS)
    patch = report.bundle.files["nimbus.patch"]
    assert f'kms_master_key_id = "{ARN}"' in patch and "alias/aws/sns" not in patch
    result = only(report)
    assert result.reason_code == "SNS_TOPIC_UNENCRYPTED" and result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert not any("alias/aws/sns" in n for n in result.remediation.notes)


def test_sns_rule_specific_parameter_and_existing_key(workspace):
    given = policy(f'[parameters.kms_key_arn]\n"SNS-ENC" = "{OTHER_ARN}"\n')
    report = run(make_root(workspace, {"main.tf": topic()}), event(SNS, "alerts-topic"), policy=given)
    assert f'"{OTHER_ARN}"' in report.bundle.files["nimbus.patch"]
    kept = run(make_root(workspace, {"main.tf": topic('  kms_master_key_id = "alias/mine"\n')}),
               event(SNS, "alerts-topic"), policy=KEYS)
    assert only(kept).status == State.NO_CHANGE


# --- S3-KMS extension -------------------------------------------------------------------------------------

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
SSE = ('resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n  bucket = aws_s3_bucket.b.id\n\n'
       '  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = "AES256"\n    }\n  }\n}\n')


def test_s3_new_resource_without_and_with_parameter(workspace):
    root = make_root(workspace, {"main.tf": BUCKET})
    plain = run(root, event(S3, "b")).bundle.files["nimbus_s3_encryption.tf"]
    assert "kms_master_key_id" not in plain and '      sse_algorithm = "aws:kms"\n' in plain
    keyed = run(root, event(S3, "b"), policy=KEYS).bundle.files["nimbus_s3_encryption.tf"]
    assert ('      sse_algorithm     = "aws:kms"\n'
            f'      kms_master_key_id = "{ARN}"\n') in keyed


def test_s3_in_place_without_and_with_parameter(workspace):
    root = make_root(workspace, {"main.tf": BUCKET + "\n" + SSE})
    plain = run(root, event(S3, "b")).bundle.files["nimbus.patch"]
    assert "kms_master_key_id" not in plain
    assert '-      sse_algorithm = "AES256"\n+      sse_algorithm = "aws:kms"\n' in plain
    keyed = run(root, event(S3, "b"), policy=KEYS)
    patch = keyed.bundle.files["nimbus.patch"]
    assert '+      sse_algorithm = "aws:kms"\n' in patch and f'kms_master_key_id = "{ARN}"' in patch
    converge(root, keyed)
    assert only(run(root, event(S3, "b"), policy=KEYS)).status == State.NO_CHANGE


def test_s3_migration_guide_snippet_carries_the_key(workspace):
    inline = ('resource "aws_s3_bucket" "b" {\n  bucket = "b"\n\n  server_side_encryption_configuration {\n'
              '    rule {\n      apply_server_side_encryption_by_default {\n        sse_algorithm = "AES256"\n'
              '      }\n    }\n  }\n}\n')
    root = make_root(workspace, {"main.tf": inline})
    plain = run(root, event(S3, "b"))
    keyed = run(root, event(S3, "b"), policy=KEYS)
    assert only(plain).reason_code == only(keyed).reason_code == "S3_LEGACY_INLINE_ENCRYPTION"
    assert all(ARN not in text for text in plain.bundle.files.values())
    assert any(f'kms_master_key_id = "{ARN}"' in text for text in keyed.bundle.files.values())


# --- KIN-ENC extension ------------------------------------------------------------------------------------

def stream(extra=""):
    return resource("aws_kinesis_stream", "s", body_of("s", extra))


def test_kinesis_without_and_with_parameter(workspace):
    root = make_root(workspace, {"main.tf": stream("  shard_count = 1\n")})
    plain = run(root, event(KIN, "s")).bundle.files["nimbus.patch"]
    assert 'kms_key_id' in plain and 'alias/aws/kinesis' in plain
    report = run(root, event(KIN, "s"), policy=KEYS)
    patch = report.bundle.files["nimbus.patch"]
    assert f'+  kms_key_id      = "{ARN}"\n' in patch
    assert "alias/aws/kinesis" not in patch
    assert not any("AWS-managed key" in n for n in only(report).remediation.notes)


def test_kinesis_declared_key_is_never_replaced(workspace):
    root = make_root(workspace, {"main.tf": stream(f'  kms_key_id = "{OTHER_ARN}"\n')})
    patch = run(root, event(KIN, "s"), policy=KEYS).bundle.files["nimbus.patch"]
    assert ARN not in patch and 'encryption_type = "KMS"' in patch


def test_rule_context_helpers():
    ctx = RuleContext(None, None, {"kms_key_arn": {"default": ARN, "SNS-ENC": OTHER_ARN}})
    assert ctx.kms_key_arn("CWL-KMS") == ARN and ctx.kms_key_arn("SNS-ENC") == OTHER_ARN
    assert RuleContext(None).optional_kms_key_arn("SNS-ENC") is None
