# SPDX-License-Identifier: Apache-2.0
"""EC2-IMDSD, EBS-SNAP, S3-ACCT (account/region singletons) and RDS-IAM: patches, no-ops, refusals, state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.base import NEW_FILE_HEADER
from nimbus.rules.ec2_account import EbsSnapshotBlockPublic, Ec2ImdsDefault
from nimbus.rules.rds import RdsIamAuth
from nimbus.rules.s3_account import S3AccountPublicAccessBlock

EVENTS = json.loads((FIXTURES / "ocsf" / "v04_account_fail.json").read_text())
PROVIDER_US = 'provider "aws" {\n  region = "us-east-1"\n}\n'
PROVIDER_EU = 'provider "aws" {\n  region = "eu-west-1"\n}\n'
RDS_ARN = "arn:aws:rds:us-east-1:123456789012:db:app-db"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(Ec2ImdsDefault(), EbsSnapshotBlockPublic(), S3AccountPublicAccessBlock(), RdsIamAuth())


def event(code, region=None, **fields):
    found = copy.deepcopy(next(e for e in EVENTS if e["metadata"]["event_code"] == code))
    if region is not None:
        found["resources"][0]["region"] = region
        found["resources"][0]["uid"] = found["resources"][0]["uid"].replace("us-east-1", region)
        found["cloud"]["region"] = region
    found.update(fields)
    return found


def run(root, *events, state=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state)


def make_root(workspace, files):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def block(rtype, label, body=""):
    return f'resource "{rtype}" "{label}" {{\n{body}}}\n'


def test_fixture_has_one_event_per_check():
    codes = [e["metadata"]["event_code"] for e in EVENTS]
    expected = sorted(Ec2ImdsDefault.check_ids | EbsSnapshotBlockPublic.check_ids
                      | S3AccountPublicAccessBlock.check_ids | RdsIamAuth.check_ids)
    assert sorted(codes) == expected
    assert all(e["status_code"] == "FAIL" for e in EVENTS)
    account = [e for e in EVENTS if e["metadata"]["event_code"] != "rds_instance_iam_authentication_enabled"]
    assert all(e["resources"][0]["name"] == "123456789012"
               and e["resources"][0]["uid"].endswith(":123456789012:account") for e in account)


# --- EC2-IMDSD and EBS-SNAP: region-gated singletons ----------------------------------------------

# code, rule id, type, new file, new HCL, reason, attribute, failing value, compliant value, notes keywords
SINGLETONS = {
    "imds": ("ec2_instance_account_imdsv2_enabled", "EC2-IMDSD", "aws_ec2_instance_metadata_defaults",
             "nimbus_ec2_imds_defaults.tf",
             'resource "aws_ec2_instance_metadata_defaults" "nimbus" {\n  http_tokens = "required"\n}\n',
             "IMDS_ACCOUNT_DEFAULT_NOT_REQUIRED", "http_tokens", '"optional"', '"required"',
             ("instances launched afterwards", "IMDSv1", "no-preference")),
    "snap": ("ec2_ebs_snapshot_account_block_public_access", "EBS-SNAP", "aws_ebs_snapshot_block_public_access",
             "nimbus_ebs_snapshot_block.tf",
             'resource "aws_ebs_snapshot_block_public_access" "nimbus" {\n  state = "block-all-sharing"\n}\n',
             "EBS_SNAPSHOT_PUBLIC_SHARING_ALLOWED", "state", '"unblocked"', '"block-all-sharing"',
             ("existing public snapshots become private", "block-new-sharing", "disables the block")),
}


def declared(case, body):
    return block(SINGLETONS[case][2], "main", body)


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_new_resource(workspace, case):
    code, rule_id, rtype, filename, hcl, reason, *_, keywords = SINGLETONS[case]
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), event(code))
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {filename: NEW_FILE_HEADER + hcl}
    assert report.bundle.files["nimbus.patch"].startswith(f"--- /dev/null\n+++ b/{filename}\n")
    result = only(report)
    assert result.rule_id == rule_id and result.reason_code == reason
    assert (result.target.terraform_address, result.target.source_file, result.target.match_basis) == (
        f"{rtype}.nimbus", filename, MatchBasis.SINGLETON)
    assert result.remediation.impact == Impact.ADDITIVE and result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [(f"{rtype}.nimbus", ["create"])]
    assert result.message.endswith("no cloud change was applied.")
    for keyword in keywords:
        assert any(keyword in note for note in result.remediation.notes)


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_convergence(workspace, case):
    code, _, _, filename, hcl, *_ = SINGLETONS[case]
    root = make_root(workspace, {"providers.tf": PROVIDER_US})
    first = run(root, event(code))
    (root / filename).write_text(first.bundle.new_files[filename])
    again = run(root, event(code))
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_duplicate_findings_share_one_file(workspace, case):
    code, _, _, filename, hcl, *_ = SINGLETONS[case]
    one, two = event(code), event(code)
    two["resources"][0]["uid"] += "-copy"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), one, two)
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert report.bundle.new_files == {filename: NEW_FILE_HEADER + hcl}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_other_region_is_refused_while_matching_region_is_proposed(workspace, case):
    code, *_ = SINGLETONS[case]
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), event(code), event(code, region="eu-west-1"))
    assert [(r.status, r.reason_code) for r in report.results][1] == (State.REFUSED, "REGION_UNRESOLVED")
    assert report.results[0].status == State.PROPOSED and report.exit_code == 2


@pytest.mark.parametrize("case", SINGLETONS)
@pytest.mark.parametrize("providers", [
    PROVIDER_EU,
    'provider "aws" {\n  alias  = "east"\n  region = "us-east-1"\n}\n',
    'provider "aws" {\n  region = var.region\n}\n',
    "",
], ids=["other-region", "aliased-only", "expression", "none"])
def test_singleton_region_unresolved(workspace, case, providers):
    report = run(make_root(workspace, {"providers.tf": providers, "main.tf": ""}), event(SINGLETONS[case][0]))
    assert only(report).status == State.REFUSED and only(report).reason_code == "REGION_UNRESOLVED"
    assert "manually" in only(report).message and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_resource_with_provider_meta_argument_is_ambiguous(workspace, case):
    body = '  provider = aws.other\n  ' + SINGLETONS[case][6] + " = " + SINGLETONS[case][7] + "\n"
    root = make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)})
    report = run(root, event(SINGLETONS[case][0]))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_two_declarations_are_ambiguous(workspace, case):
    rtype = SINGLETONS[case][2]
    text = block(rtype, "a") + "\n" + block(rtype, "b")
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": text}), event(SINGLETONS[case][0]))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_remote_module_may_own_setting(workspace, case):
    files = {"providers.tf": PROVIDER_US, "main.tf": 'module "base" {\n  source = "acme/baseline/aws"\n}\n'}
    report = run(make_root(workspace, files), event(SINGLETONS[case][0]))
    assert only(report).reason_code == "REMOTE_MODULE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_existing_value_is_replaced_in_place(workspace, case):
    code, rule_id, rtype, _, _, reason, attribute, failing, compliant, _ = SINGLETONS[case]
    body = f"  {attribute} = {failing}\n"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)}), event(code))
    assert report.bundle.new_files == {}
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,3 @@\n"
        f' resource "{rtype}" "main" {{\n'
        f"-  {attribute} = {failing}\n"
        f"+  {attribute} = {compliant}\n"
        " }\n"
    )
    result = only(report)
    assert result.rule_id == rule_id and result.reason_code == reason
    assert result.target.terraform_address == f"{rtype}.main" and result.target.match_basis == MatchBasis.SINGLETON
    assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [(f"{rtype}.main", ["update"])]


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_absent_attribute_is_inserted(workspace, case):
    code, _, rtype, *_ = SINGLETONS[case]
    attribute, compliant = SINGLETONS[case][6], SINGLETONS[case][8]
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, "")}), event(code))
    patch = report.bundle.files["nimbus.patch"]
    assert patch.startswith("--- a/main.tf\n+++ b/main.tf\n")
    assert patch.count("\n+  ") == 1 and f"+  {attribute} = {compliant}\n" in patch and "\n-" not in patch[20:]


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_compliant_is_no_change(workspace, case):
    body = f"  {SINGLETONS[case][6]} = {SINGLETONS[case][8]}\n"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)}),
                 event(SINGLETONS[case][0]))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_expression_is_refused(workspace, case):
    body = f"  {SINGLETONS[case][6]} = var.value\n"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)}),
                 event(SINGLETONS[case][0]))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_lifecycle_ignore_is_refused(workspace, case):
    attribute = SINGLETONS[case][6]
    body = f"  {attribute} = {SINGLETONS[case][7]}\n\n  lifecycle {{\n    ignore_changes = [{attribute}]\n  }}\n"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)}),
                 event(SINGLETONS[case][0]))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_count_is_refused(workspace, case):
    body = f"  count = 2\n  {SINGLETONS[case][6]} = {SINGLETONS[case][7]}\n"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared(case, body)}),
                 event(SINGLETONS[case][0]))
    assert only(report).status == State.REFUSED and only(report).reason_code == "MULTI_INSTANCE_RESOURCE"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", SINGLETONS)
def test_singleton_pass_finding_is_suppressed(workspace, case):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}),
                 event(SINGLETONS[case][0], status_code="PASS", status="Suppressed"))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == []


def test_snapshot_block_new_sharing_is_raised_to_block_all(workspace):
    """Prowler fails `block-new-sharing`, so only `block-all-sharing` is accepted as compliant."""
    body = '  state = "block-new-sharing"\n'
    root = make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared("snap", body)})
    patch = run(root, event(SINGLETONS["snap"][0])).bundle.files["nimbus.patch"]
    assert '-  state = "block-new-sharing"\n+  state = "block-all-sharing"\n' in patch


# --- S3-ACCT: account-wide, no region gate --------------------------------------------------------

S3_CODE = "s3_account_level_public_access_blocks"
S3_TYPE = "aws_s3_account_public_access_block"
S3_NEW = (
    'resource "aws_s3_account_public_access_block" "nimbus" {\n'
    "  block_public_acls       = true\n"
    "  block_public_policy     = true\n"
    "  ignore_public_acls      = true\n"
    "  restrict_public_buckets = true\n"
    "}\n"
)


def s3_root(workspace, body=None, extra=""):
    files = {"main.tf": ""} if body is None else {"main.tf": block(S3_TYPE, "main", body) + extra}
    return make_root(workspace, files)


def test_s3_new_resource_without_any_provider(workspace):
    report = run(s3_root(workspace), event(S3_CODE))
    assert report.bundle.new_files == {"nimbus_s3_account_pab.tf": NEW_FILE_HEADER + S3_NEW}
    result = only(report)
    assert result.rule_id == "S3-ACCT" and result.reason_code == "S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING"
    assert (result.target.terraform_address, result.target.source_file, result.target.match_basis) == (
        f"{S3_TYPE}.nimbus", "nimbus_s3_account_pab.tf", MatchBasis.SINGLETON)
    assert result.remediation.impact == Impact.ADDITIVE and result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert result.message.endswith("no cloud change was applied.")
    assert any("Account-wide" in n and "every bucket" in n for n in result.remediation.notes)
    assert any("removes the account-level block" in n for n in result.remediation.notes)
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [(f"{S3_TYPE}.nimbus", ["create"])]


def test_s3_two_regional_findings_dedupe_to_one_patch(workspace):
    report = run(s3_root(workspace), event(S3_CODE), event(S3_CODE, region="eu-west-1"))
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert report.bundle.new_files == {"nimbus_s3_account_pab.tf": NEW_FILE_HEADER + S3_NEW}
    assert report.bundle.files["nimbus.patch"].count("+++ b/") == 1


def test_s3_convergence(workspace):
    root = s3_root(workspace)
    first = run(root, event(S3_CODE))
    (root / "nimbus_s3_account_pab.tf").write_text(first.bundle.new_files["nimbus_s3_account_pab.tf"])
    again = run(root, event(S3_CODE))
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


def test_s3_both_flags_false_are_replaced(workspace):
    body = "  ignore_public_acls      = false\n  restrict_public_buckets = false\n"
    report = run(s3_root(workspace, body), event(S3_CODE))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,4 +1,4 @@\n"
        f' resource "{S3_TYPE}" "main" {{\n'
        "-  ignore_public_acls      = false\n"
        "-  restrict_public_buckets = false\n"
        "+  ignore_public_acls      = true\n"
        "+  restrict_public_buckets = true\n"
        " }\n"
    )
    result = only(report)
    assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
    assert result.target.terraform_address == f"{S3_TYPE}.main"
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [(f"{S3_TYPE}.main", ["update"])]


def test_s3_one_flag_already_true_yields_one_edit(workspace):
    body = "  ignore_public_acls = true\n  restrict_public_buckets = false\n  block_public_acls = false\n"
    patch = run(s3_root(workspace, body), event(S3_CODE)).bundle.files["nimbus.patch"]
    assert "-  restrict_public_buckets = false\n+  restrict_public_buckets = true\n" in patch
    assert patch.count("\n-  ") == 1 and patch.count("\n+  ") == 1  # block_public_acls is not evaluated: untouched


def test_s3_absent_flags_are_inserted(workspace):
    body = "  block_public_acls = true\n"
    patch = run(s3_root(workspace, body), event(S3_CODE)).bundle.files["nimbus.patch"]
    assert patch == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,6 @@\n"
        f' resource "{S3_TYPE}" "main" {{\n'
        "   block_public_acls = true\n"
        "+\n"
        "+  ignore_public_acls      = true\n"
        "+  restrict_public_buckets = true\n"
        " }\n"
    )


def test_s3_compliant_is_no_change(workspace):
    body = "  ignore_public_acls      = true\n  restrict_public_buckets = true\n"
    report = run(s3_root(workspace, body), event(S3_CODE))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("flag", ["ignore_public_acls", "restrict_public_buckets"])
def test_s3_expression_is_refused(workspace, flag):
    other = "restrict_public_buckets" if flag == "ignore_public_acls" else "ignore_public_acls"
    report = run(s3_root(workspace, f"  {flag} = var.flag\n  {other} = true\n"), event(S3_CODE))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("flag", ["ignore_public_acls", "restrict_public_buckets"])
def test_s3_lifecycle_ignore_is_refused(workspace, flag):
    body = f"  {flag} = false\n\n  lifecycle {{\n    ignore_changes = [{flag}]\n  }}\n"
    report = run(s3_root(workspace, body), event(S3_CODE))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_s3_count_is_refused(workspace):
    report = run(s3_root(workspace, "  count = 2\n  ignore_public_acls = false\n"), event(S3_CODE))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_s3_two_declarations_are_ambiguous(workspace):
    report = run(s3_root(workspace, "", block(S3_TYPE, "twin")), event(S3_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_s3_resource_with_provider_meta_argument_is_ambiguous(workspace):
    report = run(s3_root(workspace, "  provider = aws.other\n"), event(S3_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_s3_remote_module_may_own_block(workspace):
    root = make_root(workspace, {"main.tf": 'module "base" {\n  source = "acme/baseline/aws"\n}\n'})
    report = run(root, event(S3_CODE))
    assert only(report).reason_code == "REMOTE_MODULE" and report.bundle.files == {}


def test_s3_pass_finding_is_suppressed(workspace):
    report = run(s3_root(workspace), event(S3_CODE, status_code="PASS", status="Suppressed"))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


# --- RDS-IAM --------------------------------------------------------------------------------------

RDS_CODE = "rds_instance_iam_authentication_enabled"
RDS_INSERT = "+  iam_database_authentication_enabled = true\n"


def rds(body="", label="app", identifier='"app-db"'):
    return block("aws_db_instance", label, f"  identifier = {identifier}\n{body}")


def test_rds_iam_absent_attribute_is_inserted(workspace):
    report = run(make_root(workspace, {"main.tf": rds()}), event(RDS_CODE))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,5 @@\n"
        ' resource "aws_db_instance" "app" {\n'
        '   identifier = "app-db"\n'
        "+\n"
        f"{RDS_INSERT}"
        " }\n"
    )
    result = only(report)
    assert result.rule_id == "RDS-IAM" and result.reason_code == "RDS_IAM_AUTH_DISABLED"
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.LITERAL_NAME
    assert result.target.terraform_address == "aws_db_instance.app"
    assert result.remediation.impact == Impact.IN_PLACE
    assert result.remediation.disruption == Disruption.MAINTENANCE_WINDOW
    assert not result.remediation.remote_overwrite
    assert result.message.endswith("no cloud change was applied.")
    assert "IAM tokens are accepted in addition to passwords; existing password logins keep working." in \
        result.remediation.notes
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [("aws_db_instance.app", ["update"])]


def test_rds_iam_false_is_replaced(workspace):
    report = run(make_root(workspace, {"main.tf": rds("  iam_database_authentication_enabled = false\n")}),
                 event(RDS_CODE))
    assert ("-  iam_database_authentication_enabled = false\n"
            "+  iam_database_authentication_enabled = true\n") in report.bundle.files["nimbus.patch"]


def test_rds_iam_compliant_is_no_change(workspace):
    report = run(make_root(workspace, {"main.tf": rds("  iam_database_authentication_enabled = true\n")}),
                 event(RDS_CODE))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_rds_iam_expression_is_refused(workspace):
    report = run(make_root(workspace, {"main.tf": rds("  iam_database_authentication_enabled = var.iam\n")}),
                 event(RDS_CODE))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_rds_iam_lifecycle_ignore_is_refused(workspace):
    body = "\n  lifecycle {\n    ignore_changes = [iam_database_authentication_enabled]\n  }\n"
    report = run(make_root(workspace, {"main.tf": rds(body)}), event(RDS_CODE))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_rds_iam_count_is_refused(workspace):
    report = run(make_root(workspace, {"main.tf": rds("  count = 2\n")}), event(RDS_CODE))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_rds_iam_duplicate_identifier_is_ambiguous(workspace):
    report = run(make_root(workspace, {"main.tf": rds() + "\n" + rds(label="twin")}), event(RDS_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_rds_iam_pass_finding_is_suppressed(workspace):
    report = run(make_root(workspace, {"main.tf": rds()}), event(RDS_CODE, status_code="PASS", status="Suppressed"))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


def test_rds_iam_state_match_by_arn(workspace):
    state = json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": "aws_db_instance.app", "mode": "managed", "type": "aws_db_instance", "name": "app",
         "values": {"id": "db-OPAQUE", "arn": RDS_ARN}},
    ]}}}).encode()
    root = make_root(workspace, {"main.tf": rds(identifier="var.db_name")})
    report = run(root, event(RDS_CODE), state=state)
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID
    assert RDS_INSERT in report.bundle.files["nimbus.patch"]


AURORA_ROOT = (
    block("aws_rds_cluster", "main", '  cluster_identifier = "c"\n  engine = "aurora-postgresql"\n') + "\n"
    + block("aws_rds_cluster_instance", "one",
            '  identifier = "app-db"\n  cluster_identifier = aws_rds_cluster.main.id\n')
)


def test_rds_iam_aurora_member_resolves_to_its_cluster(workspace):
    report = run(make_root(workspace, {"main.tf": AURORA_ROOT}), event(RDS_CODE))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.terraform_address == "aws_rds_cluster.main"
    assert result.remediation.notes[-1].startswith("Aurora member aws_rds_cluster_instance.one resolves to")
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [("aws_rds_cluster.main", ["update"])]
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,6 +1,8 @@\n"
        ' resource "aws_rds_cluster" "main" {\n'
        '   cluster_identifier = "c"\n'
        '   engine = "aurora-postgresql"\n'
        "+\n"
        f"{RDS_INSERT}"
        " }\n"
        " \n"
        ' resource "aws_rds_cluster_instance" "one" {\n'
    )


def test_rds_iam_aurora_unresolvable_cluster_is_refused(workspace):
    member = block("aws_rds_cluster_instance", "one", '  identifier = "app-db"\n  cluster_identifier = var.cluster\n')
    report = run(make_root(workspace, {"main.tf": member}), event(RDS_CODE))
    assert only(report).reason_code == "UNRESOLVED_CLUSTER" and report.bundle.files == {}


def test_rds_iam_two_members_of_one_cluster_insert_once(workspace):
    second = block("aws_rds_cluster_instance", "two",
                   '  identifier = "app-db-2"\n  cluster_identifier = aws_rds_cluster.main.id\n')
    other = event(RDS_CODE)
    other["resources"][0]["name"] = "app-db-2"
    other["resources"][0]["uid"] = other["resources"][0]["uid"].replace("app-db", "app-db-2")
    other["finding_info"]["uid"] += "-2"
    report = run(make_root(workspace, {"main.tf": AURORA_ROOT + "\n" + second}), event(RDS_CODE), other)
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert {r.target.terraform_address for r in report.results} == {"aws_rds_cluster.main"}
    assert report.bundle.files["nimbus.patch"].count(RDS_INSERT) == 1


def test_rds_iam_aurora_cluster_already_compliant_is_no_change(workspace):
    root = AURORA_ROOT.replace('  engine = "aurora-postgresql"\n',
                               '  engine = "aurora-postgresql"\n  iam_database_authentication_enabled = true\n')
    report = run(make_root(workspace, {"main.tf": root}), event(RDS_CODE))
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}
