# SPDX-License-Identifier: Apache-2.0
"""IAM-PWD (merged account password policy) and EBS-DEF (region singleton) rules."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.impact import in_place_allowed
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.base import NEW_FILE_HEADER
from nimbus.rules.ebs_default import EbsDefaultEncryption
from nimbus.rules.iam_password import SETTINGS, IamPasswordPolicy

IAM_EVENTS = json.loads((FIXTURES / "ocsf/iam_password_policy_fail.json").read_text())
EBS_EVENT = json.loads((FIXTURES / "ocsf/ebs_default_encryption_fail.json").read_text())
PROVIDER_US = 'provider "aws" {\n  region = "us-east-1"\n}\n'
PROVIDER_MUMBAI = 'provider "aws" {\n  region = "ap-south-1"\n}\n'

IAM_NEW = (
    'resource "aws_iam_account_password_policy" "nimbus" {\n'
    "  minimum_password_length        = 14\n"
    "  require_lowercase_characters   = true\n"
    "  require_uppercase_characters   = true\n"
    "  require_numbers                = true\n"
    "  require_symbols                = true\n"
    "  password_reuse_prevention      = 24\n"
    "  max_password_age               = 90\n"
    "  allow_users_to_change_password = true\n"
    "}\n"
)
EBS_NEW = 'resource "aws_ebs_encryption_by_default" "nimbus" {\n  enabled = true\n}\n'


@pytest.fixture
def rules(use_rules):
    use_rules(IamPasswordPolicy(), EbsDefaultEncryption())


def make_root(workspace, files):
    root = workspace / "root"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def run(root, events):
    return analyze(json.dumps(events).encode(), root)


def iam(*checks):
    wanted = set(checks) or set(SETTINGS)
    return [copy.deepcopy(e) for e in IAM_EVENTS if e["metadata"]["event_code"] in wanted]


def ebs(region="ap-south-1", status="FAIL", uid=None):
    event = copy.deepcopy(EBS_EVENT)
    event["status_code"] = status
    event["resources"][0]["region"] = event["cloud"]["region"] = region
    if uid:
        event["finding_info"]["uid"] = uid
    return event


def policy(body, label="existing"):
    return f'resource "aws_iam_account_password_policy" "{label}" {{\n{body}}}\n'


def test_fixtures_cover_every_check_once():
    assert sorted(e["metadata"]["event_code"] for e in IAM_EVENTS) == sorted(IamPasswordPolicy.check_ids)
    assert all(in_place_allowed("aws_iam_account_password_policy", (s.attribute,)) for s in SETTINGS.values())
    assert in_place_allowed("aws_ebs_encryption_by_default", ("enabled",))


# IAM-PWD ---------------------------------------------------------------------------------------

def test_iam_all_fail_merge_into_one_new_policy(workspace, rules):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), iam())
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {"nimbus_iam_password_policy.tf": NEW_FILE_HEADER + IAM_NEW}
    assert report.summary.proposed == 7 and report.summary.refused == 0
    assert len(report.results) == 7
    targets = {r.target for r in report.results}
    assert len(targets) == 1
    target = targets.pop()
    assert (target.terraform_address, target.source_file, target.match_basis) == (
        "aws_iam_account_password_policy.nimbus", "nimbus_iam_password_policy.tf", MatchBasis.SINGLETON)
    for result in report.results:
        assert result.rule_id == "IAM-PWD" and result.status == State.PROPOSED
        assert result.reason_code == "PASSWORD_POLICY_MISSING"
        remediation = result.remediation
        assert remediation.impact == Impact.ADDITIVE and remediation.remote_overwrite
        assert remediation.disruption == Disruption.CLIENT_IMPACT
        assert [(p.address, p.actions) for p in remediation.expected_plan] == [
            ("aws_iam_account_password_policy.nimbus", ["create"])]
        assert any('id = "iam-account-password-policy"' in n for n in remediation.notes)
        assert any("UpdateAccountPasswordPolicy" in n for n in remediation.notes)
    patch = report.bundle.files["nimbus.patch"]
    assert patch.startswith("--- /dev/null\n+++ b/nimbus_iam_password_policy.tf\n")


def test_iam_partial_fail_patches_only_failing_attributes_without_weakening(workspace, rules):
    iam_tf = policy(
        "  minimum_password_length      = 20\n"
        "  require_lowercase_characters = false\n"
        "  max_password_age             = 180\n"
    )
    root = make_root(workspace, {"iam.tf": iam_tf, "providers.tf": PROVIDER_US})
    report = run(root, iam("iam_password_policy_minimum_length_14", "iam_password_policy_lowercase",
                           "iam_password_policy_expires_passwords_within_90_days_or_less"))
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {}
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/iam.tf\n"
        "+++ b/iam.tf\n"
        "@@ -1,5 +1,5 @@\n"
        ' resource "aws_iam_account_password_policy" "existing" {\n'
        "   minimum_password_length      = 20\n"
        "-  require_lowercase_characters = false\n"
        "-  max_password_age             = 180\n"
        "+  require_lowercase_characters = true\n"
        "+  max_password_age             = 90\n"
        " }\n"
    )
    assert len(report.results) == 3
    for result in report.results:
        assert result.status == State.PROPOSED and result.reason_code == "PASSWORD_POLICY_WEAK"
        assert result.target.terraform_address == "aws_iam_account_password_policy.existing"
        assert result.target.source_file == "iam.tf" and result.target.match_basis == MatchBasis.SINGLETON
        assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
        assert result.remediation.disruption == Disruption.CLIENT_IMPACT
        assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [
            ("aws_iam_account_password_policy.existing", ["update"])]
        assert any("`minimum_password_length`" in n for n in result.remediation.notes)


def test_iam_missing_attribute_is_inserted(workspace, rules):
    root = make_root(workspace, {"iam.tf": policy("  minimum_password_length = 14\n")})
    report = run(root, iam("iam_password_policy_symbol", "iam_password_policy_reuse_24"))
    assert report.status == State.PROPOSED
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/iam.tf\n"
        "+++ b/iam.tf\n"
        "@@ -1,3 +1,6 @@\n"
        ' resource "aws_iam_account_password_policy" "existing" {\n'
        "   minimum_password_length = 14\n"
        "+\n"
        "+  require_symbols           = true\n"
        "+  password_reuse_prevention = 24\n"
        " }\n"
    )
    assert all(r.remediation.disruption == Disruption.NONE for r in report.results)


@pytest.mark.parametrize("body", [
    ("  minimum_password_length        = 16\n  require_lowercase_characters   = true\n"
     "  require_uppercase_characters   = true\n  require_numbers                = true\n"
     "  require_symbols                = true\n  password_reuse_prevention      = 24\n"
     "  max_password_age               = 60\n"),
    ('  minimum_password_length        = "20"\n  require_lowercase_characters   = "true"\n'
     "  require_uppercase_characters   = true\n  require_numbers                = true\n"
     "  require_symbols                = true\n  password_reuse_prevention      = 24.0\n"
     "  max_password_age               = 90\n"),
])
def test_iam_already_compliant_is_no_change(workspace, rules, body):
    report = run(make_root(workspace, {"iam.tf": policy(body)}), iam())
    assert report.status == State.NO_CHANGE and report.exit_code == 0
    assert report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert {r.reason_code for r in report.results} == {"CONFIG_ALREADY_COMPLIANT"}
    assert report.results[0].target.terraform_address == "aws_iam_account_password_policy.existing"
    assert report.bundle.files == {} and report.artifacts == []


@pytest.mark.parametrize("age", ["0", "365"])
def test_iam_non_compliant_age_is_replaced(workspace, rules, age):
    root = make_root(workspace, {"iam.tf": policy(f"  max_password_age = {age}\n")})
    report = run(root, iam("iam_password_policy_expires_passwords_within_90_days_or_less"))
    assert report.status == State.PROPOSED
    assert f"-  max_password_age = {age}\n+  max_password_age = 90\n" in report.bundle.files["nimbus.patch"]


def test_iam_two_policies_refuse_every_finding(workspace, rules):
    root = make_root(workspace, {"iam.tf": policy("  require_numbers = true\n", "a")
                                 + "\n" + policy("  require_symbols = true\n", "b")})
    report = run(root, iam())
    assert report.status == State.REFUSED and report.reason_code == "AMBIGUOUS_RESOURCE"
    assert report.exit_code == 2 and report.summary.refused == 7
    assert report.bundle.files == {}


def test_iam_mixed_accounts_refuse_every_finding(workspace, rules):
    events = iam("iam_password_policy_number", "iam_password_policy_symbol")
    other = events[1]
    other["cloud"]["account"]["uid"] = other["resources"][0]["name"] = "210987654321"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), events)
    assert report.status == State.REFUSED and report.reason_code == "MULTIPLE_ACCOUNTS"
    assert [r.status for r in report.results] == [State.REFUSED, State.REFUSED]
    assert report.bundle.files == {}


@pytest.mark.parametrize("body,code", [
    ("  minimum_password_length = var.min_length\n", "NON_LITERAL_ATTRIBUTE"),
    ('  minimum_password_length = "long"\n', "UNSUPPORTED_TERRAFORM_STRUCTURE"),
    ("  count = 1\n  minimum_password_length = 8\n", "MULTI_INSTANCE_RESOURCE"),
    ("  minimum_password_length = 8\n\n  lifecycle {\n    ignore_changes = [minimum_password_length]\n  }\n",
     "IGNORED_BY_LIFECYCLE"),
])
def test_iam_existing_policy_refusals(workspace, rules, body, code):
    report = run(make_root(workspace, {"iam.tf": policy(body)}), iam("iam_password_policy_minimum_length_14"))
    assert report.status == State.REFUSED and report.reason_code == code
    assert report.bundle.files == {}


def test_iam_remote_module_may_own_policy(workspace, rules):
    root = make_root(workspace, {"main.tf": 'module "baseline" {\n  source = "acme/baseline/aws"\n}\n'})
    report = run(root, iam())
    assert report.status == State.REFUSED and report.reason_code == "REMOTE_MODULE"


def test_iam_pass_and_suppressed_are_no_change(workspace, rules):
    events = iam("iam_password_policy_number", "iam_password_policy_symbol")
    events[0]["status_code"] = "PASS"
    events[1]["status"] = "Suppressed"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), events)
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == [] and report.bundle is None


# EBS-DEF ---------------------------------------------------------------------------------------

def test_ebs_new_resource(workspace, rules):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_MUMBAI}), [ebs()])
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {"nimbus_ebs_default_encryption.tf": NEW_FILE_HEADER + EBS_NEW}
    (result,) = report.results
    assert result.rule_id == "EBS-DEF" and result.reason_code == "EBS_DEFAULT_ENCRYPTION_MISSING"
    assert (result.target.terraform_address, result.target.source_file, result.target.match_basis) == (
        "aws_ebs_encryption_by_default.nimbus", "nimbus_ebs_default_encryption.tf", MatchBasis.SINGLETON)
    assert result.remediation.impact == Impact.ADDITIVE and result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.NONE
    assert any("EBS-ENC" in n for n in result.remediation.notes)
    assert any("disables" in n for n in result.remediation.notes)
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [
        ("aws_ebs_encryption_by_default.nimbus", ["create"])]


def test_ebs_duplicate_findings_share_one_file(workspace, rules):
    events = [ebs(uid="one"), ebs(uid="two")]
    report = run(make_root(workspace, {"providers.tf": PROVIDER_MUMBAI}), events)
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert report.bundle.new_files == {"nimbus_ebs_default_encryption.tf": NEW_FILE_HEADER + EBS_NEW}


def test_ebs_other_region_refused_while_matching_region_proposed(workspace, rules):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_MUMBAI}), [ebs(), ebs("eu-west-1")])
    assert [(r.status, r.reason_code) for r in report.results] == [
        (State.PROPOSED, "EBS_DEFAULT_ENCRYPTION_MISSING"), (State.REFUSED, "REGION_UNRESOLVED")]
    assert report.exit_code == 2 and "nimbus_ebs_default_encryption.tf" in report.bundle.new_files


@pytest.mark.parametrize("providers", [
    'provider "aws" {\n  region = "eu-west-1"\n}\n',
    'provider "aws" {\n  alias  = "mumbai"\n  region = "ap-south-1"\n}\n',
    'provider "aws" {\n  region = var.region\n}\n',
    'provider "aws" {\n  profile = "demo"\n}\n',
    'terraform {\n  required_version = ">= 1.5"\n}\n',
])
def test_ebs_region_unresolved(workspace, rules, providers):
    report = run(make_root(workspace, {"providers.tf": providers}), [ebs()])
    assert report.status == State.REFUSED and report.reason_code == "REGION_UNRESOLVED"
    assert report.exit_code == 2 and report.bundle.files == {}
    assert "manually" in report.results[0].message


def test_ebs_region_only_from_module_provider_is_unresolved(workspace, rules):
    root = make_root(workspace, {"main.tf": 'module "net" {\n  source = "./net"\n}\n'})
    (root / "net").mkdir()
    (root / "net/main.tf").write_text(PROVIDER_MUMBAI)
    report = run(root, [ebs()])
    assert report.status == State.REFUSED and report.reason_code == "REGION_UNRESOLVED"


def test_ebs_existing_disabled_is_enabled_in_place(workspace, rules):
    ebs_tf = 'resource "aws_ebs_encryption_by_default" "main" {\n  enabled = false\n}\n'
    report = run(make_root(workspace, {"ebs.tf": ebs_tf, "providers.tf": PROVIDER_MUMBAI}), [ebs()])
    assert report.status == State.PROPOSED and report.bundle.new_files == {}
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/ebs.tf\n"
        "+++ b/ebs.tf\n"
        "@@ -1,3 +1,3 @@\n"
        ' resource "aws_ebs_encryption_by_default" "main" {\n'
        "-  enabled = false\n"
        "+  enabled = true\n"
        " }\n"
    )
    (result,) = report.results
    assert result.reason_code == "EBS_DEFAULT_ENCRYPTION_DISABLED"
    assert result.target.terraform_address == "aws_ebs_encryption_by_default.main"
    assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [
        ("aws_ebs_encryption_by_default.main", ["update"])]


@pytest.mark.parametrize("body", ["", "  enabled = true\n", "  enabled = null\n"])
def test_ebs_existing_enabled_is_no_change(workspace, rules, body):
    ebs_tf = f'resource "aws_ebs_encryption_by_default" "main" {{\n{body}}}\n'
    report = run(make_root(workspace, {"ebs.tf": ebs_tf, "providers.tf": PROVIDER_MUMBAI}), [ebs()])
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.results[0].target.terraform_address == "aws_ebs_encryption_by_default.main"
    assert report.bundle.files == {}


@pytest.mark.parametrize("body,code", [
    ("  enabled = var.ebs_default\n", "NON_LITERAL_ATTRIBUTE"),
    ("  enabled = 0\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
    ("  count   = 1\n  enabled = false\n", "MULTI_INSTANCE_RESOURCE"),
    ("  provider = aws.other\n  enabled  = false\n", "AMBIGUOUS_RESOURCE"),
    ('  region  = "ap-south-1"\n  enabled = false\n', "AMBIGUOUS_RESOURCE"),
    ("  enabled = false\n\n  lifecycle {\n    ignore_changes = [enabled]\n  }\n", "IGNORED_BY_LIFECYCLE"),
])
def test_ebs_existing_refusals(workspace, rules, body, code):
    ebs_tf = f'resource "aws_ebs_encryption_by_default" "main" {{\n{body}}}\n'
    report = run(make_root(workspace, {"ebs.tf": ebs_tf, "providers.tf": PROVIDER_MUMBAI}), [ebs()])
    assert report.status == State.REFUSED and report.reason_code == code
    assert report.bundle.files == {}


def test_ebs_two_resources_refused(workspace, rules):
    ebs_tf = ('resource "aws_ebs_encryption_by_default" "a" {\n  enabled = false\n}\n\n'
              'resource "aws_ebs_encryption_by_default" "b" {\n  enabled = false\n}\n')
    report = run(make_root(workspace, {"ebs.tf": ebs_tf, "providers.tf": PROVIDER_MUMBAI}), [ebs()])
    assert report.status == State.REFUSED and report.reason_code == "AMBIGUOUS_RESOURCE"


def test_ebs_remote_module_may_own_setting(workspace, rules):
    root = make_root(workspace, {"providers.tf": PROVIDER_MUMBAI,
                                 "main.tf": 'module "baseline" {\n  source = "acme/baseline/aws"\n}\n'})
    report = run(root, [ebs()])
    assert report.status == State.REFUSED and report.reason_code == "REMOTE_MODULE"


def test_ebs_pass_is_no_change(workspace, rules):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_MUMBAI}), [ebs(status="PASS")])
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == []


def test_both_rules_in_one_batch(workspace, rules):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_MUMBAI}), iam() + [ebs()])
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {
        "nimbus_ebs_default_encryption.tf": NEW_FILE_HEADER + EBS_NEW,
        "nimbus_iam_password_policy.tf": NEW_FILE_HEADER + IAM_NEW,
    }
    assert report.summary.proposed == 8
