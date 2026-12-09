# SPDX-License-Identifier: Apache-2.0
"""COG-DEL and COG-PWD: patches, no-ops, refusals, state-only matching and the password-policy block rules."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.deliver import apply_patch
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.cognito import (
    SETTINGS,
    CognitoDeletionProtection,
    CognitoPasswordPolicy,
)
from nimbus.terraform_reader import index_root

EVENTS = json.loads((FIXTURES / "ocsf" / "v06_cognito_fail.json").read_text())
POOL_ID = "us-east-1_AbCdEf123"
POOL_ARN = f"arn:aws:cognito-idp:us-east-1:123456789012:userpool/{POOL_ID}"
DEL = "cognito_user_pool_deletion_protection_enabled"
POLICY = 'resource "aws_cognito_user_pool" "main" {\n  name = "app-users"\n\n  password_policy {\n%s  }\n%s}\n'


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(CognitoDeletionProtection(), CognitoPasswordPolicy())


def event(code, **fields):
    found = copy.deepcopy(next(e for e in EVENTS if e["metadata"]["event_code"] == code))
    found.update(fields)
    return found


def run(root, *events, state=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state)


def state_of(address="aws_cognito_user_pool.main", rid=POOL_ID, arn=POOL_ARN):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": kind, "name": name, "values": {"id": rid, "arn": arn}},
    ]}}}).encode()


def root_with(workspace, text):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
    (root / "main.tf").write_text(text)
    return root


def pool(extra="", policy=None):
    """A pool; `policy` is the body of its `password_policy` block (the block is omitted when None)."""
    if policy is None:
        return f'resource "aws_cognito_user_pool" "main" {{\n  name = "app-users"\n{extra}}}\n'
    return POLICY % (policy, extra)


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def converges(workspace, root, report, *events):
    """The patch applies to the original files and the patched tree needs no further change."""
    sources = {"main.tf": (root / "main.tf").read_text()}
    patched = apply_patch(sources, report.bundle.files["nimbus.patch"])
    (root / "main.tf").write_text(patched["main.tf"])
    index_root(root)  # still parses
    again = run(root, *events, state=state_of())
    assert again.bundle.files == {}
    assert all(r.status == State.NO_CHANGE and r.reason_code == "CONFIG_ALREADY_COMPLIANT" for r in again.results)


def test_fixture_has_one_event_per_check():
    codes = sorted(e["metadata"]["event_code"] for e in EVENTS)
    assert codes == sorted([DEL, *SETTINGS])
    assert all(e["resources"][0]["name"] == POOL_ID and e["resources"][0]["uid"] == POOL_ARN for e in EVENTS)


# --- COG-DEL -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra,removed", [("", ""), ('  deletion_protection = "INACTIVE"\n', "INACTIVE")])
def test_del_absent_is_inserted_and_inactive_is_replaced(workspace, extra, removed):
    root = root_with(workspace, pool(extra))
    report = run(root, event(DEL), state=state_of())
    result = only(report)
    assert result.rule_id == "COG-DEL" and result.status == State.PROPOSED
    assert result.reason_code == "COGNITO_DELETION_PROTECTION_OFF"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.match_basis == MatchBasis.STATE_ID
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_cognito_user_pool.main", ["update"])]
    assert any("destroy" in note and "INACTIVE" in note for note in result.remediation.notes)
    patch = report.bundle.files["nimbus.patch"]
    assert '+  deletion_protection = "ACTIVE"\n' in patch
    assert ('-  deletion_protection = "INACTIVE"\n' in patch) == bool(removed)
    converges(workspace, root, report, event(DEL))


def test_del_already_active_is_no_change(workspace):
    report = run(root_with(workspace, pool('  deletion_protection = "ACTIVE"\n')), event(DEL), state=state_of())
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("value,code", [("var.protect", "NON_LITERAL_ATTRIBUTE"),
                                        ('"MAYBE"', "UNSUPPORTED_TERRAFORM_STRUCTURE")])
def test_del_unusable_value_is_refused(workspace, value, code):
    report = run(root_with(workspace, pool(f"  deletion_protection = {value}\n")), event(DEL), state=state_of())
    assert only(report).reason_code == code and report.bundle.files == {}


def test_del_lifecycle_ignore_is_refused(workspace):
    extra = "\n  lifecycle {\n    ignore_changes = [deletion_protection]\n  }\n"
    report = run(root_with(workspace, pool(extra)), event(DEL), state=state_of())
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("loop", ["count = 2", 'for_each = toset(["a", "b"])'])
def test_del_looped_pool_is_refused(workspace, loop):
    report = run(root_with(workspace, pool(f"  {loop}\n")), event(DEL), state=state_of())
    assert only(report).status == State.REFUSED and report.bundle.files == {}


@pytest.mark.parametrize("code", [DEL, "cognito_user_pool_password_policy_number"])
def test_state_is_required(workspace, code):
    """Prowler names the pool by its id, so the Terraform `name` literal can never match it."""
    report = run(root_with(workspace, pool(policy="    require_numbers = false\n")), event(code))
    assert only(report).reason_code == "STATE_REQUIRED" and report.bundle.files == {}


@pytest.mark.parametrize("state", [
    state_of(rid="us-east-1_Other", arn="arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_Other"),
    state_of(address="aws_cognito_user_pool.absent"),
], ids=["other-id", "address-not-declared"])
def test_state_must_match_exactly_one_declared_pool(workspace, state):
    report = run(root_with(workspace, pool()), event(DEL), state=state)
    assert only(report).status == State.REFUSED and only(report).reason_code == "NO_MATCHING_RESOURCE"
    assert report.bundle.files == {}


def test_pool_name_equal_to_pool_id_is_not_a_match(workspace):
    text = pool().replace('"app-users"', f'"{POOL_ID}"')
    report = run(root_with(workspace, text), event(DEL), state=state_of(rid="us-east-1_Other", arn=POOL_ARN + "x"))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_suppressed_and_pass_findings_get_no_patch(workspace):
    root = root_with(workspace, pool())
    for fields in ({"status_code": "PASS"}, {"status": "Suppressed"}):
        report = run(root, event(DEL, **fields), state=state_of())
        assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
        assert report.results == []


# --- COG-PWD -----------------------------------------------------------------------------------------

# check, attribute, failing value, fixed literal, compliant values, reason
PWD = {
    "lowercase": ("cognito_user_pool_password_policy_lowercase", "require_lowercase", "false", "true",
                  ["true", '"true"'], "COGNITO_PASSWORD_LOWERCASE_OFF"),
    "uppercase": ("cognito_user_pool_password_policy_uppercase", "require_uppercase", "false", "true",
                  ["true", '"true"'], "COGNITO_PASSWORD_UPPERCASE_OFF"),
    "number": ("cognito_user_pool_password_policy_number", "require_numbers", "false", "true",
               ["true", '"true"'], "COGNITO_PASSWORD_NUMBER_OFF"),
    "symbol": ("cognito_user_pool_password_policy_symbol", "require_symbols", "false", "true",
               ["true", '"true"'], "COGNITO_PASSWORD_SYMBOL_OFF"),
    "length": ("cognito_user_pool_password_policy_minimum_length_14", "minimum_length", "8", "14",
               ["14", "15", "99", '"20"'], "COGNITO_PASSWORD_TOO_SHORT"),
}


@pytest.mark.parametrize("case", PWD)
@pytest.mark.parametrize("present", [True, False], ids=["replaced", "inserted"])
def test_pwd_patch(workspace, case, present):
    code, attribute, failing, fixed, _, reason = PWD[case]
    other = "    minimum_length = 20\n" if attribute == "require_uppercase" else "    require_uppercase = true\n"
    body = f"    {attribute} = {failing}\n" if present else other
    root = root_with(workspace, pool(policy=body))
    report = run(root, event(code), state=state_of())
    result = only(report)
    assert result.rule_id == "COG-PWD" and result.status == State.PROPOSED and result.reason_code == reason
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.match_basis == MatchBasis.STATE_ID
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_cognito_user_pool.main", ["update"])]
    assert any("existing passwords stay valid" in note for note in result.remediation.notes)
    patch = report.bundle.files["nimbus.patch"]
    assert f"+    {attribute} = {fixed}\n" in patch
    assert (f"-    {attribute} = {failing}\n" in patch) == present
    converges(workspace, root, report, event(code))


@pytest.mark.parametrize("case", PWD)
def test_pwd_compliant_is_no_change(workspace, case):
    code, attribute, _, _, compliant, _ = PWD[case]
    for value in compliant:
        root = root_with(workspace, pool(policy=f"    {attribute} = {value}\n"))
        report = run(root, event(code), state=state_of())
        assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT", value
        assert report.bundle.files == {}


@pytest.mark.parametrize("value", ["15", "99"])
def test_pwd_length_is_never_shortened(workspace, value):
    root = root_with(workspace, pool(policy=f"    minimum_length = {value}\n"))
    report = run(root, event(PWD["length"][0]), state=state_of())
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}


@pytest.mark.parametrize("value", ["13", "6", '"9"', "null"])
def test_pwd_length_below_threshold_is_raised(workspace, value):
    root = root_with(workspace, pool(policy=f"    minimum_length = {value}\n"))
    patch = run(root, event(PWD["length"][0]), state=state_of()).bundle.files["nimbus.patch"]
    assert f"-    minimum_length = {value}\n+    minimum_length = 14\n" in patch


@pytest.mark.parametrize("case", PWD)
def test_pwd_expression_is_refused(workspace, case):
    code, attribute, *_ = PWD[case]
    root = root_with(workspace, pool(policy=f"    {attribute} = var.value\n"))
    report = run(root, event(code), state=state_of())
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("case,value", [("length", '"many"'), ("length", "true"), ("lowercase", '"yes"'),
                                        ("lowercase", "1")])
def test_pwd_unusable_literal_type_is_refused(workspace, case, value):
    code, attribute, *_ = PWD[case]
    report = run(root_with(workspace, pool(policy=f"    {attribute} = {value}\n")), event(code), state=state_of())
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


@pytest.mark.parametrize("case", PWD)
def test_pwd_lifecycle_ignore_is_refused(workspace, case):
    code, attribute, failing, *_ = PWD[case]
    extra = "\n  lifecycle {\n    ignore_changes = [password_policy]\n  }\n"
    root = root_with(workspace, pool(extra, policy=f"    {attribute} = {failing}\n"))
    report = run(root, event(code), state=state_of())
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("case", PWD)
def test_pwd_looped_pool_is_refused(workspace, case):
    code, attribute, failing, *_ = PWD[case]
    root = root_with(workspace, pool("  count = 2\n", policy=f"    {attribute} = {failing}\n"))
    assert only(run(root, event(code), state=state_of())).status == State.REFUSED


@pytest.mark.parametrize("text", [
    pool(),
    pool("  password_policy = { minimum_length = 8 }\n"),
    pool("\n  dynamic \"password_policy\" {\n    for_each = var.p\n    content {\n      minimum_length = 8\n    }\n  }\n"),
    pool(policy="    minimum_length = 8\n").replace("  }\n}", "  }\n\n  password_policy {\n    minimum_length = 9\n  }\n}"),
    'resource "aws_cognito_user_pool" "main" {\n  name = "x"\n\n  password_policy { require_numbers = true }\n}\n',
], ids=["no-block", "attribute-form", "dynamic", "two-blocks", "one-line-block"])
def test_pwd_without_a_single_literal_block_is_refused(workspace, text):
    """The provider sends every attribute of a declared block, so Nimbus never creates the block."""
    report = run(root_with(workspace, text), event(PWD["length"][0]), state=state_of())
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_pwd_no_block_message_names_the_block(workspace):
    report = run(root_with(workspace, pool()), event(PWD["symbol"][0]), state=state_of())
    assert "password_policy" in only(report).message and "manually" in only(report).message


def test_pwd_other_pool_is_not_touched(workspace):
    text = pool(policy="    minimum_length = 8\n") + "\n" + pool(policy="    minimum_length = 8\n").replace(
        '"main"', '"other"')
    report = run(root_with(workspace, text), event(PWD["length"][0]), state=state_of())
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("+    minimum_length = 14\n") == 1 and "@@ -2,7 +2,7 @@" in patch and patch.count("@@") == 2
    assert patch.count("-    minimum_length = 8\n") == 1


def test_pwd_all_five_checks_and_deletion_protection_merge_into_one_patch(workspace):
    root = workspace / "fixtures" / "terraform" / "v06_cognito"
    findings = [json.dumps(EVENTS).encode()][0]
    report = analyze(findings, root, state=(workspace / "fixtures" / "state" / "v06_cognito.json").read_bytes())
    assert report.exit_code == 0 and len(report.results) == 6
    by_reason = {r.reason_code: r.status for r in report.results}
    assert by_reason == {
        "COGNITO_DELETION_PROTECTION_OFF": State.PROPOSED, "COGNITO_PASSWORD_LOWERCASE_OFF": State.PROPOSED,
        "CONFIG_ALREADY_COMPLIANT": State.NO_CHANGE,  # uppercase is already true
        "COGNITO_PASSWORD_NUMBER_OFF": State.PROPOSED, "COGNITO_PASSWORD_SYMBOL_OFF": State.PROPOSED,
        "COGNITO_PASSWORD_TOO_SHORT": State.PROPOSED,
    }
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -2,8 +2,13 @@\n"
        '   name = "app-users"\n \n   password_policy {\n'
        "-    minimum_length    = 8\n-    require_lowercase = false\n"
        "+    minimum_length    = 14\n+    require_lowercase = true\n"
        "     require_uppercase = true\n"
        "+\n+    require_numbers = true\n+    require_symbols = true\n   }\n+\n"
        '+  deletion_protection = "ACTIVE"\n }\n'
    )
    sources = {"main.tf": (root / "main.tf").read_text()}
    patched = apply_patch(sources, report.bundle.files["nimbus.patch"])
    (workspace / "patched").mkdir()
    (workspace / "patched" / "main.tf").write_text(patched["main.tf"])
    again = analyze(findings, workspace / "patched", state=(workspace / "fixtures/state/v06_cognito.json").read_bytes())
    assert again.bundle.files == {} and {r.status for r in again.results} == {State.NO_CHANGE}


def test_duplicate_findings_for_one_attribute_dedupe(workspace):
    root = root_with(workspace, pool(policy="    minimum_length = 8\n"))
    twice = event(PWD["length"][0])
    report = run(root, twice, copy.deepcopy(twice), state=state_of())
    assert report.bundle.files["nimbus.patch"].count("+    minimum_length = 14\n") == 1


# --- modules -----------------------------------------------------------------------------------------

MODULE_POOL = pool(policy="    minimum_length = 8\n")


def module_state():
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": "module.auth",
        "resources": [{"address": "module.auth.aws_cognito_user_pool.main", "mode": "managed",
                       "type": "aws_cognito_user_pool", "name": "main", "values": {"id": POOL_ID, "arn": POOL_ARN}}],
    }]}}}).encode()


def module_root(workspace, second):
    root = workspace / "root"
    (root / "modules" / "auth").mkdir(parents=True)
    (root / "modules" / "auth" / "main.tf").write_text(MODULE_POOL)
    calls = 'module "auth" {\n  source = "./modules/auth"\n}\n'
    if second:
        calls += '\nmodule "auth_two" {\n  source = "./modules/auth"\n}\n'
    (root / "main.tf").write_text(calls)
    return root


def test_module_instantiated_once_is_patched(workspace):
    report = run(module_root(workspace, False), event(PWD["length"][0]), state=module_state())
    result = only(report)
    assert result.status == State.PROPOSED and result.target.terraform_address == "module.auth.aws_cognito_user_pool.main"
    patch = report.bundle.files["nimbus.patch"]
    assert "+++ b/modules/auth/main.tf\n" in patch and "+    minimum_length = 14\n" in patch


@pytest.mark.parametrize("code", [DEL, PWD["length"][0]])
def test_module_instantiated_twice_gets_a_guide(workspace, code):
    report = run(module_root(workspace, True), event(code), state=module_state())
    result = only(report)
    assert result.reason_code == "SHARED_MODULE" and result.remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files
