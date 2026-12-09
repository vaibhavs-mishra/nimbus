# SPDX-License-Identifier: Apache-2.0
"""AMI-BPA, SUB-PUB and the EC2-IMDS confidential-workload alias: patches, no-ops, refusals, state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.deliver import apply_patch
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.base import NEW_FILE_HEADER
from nimbus.rules.ec2_account import AmiBlockPublicAccess
from nimbus.rules.ec2_imds import Ec2Imdsv2
from nimbus.rules.vpc_subnet import SubnetPublicIp
from nimbus.terraform_reader import parse_file

EVENTS = json.loads((FIXTURES / "ocsf" / "v06_ami_subnet_fail.json").read_text())
LEGACY_IMDS = json.loads((FIXTURES / "ocsf" / "ec2_imdsv2_fail.json").read_text())
PROVIDER_US = 'provider "aws" {\n  region = "us-east-1"\n}\n'
AMI_CODE = "ec2_ami_account_block_public_access"
SUBNET_CODE = "vpc_subnet_no_public_ip_by_default"
IMDS_CODE = "ec2_confidential_workload_host_imdsv2_not_enforced"
AMI_HCL = 'resource "aws_ec2_image_block_public_access" "nimbus" {\n  state = "block-new-sharing"\n}\n'
SUBNET_ID = "subnet-0abc1234def567890"
SUBNET_ARN = f"arn:aws:ec2:eu-west-1:123456789012:subnet/{SUBNET_ID}"
INSTANCE_ID = "i-0abc1234def567890"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(AmiBlockPublicAccess(), Ec2Imdsv2(), SubnetPublicIp())


def event(code, **fields):
    found = copy.deepcopy(next(e for e in EVENTS if e["metadata"]["event_code"] == code))
    found.update(fields)
    return found


def run(root, *events, state=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state)


def make_root(workspace, files, name="root"):
    root = workspace / name
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    return root


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def block(rtype, label, body=""):
    return f'resource "{rtype}" "{label}" {{\n{body}}}\n'


def state_of(*resources):
    """Synthetic `terraform show -json` state; items are (address, type, id, arn[, index])."""
    root, modules = [], {}
    for address, kind, ident, arn, *index in resources:
        item = {"address": address, "mode": "managed", "type": kind, "name": address.split(".")[-1].split("[")[0],
                "values": {"id": ident, "arn": arn}}
        if index:
            item["index"] = index[0]
        if address.startswith("module."):
            modules.setdefault(address.rsplit(".", 2)[0], []).append(item)
        else:
            root.append(item)
    values = {"root_module": {"resources": root, "child_modules": [
        {"address": name, "resources": items} for name, items in modules.items()]}}
    return json.dumps({"format_version": "1.0", "values": values}).encode()


def apply_to(root, report):
    """Apply the emitted patch with the strict applier and write the result into `root`."""
    sources = {p.relative_to(root).as_posix(): p.read_text() for p in root.rglob("*.tf")}
    for path, text in apply_patch(sources, report.bundle.files["nimbus.patch"]).items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)


def test_fixture_events_match_prowler_naming():
    assert [e["metadata"]["event_code"] for e in EVENTS] == [AMI_CODE, SUBNET_CODE, IMDS_CODE]
    ami, subnet, imds = (e["resources"][0] for e in EVENTS)
    assert ami["name"] == "123456789012" and ami["uid"].endswith(":123456789012:account")
    assert (subnet["name"], subnet["uid"]) == (SUBNET_ID, SUBNET_ARN)
    assert imds["name"] == INSTANCE_ID


# --- AMI-BPA: region singleton ---------------------------------------------------------------------

def test_ami_new_resource(workspace):
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), event(AMI_CODE))
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {"nimbus_ec2_ami_bpa.tf": NEW_FILE_HEADER + AMI_HCL}
    assert report.bundle.files["nimbus.patch"].startswith("--- /dev/null\n+++ b/nimbus_ec2_ami_bpa.tf\n")
    result = only(report)
    assert result.rule_id == "AMI-BPA" and result.reason_code == "AMI_PUBLIC_SHARING_ALLOWED"
    assert (result.target.terraform_address, result.target.match_basis) == (
        "aws_ec2_image_block_public_access.nimbus", MatchBasis.SINGLETON)
    assert result.remediation.impact == Impact.ADDITIVE and result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [
        ("aws_ec2_image_block_public_access.nimbus", ["create"])]
    notes = " ".join(result.remediation.notes)
    for keyword in ("already public stay public", "delete is a no-op", "10 minutes"):
        assert keyword in notes
    parse_file(report.bundle.new_files["nimbus_ec2_ami_bpa.tf"], "nimbus_ec2_ami_bpa.tf")  # re-parses


def test_ami_new_resource_converges(workspace):
    root = make_root(workspace, {"providers.tf": PROVIDER_US})
    first = run(root, event(AMI_CODE))
    (root / "nimbus_ec2_ami_bpa.tf").write_text(first.bundle.new_files["nimbus_ec2_ami_bpa.tf"])
    again = run(root, event(AMI_CODE))
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


def test_ami_unblocked_is_rewritten_in_place_and_converges(workspace):
    declared = block("aws_ec2_image_block_public_access", "main", '  state = "unblocked"\n')
    root = make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared})
    report = run(root, event(AMI_CODE))
    assert report.bundle.new_files == {}
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,3 @@\n"
        ' resource "aws_ec2_image_block_public_access" "main" {\n'
        '-  state = "unblocked"\n+  state = "block-new-sharing"\n }\n'
    )
    result = only(report)
    assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [
        ("aws_ec2_image_block_public_access.main", ["update"])]
    apply_to(root, report)
    again = run(root, event(AMI_CODE))
    assert only(again).status == State.NO_CHANGE and again.bundle.files == {}


def test_ami_already_block_new_sharing_is_no_change(workspace):
    declared = block("aws_ec2_image_block_public_access", "main", '  state = "block-new-sharing"\n')
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared}), event(AMI_CODE))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("body,code", [
    ("  state = var.state\n", "NON_LITERAL_ATTRIBUTE"),
    ('  state = "unblocked"\n\n  lifecycle {\n    ignore_changes = [state]\n  }\n', "IGNORED_BY_LIFECYCLE"),
    ('  provider = aws.other\n  state = "unblocked"\n', "AMBIGUOUS_RESOURCE"),
])
def test_ami_declared_resource_refusals(workspace, body, code):
    declared = block("aws_ec2_image_block_public_access", "main", body)
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared}), event(AMI_CODE))
    assert only(report).status == State.REFUSED and only(report).reason_code == code
    assert report.bundle.files == {}


def test_ami_count_is_refused(workspace):
    declared = block("aws_ec2_image_block_public_access", "main", '  count = 2\n  state = "unblocked"\n')
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared}), event(AMI_CODE))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_ami_two_declarations_are_ambiguous(workspace):
    declared = (block("aws_ec2_image_block_public_access", "one", '  state = "unblocked"\n')
                + block("aws_ec2_image_block_public_access", "two", '  state = "unblocked"\n'))
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US, "main.tf": declared}), event(AMI_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("providers", [
    'provider "aws" {\n  region = "eu-west-1"\n}\n',
    'provider "aws" {\n  alias  = "east"\n  region = "us-east-1"\n}\n',
    'provider "aws" {\n  region = var.region\n}\n',
    "",
], ids=["other-region", "aliased-only", "expression", "none"])
def test_ami_region_unresolved(workspace, providers):
    report = run(make_root(workspace, {"providers.tf": providers, "main.tf": ""}), event(AMI_CODE))
    assert only(report).reason_code == "REGION_UNRESOLVED" and "manually" in only(report).message
    assert report.bundle.files == {}


def test_ami_remote_module_may_own_setting(workspace):
    files = {"providers.tf": PROVIDER_US, "main.tf": 'module "base" {\n  source = "acme/baseline/aws"\n}\n'}
    report = run(make_root(workspace, files), event(AMI_CODE))
    assert only(report).reason_code == "REMOTE_MODULE" and report.bundle.files == {}


def test_ami_findings_in_two_regions_only_the_provider_region_is_proposed(workspace):
    eu = event(AMI_CODE)
    eu["resources"] = [dict(eu["resources"][0], region="eu-west-1",
                            uid="arn:aws:ec2:eu-west-1:123456789012:account")]
    eu["cloud"]["region"] = "eu-west-1"
    report = run(make_root(workspace, {"providers.tf": PROVIDER_US}), event(AMI_CODE), eu)
    assert [(r.status, r.reason_code) for r in report.results][1] == (State.REFUSED, "REGION_UNRESOLVED")
    assert report.results[0].status == State.PROPOSED


# --- EC2-IMDS: confidential-workload alias ---------------------------------------------------------

EC2_TF = block("aws_instance", "web", '  ami           = "ami-0123456789abcdef0"\n  instance_type = "t3.micro"\n')
INSTANCE_STATE = state_of(("aws_instance.web", "aws_instance", INSTANCE_ID,
                           f"arn:aws:ec2:eu-west-1:123456789012:instance/{INSTANCE_ID}"))
IMDS_INSERT = '+  metadata_options {\n+    http_tokens = "required"\n+  }\n'


def test_imds_alias_check_inserts_metadata_options_and_notes_endpoint_difference(workspace):
    report = run(make_root(workspace, {"main.tf": EC2_TF}), event(IMDS_CODE), state=INSTANCE_STATE)
    result = only(report)
    assert result.rule_id == "EC2-IMDS" and result.reason_code == "IMDSV2_NOT_REQUIRED"
    assert result.target.match_basis == MatchBasis.STATE_ID
    assert IMDS_INSERT in report.bundle.files["nimbus.patch"]
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert any("metadata endpoint is disabled" in note for note in result.remediation.notes)


def test_imds_alias_requires_state(workspace):
    report = run(make_root(workspace, {"main.tf": EC2_TF}), event(IMDS_CODE))
    assert only(report).reason_code == "STATE_REQUIRED" and report.bundle.files == {}


def test_imds_alias_with_unknown_instance_id_is_refused(workspace):
    other = event(IMDS_CODE, resources=[dict(EVENTS[2]["resources"][0], name="i-0000000000000dead",
                                             uid="arn:aws:ec2:eu-west-1:123456789012:instance/i-0000000000000dead")])
    report = run(make_root(workspace, {"main.tf": EC2_TF}), other, state=INSTANCE_STATE)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_imds_alias_already_compliant_is_no_change(workspace):
    tf = block("aws_instance", "web", '  metadata_options {\n    http_tokens = "required"\n  }\n')
    report = run(make_root(workspace, {"main.tf": tf}), event(IMDS_CODE), state=INSTANCE_STATE)
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}


def test_imds_both_checks_on_one_instance_yield_one_identical_edit(workspace):
    report = run(make_root(workspace, {"main.tf": EC2_TF}), LEGACY_IMDS, event(IMDS_CODE), state=INSTANCE_STATE)
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert {r.finding.check_id for r in report.results} == {"ec2_instance_imdsv2_enabled", IMDS_CODE}
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("+++ b/") == 1 and patch.count('http_tokens = "required"') == 1


def test_imds_alias_converges_after_patch(workspace):
    root = make_root(workspace, {"main.tf": EC2_TF})
    apply_to(root, run(root, event(IMDS_CODE), state=INSTANCE_STATE))
    again = run(root, event(IMDS_CODE), state=INSTANCE_STATE)
    assert only(again).status == State.NO_CHANGE and again.bundle.files == {}


# --- SUB-PUB: state-only, in place -----------------------------------------------------------------

SUBNET_STATE = state_of(("aws_subnet.public", "aws_subnet", SUBNET_ID, SUBNET_ARN))


def subnet_tf(body, rtype="aws_subnet"):
    return block(rtype, "public", '  vpc_id     = aws_vpc.main.id\n  cidr_block = "10.0.1.0/24"\n' + body)


def test_subnet_true_is_rewritten_in_place(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = true\n")})
    report = run(root, event(SUBNET_CODE), state=SUBNET_STATE)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,5 +1,5 @@\n"
        ' resource "aws_subnet" "public" {\n'
        "   vpc_id     = aws_vpc.main.id\n"
        '   cidr_block = "10.0.1.0/24"\n'
        "-  map_public_ip_on_launch = true\n+  map_public_ip_on_launch = false\n }\n"
    )
    result = only(report)
    assert result.rule_id == "SUB-PUB" and result.reason_code == "SUBNET_AUTO_PUBLIC_IP"
    assert (result.target.terraform_address, result.target.match_basis) == ("aws_subnet.public", MatchBasis.STATE_ID)
    assert result.remediation.impact == Impact.IN_PLACE and not result.remediation.remote_overwrite
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(p.address, p.actions) for p in result.remediation.expected_plan] == [("aws_subnet.public", ["update"])]
    notes = " ".join(result.remediation.notes)
    for keyword in ("intentional public subnet", "Auto Scaling", "Running instances keep"):
        assert keyword in notes
    apply_to(root, report)  # patched HCL re-parses and the rule converges
    again = run(root, event(SUBNET_CODE), state=SUBNET_STATE)
    assert only(again).status == State.NO_CHANGE and only(again).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


def test_subnet_requires_state(workspace):
    report = run(make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = true\n")}), event(SUBNET_CODE))
    assert only(report).reason_code == "STATE_REQUIRED" and report.bundle.files == {}


def test_subnet_matches_exact_id_or_arn_only(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = true\n")})
    resource = dict(EVENTS[1]["resources"][0], name="subnet-0abc1234def56789", uid=SUBNET_ARN[:-1])
    report = run(root, event(SUBNET_CODE, resources=[resource]), state=SUBNET_STATE)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_subnet_two_state_resources_with_the_id_are_ambiguous(workspace):
    state = state_of(("aws_subnet.public", "aws_subnet", SUBNET_ID, SUBNET_ARN),
                     ("aws_subnet.twin", "aws_subnet", SUBNET_ID, SUBNET_ARN))
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = true\n")})
    assert only(run(root, event(SUBNET_CODE), state=state)).reason_code == "AMBIGUOUS_RESOURCE"


def test_subnet_false_is_no_change(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = false\n")})
    report = run(root, event(SUBNET_CODE), state=SUBNET_STATE)
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_subnet_absent_attribute_is_drift(workspace):
    report = run(make_root(workspace, {"main.tf": subnet_tf("")}), event(SUBNET_CODE), state=SUBNET_STATE)
    assert only(report).status == State.REFUSED and only(report).reason_code == "DRIFT_DETECTED"
    assert "(false)" in only(report).message and report.bundle.files == {}


def test_subnet_expression_is_refused(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = var.public\n")})
    report = run(root, event(SUBNET_CODE), state=SUBNET_STATE)
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_subnet_lifecycle_ignore_is_refused(workspace):
    body = "  map_public_ip_on_launch = true\n\n  lifecycle {\n    ignore_changes = [map_public_ip_on_launch]\n  }\n"
    report = run(make_root(workspace, {"main.tf": subnet_tf(body)}), event(SUBNET_CODE), state=SUBNET_STATE)
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_subnet_count_is_refused(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  count = 2\n  map_public_ip_on_launch = true\n")})
    state = state_of(("aws_subnet.public[1]", "aws_subnet", SUBNET_ID, SUBNET_ARN, 1))
    report = run(root, event(SUBNET_CODE), state=state)
    assert only(report).reason_code == "MULTI_INSTANCE_RESOURCE" and report.bundle.files == {}


def test_default_subnet_is_never_matched(workspace):
    root = make_root(workspace, {"main.tf": subnet_tf("  map_public_ip_on_launch = true\n", "aws_default_subnet")})
    state = state_of(("aws_default_subnet.public", "aws_default_subnet", SUBNET_ID, SUBNET_ARN))
    report = run(root, event(SUBNET_CODE), state=state)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


MODULE_SUBNET = subnet_tf("  map_public_ip_on_launch = true\n")


def module_root(workspace, calls):
    body = "".join(f'module "{name}" {{\n  source = "./modules/net"\n}}\n\n' for name in calls)
    return make_root(workspace, {"main.tf": body, "modules/net/main.tf": MODULE_SUBNET})


def test_subnet_in_a_module_used_once_is_patched(workspace):
    root = module_root(workspace, ["a"])
    state = state_of(("module.a.aws_subnet.public", "aws_subnet", SUBNET_ID, SUBNET_ARN))
    report = run(root, event(SUBNET_CODE), state=state)
    result = only(report)
    assert result.status == State.PROPOSED and result.remediation.impact == Impact.IN_PLACE
    assert result.target.source_file == "modules/net/main.tf"
    assert "+  map_public_ip_on_launch = false" in report.bundle.files["nimbus.patch"]


def test_subnet_in_a_module_used_twice_gets_a_guide_not_a_patch(workspace):
    root = module_root(workspace, ["a", "b"])
    state = state_of(("module.a.aws_subnet.public", "aws_subnet", SUBNET_ID, SUBNET_ARN))
    report = run(root, event(SUBNET_CODE), state=state)
    result = only(report)
    assert result.remediation.impact == Impact.MIGRATION and result.reason_code == "SHARED_MODULE"
    assert "nimbus.patch" not in report.bundle.files
    assert any(name.startswith("migrations/") for name in report.bundle.files)
