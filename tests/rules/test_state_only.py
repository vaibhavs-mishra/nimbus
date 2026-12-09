# SPDX-License-Identifier: Apache-2.0
"""KMS-ROT, EC2-IMDS and EBS-ENC: rules matched only through `--state`."""
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze, run_analysis
from nimbus.impact import IN_PLACE
from nimbus.models import State
from nimbus.rules.ebs_volume import EbsVolumeEncryption
from nimbus.rules.ec2_imds import Ec2Imdsv2
from nimbus.rules.kms import KmsKeyRotation

KMS_JSON = "fixtures/ocsf/kms_cmk_rotation_fail.json"
EC2_JSON = "fixtures/ocsf/ec2_imdsv2_fail.json"
EBS_JSON = "fixtures/ocsf/ebs_volume_encryption_fail.json"
KMS_STATE = "fixtures/state/kms_key.json"
EC2_STATE = "fixtures/state/ec2_instance.json"
EBS_STATE = "fixtures/state/ebs_volume.json"
KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
INSTANCE_ID = "i-0abc1234def567890"
VOLUME_ID = "vol-0123456789abcdef0"

KMS_TF = ('resource "aws_kms_key" "app" {\n'
          '  description             = "app key"\n'
          "  deletion_window_in_days = 30\n"
          "}\n")
EC2_TF = ('resource "aws_instance" "web" {\n'
          '  ami           = "ami-0123456789abcdef0"\n'
          '  instance_type = "t3.micro"\n'
          "}\n")
EBS_TF = ('resource "aws_instance" "app" {\n'
          '  ami           = "ami-0123456789abcdef0"\n'
          '  instance_type = "t3.micro"\n'
          "}\n\n"
          'resource "aws_ebs_volume" "data" {\n'
          '  availability_zone = "eu-west-1a"\n'
          "  size              = 100\n"
          '  type              = "gp3"\n'
          "}\n\n"
          'resource "aws_volume_attachment" "data" {\n'
          '  device_name = "/dev/sdf"\n'
          "  volume_id   = aws_ebs_volume.data.id\n"
          "  instance_id = aws_instance.app.id\n"
          "}\n")


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(KmsKeyRotation(), Ec2Imdsv2(), EbsVolumeEncryption())


def root_with(workspace, tf, name="root"):
    root = workspace / name
    root.mkdir()
    (root / "main.tf").write_text(tf)
    return root


def state_of(*resources):
    """Synthetic `terraform show -json` state; items are (address, type, id[, index])."""
    items = []
    for address, kind, ident, *index in resources:
        item = {"address": address, "mode": "managed", "type": kind, "name": address.split(".")[-1].split("[")[0],
                "values": {"id": ident, "arn": f"arn:aws:synthetic:{ident}"}}
        if index:
            item["index"] = index[0]
        items.append(item)
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": items}}}).encode()


def finding(path, **changes):
    event = json.loads((FIXTURES / path.removeprefix("fixtures/")).read_text())
    event["resources"][0].update(changes)
    return json.dumps(event).encode()


def result(report):
    assert len(report.results) == 1
    return report.results[0]


# ---------------------------------------------------------------- shared matching


@pytest.mark.parametrize("ocsf", [KMS_JSON, EC2_JSON, EBS_JSON])
def test_state_required_without_state(workspace, ocsf):
    root = root_with(workspace, KMS_TF + EC2_TF + EBS_TF.split("\n\n", 1)[1])
    report = analyze(ocsf, root)
    assert result(report).reason_code == "STATE_REQUIRED" and result(report).status == State.REFUSED
    assert report.exit_code == 2 and report.bundle.files == {}


@pytest.mark.parametrize("ocsf,state", [(KMS_JSON, KMS_STATE), (EC2_JSON, EC2_STATE)])
def test_unmatched_id_is_refused(workspace, ocsf, state):
    root = root_with(workspace, KMS_TF + EC2_TF)
    report = analyze(finding(ocsf, name="other-id", uid="arn:aws:synthetic:other-id"), root, state=state)
    assert result(report).reason_code == "NO_MATCHING_RESOURCE" and report.exit_code == 2


@pytest.mark.parametrize("ocsf,kind,ident", [
    (KMS_JSON, "aws_kms_key", KEY_ID), (EC2_JSON, "aws_instance", INSTANCE_ID), (EBS_JSON, "aws_ebs_volume", VOLUME_ID),
])
def test_ambiguous_state_hits(workspace, ocsf, kind, ident):
    root = root_with(workspace, KMS_TF + EC2_TF)
    state = state_of((f"{kind}.one", kind, ident), (f"{kind}.two", kind, ident))
    assert result(analyze(ocsf, root, state=state)).reason_code == "AMBIGUOUS_RESOURCE"


@pytest.mark.parametrize("ocsf,kind,ident,tf", [
    (KMS_JSON, "aws_kms_key", KEY_ID, 'resource "aws_kms_key" "app" {\n  count = 2\n}\n'),
    (EC2_JSON, "aws_instance", INSTANCE_ID, 'resource "aws_instance" "app" {\n  count = 2\n}\n'),
    (EBS_JSON, "aws_ebs_volume", VOLUME_ID, 'resource "aws_ebs_volume" "app" {\n  count = 2\n}\n'),
])
def test_count_instance_is_multi_instance(workspace, ocsf, kind, ident, tf):
    root = root_with(workspace, tf)
    report = analyze(ocsf, root, state=state_of((f"{kind}.app[1]", kind, ident, 1)))
    assert result(report).reason_code == "MULTI_INSTANCE_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("ocsf,kind,ident", [
    (KMS_JSON, "aws_kms_key", KEY_ID), (EC2_JSON, "aws_instance", INSTANCE_ID), (EBS_JSON, "aws_ebs_volume", VOLUME_ID),
])
def test_module_address_not_in_config(workspace, ocsf, kind, ident):
    root = root_with(workspace, KMS_TF + EC2_TF + EBS_TF)
    data = {"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": "module.legacy", "resources": [{
            "address": f"module.legacy.{kind}.app", "mode": "managed", "type": kind, "name": "app",
            "values": {"id": ident}}]}]}}}
    report = analyze(ocsf, root, state=json.dumps(data).encode())
    assert result(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("ocsf", [KMS_JSON, EC2_JSON, EBS_JSON])
def test_pass_and_suppressed_are_not_eligible(workspace, ocsf):
    for changes in ({"status_code": "PASS"}, {"status": "Suppressed"}):
        event = json.loads(finding(ocsf)) | changes
        report = analyze(json.dumps(event).encode(), "absent-root")
        assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


def test_invalid_state_refuses_input(workspace):
    root = root_with(workspace, KMS_TF)
    report = analyze(KMS_JSON, root, state=b'{"format_version": "2.0"}')
    assert report.status == State.REFUSED and report.reason_code == "INVALID_STATE" and report.results == []


def test_catalog_paths_are_in_place_allowlisted():
    assert ("enable_key_rotation",) in IN_PLACE["aws_kms_key"]
    assert ("metadata_options", "http_tokens") in IN_PLACE["aws_instance"]
    assert "aws_ebs_volume" not in IN_PLACE


# ---------------------------------------------------------------- KMS-ROT


def test_kms_rotation_patch(workspace):
    root = root_with(workspace, KMS_TF)
    report = analyze(KMS_JSON, root, state=KMS_STATE)
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,6 @@\n"
        ' resource "aws_kms_key" "app" {\n'
        '   description             = "app key"\n'
        "   deletion_window_in_days = 30\n"
        "+\n"
        "+  enable_key_rotation = true\n"
        " }\n"
    )
    assert report.bundle.new_files == {}
    item = result(report)
    assert item.rule_id == "KMS-ROT" and item.reason_code == "KMS_KEY_ROTATION_DISABLED"
    assert item.target.terraform_address == "aws_kms_key.app" and item.target.match_basis == "STATE_ID"
    remediation = item.remediation
    assert remediation.impact == "IN_PLACE" and remediation.disruption == "NONE"
    assert not remediation.redeploy_required and not remediation.remote_overwrite
    assert [(a.address, a.actions) for a in remediation.expected_plan] == [("aws_kms_key.app", ["update"])]
    notes = " ".join(remediation.notes)
    assert "retained" in notes and "not re-encrypted" in notes and "365 days" in notes
    assert "SYNTHETIC" not in report.json_text()


def test_kms_matches_by_key_id_name_too(workspace):
    root = root_with(workspace, KMS_TF)
    report = analyze(finding(KMS_JSON, uid=None), root, state=KMS_STATE)
    assert result(report).status == State.PROPOSED


def test_kms_replaces_false_literal(workspace):
    root = root_with(workspace, KMS_TF.replace("= 30\n", "= 30\n  enable_key_rotation     = false\n"))
    patch = analyze(KMS_JSON, root, state=KMS_STATE).bundle.files["nimbus.patch"]
    assert "-  enable_key_rotation     = false\n+  enable_key_rotation     = true\n" in patch


def test_kms_already_compliant(workspace):
    root = root_with(workspace, KMS_TF.replace("= 30\n", "= 30\n  enable_key_rotation     = true\n"))
    report = analyze(KMS_JSON, root, state=KMS_STATE)
    assert report.status == State.NO_CHANGE and result(report).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.exit_code == 0 and report.bundle.files == {}


@pytest.mark.parametrize("extra,code", [
    ("  enable_key_rotation = var.rotate\n", "NON_LITERAL_ATTRIBUTE"),
    ("  lifecycle {\n    ignore_changes = [enable_key_rotation]\n  }\n", "IGNORED_BY_LIFECYCLE"),
    ("  lifecycle {\n    ignore_changes = all\n  }\n", "IGNORED_BY_LIFECYCLE"),
])
def test_kms_patcher_refusals(workspace, extra, code):
    root = root_with(workspace, KMS_TF.replace("= 30\n", "= 30\n" + extra))
    report = analyze(KMS_JSON, root, state=KMS_STATE)
    assert result(report).reason_code == code and report.bundle.files == {}


@pytest.mark.parametrize("extra", [
    '  customer_master_key_spec = "RSA_2048"\n',
    '  customer_master_key_spec = "HMAC_256"\n',
    "  customer_master_key_spec = var.spec\n",
    '  key_usage = "SIGN_VERIFY"\n',
    '  key_usage = "GENERATE_VERIFY_MAC"\n',
    "  key_usage = local.usage\n",
    '  custom_key_store_id = "cks-1234567890abcdef0"\n',
    "  xks_key_id = var.xks\n",
])
def test_kms_unsupported_key_spec(workspace, extra):
    root = root_with(workspace, KMS_TF.replace("= 30\n", "= 30\n" + extra))
    report = analyze(KMS_JSON, root, state=KMS_STATE)
    assert result(report).reason_code == "UNSUPPORTED_KEY_SPEC" and report.bundle.files == {}


def test_kms_explicit_symmetric_spec_is_patched(workspace):
    extra = '  customer_master_key_spec = "SYMMETRIC_DEFAULT"\n  key_usage                = "ENCRYPT_DECRYPT"\n'
    root = root_with(workspace, KMS_TF.replace("= 30\n", "= 30\n" + extra))
    assert result(analyze(KMS_JSON, root, state=KMS_STATE)).status == State.PROPOSED


# ---------------------------------------------------------------- EC2-IMDS


def test_imds_inserts_metadata_options(workspace):
    root = root_with(workspace, EC2_TF)
    report = analyze(EC2_JSON, root, state=EC2_STATE)
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,8 @@\n"
        ' resource "aws_instance" "web" {\n'
        '   ami           = "ami-0123456789abcdef0"\n'
        '   instance_type = "t3.micro"\n'
        "+\n"
        "+  metadata_options {\n"
        '+    http_tokens = "required"\n'
        "+  }\n"
        " }\n"
    )
    item = result(report)
    assert item.rule_id == "EC2-IMDS" and item.target.match_basis == "STATE_ID"
    remediation = item.remediation
    assert remediation.impact == "IN_PLACE" and remediation.disruption == "CLIENT_IMPACT"
    assert [(a.address, a.actions) for a in remediation.expected_plan] == [("aws_instance.web", ["update"])]
    assert any("MetadataNoToken" in n for n in remediation.notes)
    assert not any("launch template" in n for n in remediation.notes)
    assert "SYNTHETIC" not in report.json_text()


def test_imds_replaces_optional(workspace):
    tf = EC2_TF.replace('t3.micro"\n', 't3.micro"\n\n  metadata_options {\n    http_endpoint = "enabled"\n'
                                     '    http_tokens   = "optional"\n  }\n')
    report = analyze(EC2_JSON, root_with(workspace, tf), state=EC2_STATE)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -4,6 +4,6 @@\n"
        " \n"
        "   metadata_options {\n"
        '     http_endpoint = "enabled"\n'
        '-    http_tokens   = "optional"\n'
        '+    http_tokens   = "required"\n'
        "   }\n"
        " }\n"
    )


def test_imds_extends_existing_metadata_options(workspace):
    tf = EC2_TF.replace('t3.micro"\n', 't3.micro"\n\n  metadata_options {\n    http_endpoint = "enabled"\n  }\n')
    report = analyze(EC2_JSON, root_with(workspace, tf), state=EC2_STATE)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -4,5 +4,7 @@\n"
        " \n"
        "   metadata_options {\n"
        '     http_endpoint = "enabled"\n'
        "+\n"
        '+    http_tokens = "required"\n'
        "   }\n"
        " }\n"
    )


def test_imds_already_required(workspace):
    tf = EC2_TF.replace('t3.micro"\n', 't3.micro"\n\n  metadata_options {\n    http_tokens = "required"\n  }\n')
    report = analyze(EC2_JSON, root_with(workspace, tf), state=EC2_STATE)
    assert result(report).reason_code == "CONFIG_ALREADY_COMPLIANT" and report.exit_code == 0


@pytest.mark.parametrize("extra,code", [
    ("\n  metadata_options {\n    http_tokens = var.tokens\n  }\n", "NON_LITERAL_ATTRIBUTE"),
    ("\n  lifecycle {\n    ignore_changes = [metadata_options]\n  }\n", "IGNORED_BY_LIFECYCLE"),
    ('\n  dynamic "metadata_options" {\n    for_each = [1]\n    content {\n      http_tokens = "optional"\n'
     "    }\n  }\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
    ("\n  metadata_options = {}\n", "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_imds_patcher_refusals(workspace, extra, code):
    root = root_with(workspace, EC2_TF.replace('t3.micro"\n', 't3.micro"\n' + extra))
    report = analyze(EC2_JSON, root, state=EC2_STATE)
    assert result(report).reason_code == code and report.bundle.files == {}


def test_imds_launch_template_note(workspace):
    tf = EC2_TF.replace('t3.micro"\n', 't3.micro"\n\n  launch_template {\n    id = "lt-0123456789abcdef0"\n  }\n')
    report = analyze(EC2_JSON, root_with(workspace, tf), state=EC2_STATE)
    assert result(report).status == State.PROPOSED
    assert any("launch template" in n for n in result(report).remediation.notes)


# ---------------------------------------------------------------- EBS-ENC


def test_ebs_migration_guide(workspace):
    root = root_with(workspace, EBS_TF)
    report = run_analysis(EBS_JSON, root, "out", state=EBS_STATE)
    assert report.status == State.PROPOSED and report.exit_code == 0
    item = result(report)
    assert item.rule_id == "EBS-ENC" and item.reason_code == "EBS_VOLUME_UNENCRYPTED"
    assert item.target.terraform_address == "aws_ebs_volume.data" and item.target.match_basis == "STATE_ID"
    remediation = item.remediation
    assert remediation.impact == "MIGRATION" and remediation.redeploy_required
    assert remediation.disruption == "MAINTENANCE_WINDOW" and remediation.expected_plan == []
    name = "migrations/ebs-enc-aws_ebs_volume.data.md"
    assert report.artifacts == [name, "summary.md"] and item.artifacts == [name]
    out = workspace / "out"
    assert not (out / "nimbus.patch").exists() and not list(out.glob("nimbus_*.tf"))
    assert (root / "main.tf").read_text() == EBS_TF
    guide = (out / name).read_text()
    assert guide == report.bundle.files[name]
    assert (
        "```hcl\n"
        'resource "aws_ebs_snapshot" "data_pre_encryption" {\n'
        f'  volume_id = "{VOLUME_ID}"\n'
        "}\n```"
    ) in guide
    assert (
        "```hcl\n"
        'resource "aws_ebs_volume" "data_encrypted" {\n'
        '  availability_zone = "eu-west-1a"\n'
        "  size              = 100\n"
        '  type              = "gp3"\n'
        "  snapshot_id       = aws_ebs_snapshot.data_pre_encryption.id\n"
        "  encrypted         = true\n"
        '  # kms_key_id = "<customer managed key ARN>" # optional; default is aws/ebs\n'
        "}\n```"
    ) in guide
    assert (
        "```hcl\n"
        "removed {\n"
        "  from = aws_ebs_volume.data\n"
        "\n"
        "  lifecycle {\n"
        "    destroy = false\n"
        "  }\n"
        "}\n```"
    ) in guide
    assert "```hcl\nmoved {\n  from = aws_ebs_volume.data_encrypted\n  to   = aws_ebs_volume.data\n}\n```" in guide
    assert "`aws_volume_attachment.data`" in guide and "`volume_id = aws_ebs_volume.data_encrypted.id`" in guide
    assert "stop_instance_before_detaching = true" in guide
    assert f"delete the old volume `{VOLUME_ID}` manually" in guide
    assert "`forget`" in guide and "Terraform >= 1.7" in guide
    steps = guide.split("## Steps\n\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert [s.split(".", 1)[0] for s in steps] == ["1", "2", "3", "4", "5", "6"]
    assert "Stop writes" in steps[0] and "removed" in steps[3]
    assert "SYNTHETIC" not in guide and "SYNTHETIC" not in report.json_text()


def test_ebs_attachment_by_literal_id_and_unresolved(workspace):
    tf = EBS_TF.replace("aws_ebs_volume.data.id", f'"{VOLUME_ID}"') + (
        '\nresource "aws_volume_attachment" "other" {\n'
        '  device_name = "/dev/sdg"\n'
        "  volume_id   = local.volume\n"
        "  instance_id = aws_instance.app.id\n"
        "}\n")
    report = analyze(EBS_JSON, root_with(workspace, tf), state=EBS_STATE)
    guide = report.bundle.files["migrations/ebs-enc-aws_ebs_volume.data.md"]
    assert "then in `aws_volume_attachment.data` set" in guide
    assert "computed `volume_id` and may also reference the volume: `aws_volume_attachment.other`" in guide


def test_ebs_without_attachment(workspace):
    tf = EBS_TF.split('resource "aws_volume_attachment"')[0]
    report = analyze(EBS_JSON, root_with(workspace, tf), state=EBS_STATE)
    guide = report.bundle.files["migrations/ebs-enc-aws_ebs_volume.data.md"]
    assert "no aws_volume_attachment in the configuration references `aws_ebs_volume.data`" in guide


def test_ebs_inline_block_device(workspace):
    root = root_with(workspace, EC2_TF)
    report = analyze(EBS_JSON, root, state=state_of(("aws_instance.web", "aws_instance", INSTANCE_ID)))
    item = result(report)
    assert item.reason_code == "INLINE_BLOCK_DEVICE" and "Replace Root Volume" in item.message
    assert report.exit_code == 2 and report.bundle.files == {}


@pytest.mark.parametrize("tf,code", [
    (EBS_TF.replace('type              = "gp3"\n', 'type              = "gp3"\n  encrypted         = true\n'),
     "DRIFT_DETECTED"),
    (EBS_TF + 'resource "aws_ebs_volume" "data_encrypted" {\n  availability_zone = "eu-west-1a"\n}\n',
     "ADDRESS_COLLISION"),
    (EBS_TF + 'resource "aws_ebs_snapshot" "data_pre_encryption" {\n  volume_id = "vol-1"\n}\n',
     "ADDRESS_COLLISION"),
])
def test_ebs_refusals(workspace, tf, code):
    report = analyze(EBS_JSON, root_with(workspace, tf), state=EBS_STATE)
    assert result(report).reason_code == code and report.bundle.files == {}


def test_ebs_never_patches_even_when_encrypted_false(workspace):
    tf = EBS_TF.replace('type              = "gp3"\n', 'type              = "gp3"\n  encrypted         = false\n')
    report = analyze(EBS_JSON, root_with(workspace, tf), state=EBS_STATE)
    assert result(report).remediation.impact == "MIGRATION"
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}
