# SPDX-License-Identifier: Apache-2.0
"""RDS-PUB, RDS-MINOR, RDS-TAGS, RDS-CDEL and the RDS-ENC cluster check."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, State
from nimbus.rules.rds import (
    RdsClusterDeletionProtection,
    RdsCopyTags,
    RdsMinorVersionUpgrade,
    RdsNoPublicAccess,
    RdsStorageEncrypted,
)

FAIL = json.loads((FIXTURES / "ocsf/v03_rds_fail.json").read_text())
PUB, MINOR, TAGS = ("rds_instance_no_public_access", "rds_instance_minor_version_upgrade_enabled",
                    "rds_instance_copy_tags_to_snapshots")
CDEL, CENC = "rds_cluster_deletion_protection", "rds_cluster_storage_encrypted"
DB_ARN = "arn:aws:rds:eu-west-1:123456789012:db:orders-db"
CLUSTER_ARN = "arn:aws:rds:eu-west-1:123456789012:cluster:orders-cluster"

INSTANCE = '''resource "aws_db_instance" "orders" {
  identifier     = "orders-db"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}
'''

AURORA = '''resource "aws_rds_cluster" "main" {
  cluster_identifier = "orders-cluster"
  engine             = "aurora-postgresql"
}

resource "aws_rds_cluster_instance" "one" {
  identifier         = "orders-db"
  cluster_identifier = aws_rds_cluster.main.id
  instance_class     = "db.r6g.large"
  engine             = aws_rds_cluster.main.engine
}
'''


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(RdsNoPublicAccess(), RdsMinorVersionUpgrade(), RdsCopyTags(), RdsClusterDeletionProtection(),
              RdsStorageEncrypted())


def events(check, **fields):
    event = copy.deepcopy(next(e for e in FAIL if e["metadata"]["event_code"] == check))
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
        {"address": address, "mode": "managed", "type": kind, "name": name, "values": {"id": rid, "arn": arn}}]}}}
    ).encode()


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def patch_of(report):
    return report.bundle.files["nimbus.patch"]


# (check, attribute, new value, reason code, resource text, disruption)
SIMPLE = [
    (PUB, "publicly_accessible", "false", "RDS_PUBLICLY_ACCESSIBLE", INSTANCE, Disruption.CLIENT_IMPACT),
    (MINOR, "auto_minor_version_upgrade", "true", "RDS_MINOR_UPGRADE_DISABLED", INSTANCE,
     Disruption.MAINTENANCE_WINDOW),
    (TAGS, "copy_tags_to_snapshot", "true", "RDS_COPY_TAGS_DISABLED", INSTANCE, Disruption.NONE),
]
CLUSTER_SIMPLE = (CDEL, "deletion_protection", "true", "RDS_CLUSTER_DELETION_PROTECTION_DISABLED",
                  AURORA, Disruption.NONE)
ALL = SIMPLE + [CLUSTER_SIMPLE]
OPPOSITE = {"true": "false", "false": "true"}


def ids(cases):
    return [c[0] for c in cases]


@pytest.mark.parametrize("check,attr,value,code,text,disruption", ALL, ids=ids(ALL))
def test_insert_patch(workspace, check, attr, value, code, text, disruption):
    report = analyze(events(check), root_with(workspace, text))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == code
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == disruption
    assert f"+  {attr} = {value}\n" in patch_of(report) and patch_of(report).count("\n+") == 3
    assert report.bundle.new_files == {} and report.exit_code == 0


def test_pub_exact_patch(workspace):
    assert patch_of(analyze(events(PUB), root_with(workspace, INSTANCE))) == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -2,4 +2,6 @@\n"
        '   identifier     = "orders-db"\n'
        '   engine         = "postgres"\n'
        '   instance_class = "db.t3.micro"\n'
        "+\n"
        "+  publicly_accessible = false\n"
        " }\n"
    )


@pytest.mark.parametrize("check,attr,value,code,text,disruption", ALL, ids=ids(ALL))
def test_replaces_opposite_literal(workspace, check, attr, value, code, text, disruption):
    text = text.replace("}\n", f"  {attr} = {OPPOSITE[value]}\n}}\n", 1) if text is INSTANCE else \
        text.replace('  engine             = "aurora-postgresql"\n',
                     f'  engine             = "aurora-postgresql"\n  {attr} = {OPPOSITE[value]}\n', 1)
    patch = patch_of(analyze(events(check), root_with(workspace, text)))
    assert f"-  {attr} = {OPPOSITE[value]}\n+  {attr} = {value}\n" in patch and patch.count("\n+") == 2


@pytest.mark.parametrize("check,attr,value,code,text,disruption", ALL, ids=ids(ALL))
def test_already_compliant_is_no_change(workspace, check, attr, value, code, text, disruption):
    anchor = '  engine         = "postgres"\n' if text is INSTANCE else '  engine             = "aurora-postgresql"\n'
    report = analyze(events(check), root_with(workspace, text.replace(anchor, anchor + f"  {attr} = {value}\n", 1)))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def _with(text, line):
    anchor = '  engine         = "postgres"\n' if text is INSTANCE else '  engine             = "aurora-postgresql"\n'
    return text.replace(anchor, anchor + line, 1)


@pytest.mark.parametrize("check,attr,value,code,text,disruption", ALL, ids=ids(ALL))
def test_non_literal_lifecycle_count_ambiguous(workspace, check, attr, value, code, text, disruption):
    report = analyze(events(check), root_with(workspace, _with(text, f"  {attr} = var.flag\n")))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}

    ignore = f"  lifecycle {{\n    ignore_changes = [{attr}]\n  }}\n"
    report = analyze(events(check), root_with(workspace, _with(text, ignore)))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}

    report = analyze(events(check), root_with(workspace, _with(text, "  count = 1\n")))
    assert only(report).status == State.REFUSED and report.bundle.files == {}

    twin = text.replace('"orders"', '"x"') if False else text
    kind = "aws_db_instance" if text is INSTANCE else "aws_rds_cluster"
    key = "identifier" if text is INSTANCE else "cluster_identifier"
    ident = "orders-db" if text is INSTANCE else "orders-cluster"
    twin = f'\nresource "{kind}" "twin" {{\n  {key} = "{ident}"\n}}\n'
    report = analyze(events(check), root_with(workspace, text + twin))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("check", [PUB, MINOR, TAGS, CDEL, CENC])
def test_pass_finding_yields_no_result(workspace, check):
    report = analyze(events(check, status_code="PASS", status="Suppressed"), "absent-root")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == []


@pytest.mark.parametrize("check,attr,address,arn", [
    (PUB, "publicly_accessible", "aws_db_instance.orders", DB_ARN),
    (MINOR, "auto_minor_version_upgrade", "aws_db_instance.orders", DB_ARN),
    (TAGS, "copy_tags_to_snapshot", "aws_db_instance.orders", DB_ARN),
    (CDEL, "deletion_protection", "aws_rds_cluster.main", CLUSTER_ARN),
])
def test_state_match_by_arn(workspace, check, attr, address, arn):
    text = (INSTANCE if address.startswith("aws_db") else AURORA)
    text = text.replace('"orders-db"', "var.name").replace('"orders-cluster"', "var.cluster")
    root = root_with(workspace, text)
    assert only(analyze(events(check), root)).status == State.REFUSED
    report = analyze(events(check), root, state=state_of(address, "xyz", arn))
    assert only(report).status == State.PROPOSED and only(report).target.terraform_address == address
    assert f"+  {attr} = " in patch_of(report)


def test_pub_patches_aurora_member_not_cluster(workspace):
    report = analyze(events(PUB), root_with(workspace, AURORA))
    result = only(report)
    assert result.target.terraform_address == "aws_rds_cluster_instance.one"
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_rds_cluster_instance.one", ["update"])]
    assert patch_of(report) == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -8,4 +8,6 @@\n"
        "   cluster_identifier = aws_rds_cluster.main.id\n"
        '   instance_class     = "db.r6g.large"\n'
        "   engine             = aws_rds_cluster.main.engine\n"
        "+\n"
        "+  publicly_accessible = false\n"
        " }\n"
    )


def test_tags_refuse_aurora_member(workspace):
    report = analyze(events(TAGS), root_with(workspace, AURORA))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_minor_patches_aurora_member_itself(workspace):
    report = analyze(events(MINOR), root_with(workspace, AURORA))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "RDS_MINOR_UPGRADE_DISABLED"
    assert result.target.terraform_address == "aws_rds_cluster_instance.one"
    assert result.remediation.disruption == Disruption.MAINTENANCE_WINDOW
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
        ("aws_rds_cluster_instance.one", ["update"])]
    assert ("Aurora member aws_rds_cluster_instance.one is edited itself: "
            "auto_minor_version_upgrade is a per-instance setting.") in result.remediation.notes
    assert patch_of(report) == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -8,4 +8,6 @@\n"
        "   cluster_identifier = aws_rds_cluster.main.id\n"
        '   instance_class     = "db.r6g.large"\n'
        "   engine             = aws_rds_cluster.main.engine\n"
        "+\n"
        "+  auto_minor_version_upgrade = true\n"
        " }\n"
    )


def test_minor_aurora_member_literal_is_no_change(workspace):
    text = AURORA.replace("  engine             = aws_rds_cluster.main.engine\n",
                          "  engine             = aws_rds_cluster.main.engine\n  auto_minor_version_upgrade = true\n")
    report = analyze(events(MINOR), root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.bundle.files == {}


def test_cluster_encryption_guide(workspace):
    report = analyze(events(CENC), root_with(workspace, AURORA))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "RDS_STORAGE_UNENCRYPTED"
    assert result.remediation.impact == Impact.MIGRATION and result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert result.target.terraform_address == "aws_rds_cluster.main"
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}
    guide = report.bundle.files["migrations/rds-enc-aws_rds_cluster.main.md"]
    assert "removed {\n  from = aws_rds_cluster.main\n\n  lifecycle {\n    destroy = false\n  }\n}\n" in guide


def test_cluster_encryption_already_encrypted_is_no_change(workspace):
    text = AURORA.replace('  engine             = "aurora-postgresql"\n',
                          '  engine             = "aurora-postgresql"\n  storage_encrypted  = true\n', 1)
    report = analyze(events(CENC), root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_cluster_encryption_matches_cluster_not_member(workspace):
    # The finding names the cluster; a member with the same literal must not be picked.
    report = analyze(events(CENC, resources=[{**FAIL[4]["resources"][0], "name": "orders-db",
                                              "uid": DB_ARN}]), root_with(workspace, AURORA))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE"
