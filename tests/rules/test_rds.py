# SPDX-License-Identifier: Apache-2.0
"""RDS-DEL, RDS-BAK and RDS-ENC: matching, Aurora resolution, patches, refusals and guides."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.rds import (
    RdsBackupEnabled,
    RdsDeletionProtection,
    RdsStorageEncrypted,
)

FAIL = json.loads((FIXTURES / "ocsf/rds_instance_fail.json").read_text())
DEL, BAK, ENC = "rds_instance_deletion_protection", "rds_instance_backup_enabled", "rds_instance_storage_encrypted"
ARN = "arn:aws:rds:eu-west-1:123456789012:db:orders-db"

PLAIN = '''resource "aws_db_instance" "orders" {
  identifier     = "orders-db"
  engine         = "postgres"
  instance_class = "db.t3.micro" # demo size

  backup_retention_period = 0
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
def rds_rules(use_rules):
    use_rules(RdsDeletionProtection(), RdsBackupEnabled(), RdsStorageEncrypted())


def events(*checks, name="orders-db", uid=ARN, **fields):
    out = []
    for check in checks:
        event = copy.deepcopy(next(e for e in FAIL if e["metadata"]["event_code"] == check))
        event["resources"][0].update(name=name, uid=uid)
        event.update(fields)
        out.append(event)
    return json.dumps(out).encode()


def root_with(workspace, text, name="main.tf"):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text)
    return root


def state_of(*resources):
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": address.split(".")[-2], "name": address.split(".")[-1],
         **({"index": index} if index is not None else {}), "values": {"id": rid, "arn": arn}}
        for address, rid, arn, index in resources
    ]}}}).encode()


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def test_fixture_plain_instance_patch_and_guide(workspace):
    root = root_with(workspace, PLAIN)
    report = analyze("fixtures/ocsf/rds_instance_fail.json", root)
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -3,5 +3,7 @@\n"
        '   engine         = "postgres"\n'
        '   instance_class = "db.t3.micro" # demo size\n'
        " \n"
        "-  backup_retention_period = 0\n"
        "+  backup_retention_period = 7\n"
        "+\n"
        "+  deletion_protection = true\n"
        " }\n"
    )
    dele, bak, enc = report.results
    assert [r.rule_id for r in report.results] == ["RDS-DEL", "RDS-BAK", "RDS-ENC"]
    assert dele.remediation.impact == Impact.IN_PLACE and dele.remediation.disruption == Disruption.NONE
    assert dele.target.match_basis == MatchBasis.LITERAL_NAME
    assert [(a.address, a.actions) for a in dele.remediation.expected_plan] == [
        ("aws_db_instance.orders", ["update"])]
    assert bak.remediation.disruption == Disruption.MAINTENANCE_WINDOW
    assert any("maintenance window" in n for n in bak.remediation.notes)
    assert enc.remediation.impact == Impact.MIGRATION and enc.remediation.redeploy_required
    assert enc.remediation.expected_plan == []
    assert enc.artifacts == ["migrations/rds-enc-aws_db_instance.orders.md"]
    assert dele.artifacts == bak.artifacts == ["nimbus.patch"]
    assert report.summary.proposed == 2 and report.summary.migration == 1


def test_deletion_protection_insert(workspace):
    report = analyze(events(DEL), root_with(workspace, PLAIN))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -4,4 +4,6 @@\n"
        '   instance_class = "db.t3.micro" # demo size\n'
        " \n"
        "   backup_retention_period = 0\n"
        "+\n"
        "+  deletion_protection = true\n"
        " }\n"
    )
    assert any("destroy or replacement" in n for n in only(report).remediation.notes)


def test_deletion_protection_replaces_false_literal(workspace):
    text = PLAIN.replace("  backup_retention_period = 0\n", "  deletion_protection = false\n")
    report = analyze(events(DEL), root_with(workspace, text))
    patch = report.bundle.files["nimbus.patch"]
    assert "-  deletion_protection = false\n+  deletion_protection = true\n" in patch
    assert patch.count("\n+") == 2  # `+++ b/main.tf` and the one replaced line


def test_deletion_protection_already_true_is_no_change(workspace):
    text = PLAIN.replace("  backup_retention_period = 0\n", "  deletion_protection = true\n")
    report = analyze(events(DEL), root_with(workspace, text))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {} and report.exit_code == 0


@pytest.mark.parametrize("value", ["1", "14", '"5"'])
def test_backup_already_enabled_is_no_change(workspace, value):
    text = PLAIN.replace("backup_retention_period = 0", f"backup_retention_period = {value}")
    report = analyze(events(BAK), root_with(workspace, text))
    result = only(report)
    assert result.status == State.NO_CHANGE and result.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert result.target.terraform_address == "aws_db_instance.orders"
    assert report.bundle.files == {}


def test_backup_inserted_when_absent(workspace):
    text = PLAIN.replace("\n  backup_retention_period = 0\n", "")
    report = analyze(events(BAK), root_with(workspace, text))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -2,4 +2,6 @@\n"
        '   identifier     = "orders-db"\n'
        '   engine         = "postgres"\n'
        '   instance_class = "db.t3.micro" # demo size\n'
        "+\n"
        "+  backup_retention_period = 7\n"
        " }\n"
    )


@pytest.mark.parametrize("value,disruption", [
    ("true", Disruption.CLIENT_IMPACT), ("var.now", Disruption.CLIENT_IMPACT), ("false", Disruption.MAINTENANCE_WINDOW),
])
def test_backup_disruption_follows_apply_immediately(workspace, value, disruption):
    text = PLAIN.replace("  backup_retention_period = 0\n", f"  backup_retention_period = 0\n  apply_immediately = {value}\n")
    result = only(analyze(events(BAK), root_with(workspace, text)))
    assert result.status == State.PROPOSED and result.remediation.disruption == disruption


def test_backup_non_literal_refuses(workspace):
    text = PLAIN.replace("backup_retention_period = 0", "backup_retention_period = var.retention")
    report = analyze(events(BAK), root_with(workspace, text))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.exit_code == 2
    assert report.bundle.files == {}


@pytest.mark.parametrize("ignored", ["[deletion_protection]", "all", "[tags, deletion_protection]"])
def test_ignore_changes_refuses(workspace, ignored):
    text = PLAIN.replace("}\n", f"\n  lifecycle {{\n    ignore_changes = {ignored}\n  }}\n}}\n")
    report = analyze(events(DEL), root_with(workspace, text))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_count_refuses_literal_and_state(workspace):
    text = PLAIN.replace('  identifier     = "orders-db"\n', '  count          = 1\n  identifier     = "orders-db"\n')
    root = root_with(workspace, text)
    assert only(analyze(events(DEL), root)).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    state = state_of(("aws_db_instance.orders[0]", "db-ABC", ARN, 0))
    assert only(analyze(events(DEL), root, state=state)).reason_code == "MULTI_INSTANCE_RESOURCE"


@pytest.mark.parametrize("extra", [
    'resource "aws_db_instance" "copy" {\n  identifier = "orders-db"\n}\n',
    'resource "aws_rds_cluster_instance" "copy" {\n  identifier         = "orders-db"\n'
    '  cluster_identifier = "orders-cluster"\n}\n',
])
def test_ambiguous_identifiers_refuse(workspace, extra):
    report = analyze(events(DEL, BAK), root_with(workspace, PLAIN + "\n" + extra))
    assert [r.reason_code for r in report.results] == ["AMBIGUOUS_RESOURCE"] * 2
    assert report.status == State.REFUSED and report.bundle.files == {}


def test_unknown_identifier_of_other_type_refuses(workspace):
    extra = ('resource "aws_rds_cluster_instance" "x" {\n  identifier         = var.name\n'
             '  cluster_identifier = "c"\n}\n')
    report = analyze(events(DEL), root_with(workspace, PLAIN + "\n" + extra))
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_no_matching_database_refuses(workspace):
    report = analyze(events(DEL, name="other-db", uid="arn:aws:rds:eu-west-1:123456789012:db:other-db"),
                     root_with(workspace, PLAIN))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE"


@pytest.mark.parametrize("filename,status", [("pass", "PASS"), ("suppressed", "FAIL")])
def test_pass_and_suppressed_need_no_root(workspace, filename, status):
    data = events(DEL, BAK, ENC, status_code=status, status="Suppressed" if filename == "suppressed" else "New")
    report = analyze(data, "absent-root")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == []


def test_state_match_with_computed_identifier(workspace):
    text = PLAIN.replace('identifier     = "orders-db"', 'identifier     = "${var.env}-db"')
    root = root_with(workspace, text)
    assert only(analyze(events(DEL), root)).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    state = state_of(("aws_db_instance.orders", "db-ABCDEFGHIJ", ARN, None))
    report = analyze(events(DEL), root, state=state)
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert "+  deletion_protection = true\n" in report.bundle.files["nimbus.patch"]


def test_state_match_wins_over_unknown_other_type(workspace):
    extra = ('resource "aws_rds_cluster_instance" "x" {\n  count              = 2\n  identifier         = "m"\n'
             '  cluster_identifier = "c"\n}\n')
    state = state_of(("aws_db_instance.orders", "db-ABCDEFGHIJ", ARN, None))
    result = only(analyze(events(DEL), root_with(workspace, PLAIN + "\n" + extra), state=state))
    assert result.status == State.PROPOSED and result.target.terraform_address == "aws_db_instance.orders"


def test_state_naming_both_types_is_ambiguous(workspace):
    state = state_of(("aws_db_instance.orders", "a", ARN, None), ("aws_rds_cluster_instance.one", "b", ARN, None))
    report = analyze(events(DEL), root_with(workspace, PLAIN), state=state)
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE"


def test_aurora_member_deletion_protection_on_cluster(workspace):
    report = analyze(events(DEL, BAK), root_with(workspace, AURORA))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,6 +1,9 @@\n"
        ' resource "aws_rds_cluster" "main" {\n'
        '   cluster_identifier = "orders-cluster"\n'
        '   engine             = "aurora-postgresql"\n'
        "+\n"
        "+  deletion_protection     = true\n"
        "+  backup_retention_period = 7\n"
        " }\n"
        " \n"
        ' resource "aws_rds_cluster_instance" "one" {\n'
    )
    for result in report.results:
        assert result.target.terraform_address == "aws_rds_cluster.main"
        assert result.remediation.notes[0].startswith("Aurora member aws_rds_cluster_instance.one resolves to")
        assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [
            ("aws_rds_cluster.main", ["update"])]


@pytest.mark.parametrize("reference", ['"orders-cluster"', "aws_rds_cluster.main.cluster_identifier"])
def test_aurora_member_cluster_by_literal_or_attribute(workspace, reference):
    text = AURORA.replace("cluster_identifier = aws_rds_cluster.main.id", f"cluster_identifier = {reference}")
    report = analyze(events(DEL), root_with(workspace, text))
    assert only(report).target.terraform_address == "aws_rds_cluster.main"
    assert "+  deletion_protection = true\n" in report.bundle.files["nimbus.patch"]


@pytest.mark.parametrize("reference", [
    "var.cluster", "aws_rds_cluster.missing.id", "aws_rds_cluster.main.arn", '"other-cluster"',
    "aws_rds_cluster.main[0].id", None,
])
def test_aurora_member_unresolved_cluster_refuses(workspace, reference):
    line = "  cluster_identifier = aws_rds_cluster.main.id\n"
    text = AURORA.replace(line, f"  cluster_identifier = {reference}\n" if reference else "")
    report = analyze(events(DEL), root_with(workspace, text))
    assert only(report).reason_code == "UNRESOLVED_CLUSTER" and report.bundle.files == {}


def test_aurora_cluster_with_count_refuses(workspace):
    text = AURORA.replace('  cluster_identifier = "orders-cluster"\n',
                          '  count              = 1\n  cluster_identifier = "orders-cluster"\n')
    text = text.replace("aws_rds_cluster.main.id", '"orders-cluster"')
    report = analyze(events(DEL), root_with(workspace, text))
    assert only(report).reason_code == "UNRESOLVED_CLUSTER"


def test_aurora_backup_compliant_cluster_is_no_change(workspace):
    text = AURORA.replace('  engine             = "aurora-postgresql"\n',
                          '  engine             = "aurora-postgresql"\n  backup_retention_period = 1\n', 1)
    result = only(analyze(events(BAK), root_with(workspace, text)))
    assert result.status == State.NO_CHANGE and result.target.terraform_address == "aws_rds_cluster.main"


def test_encryption_guide_for_instance(workspace):
    report = analyze(events(ENC), root_with(workspace, PLAIN))
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "RDS_STORAGE_UNENCRYPTED"
    assert result.remediation.impact == Impact.MIGRATION and result.remediation.redeploy_required
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}
    guide = report.bundle.files["migrations/rds-enc-aws_db_instance.orders.md"]
    assert "Option A" in guide and "Option B" in guide
    assert f"blue/green deployment for `{ARN}` with `TargetKmsKeyId`" in guide
    assert "[INFERENCE" in guide and "renamed `orders-db-old1`" in guide
    assert ('resource "aws_db_snapshot_copy" "orders_encrypted" {\n'
            "  source_db_snapshot_identifier = aws_db_snapshot.orders_pre_encryption.db_snapshot_arn\n"
            '  target_db_snapshot_identifier = "orders-db-encrypted"\n'
            '  kms_key_id                    = "<KMS key ARN>"\n}\n') in guide
    assert 'resource "aws_db_instance" "orders_encrypted" {\n  identifier             = "orders-db-encrypted"\n' in guide
    assert ("```hcl\nremoved {\n  from = aws_db_instance.orders\n\n  lifecycle {\n    destroy = false\n  }\n}\n```"
            in guide)
    assert "prevent_destroy = true" in guide
    assert report.summary.migration == 1 and report.summary.proposed == 0


def test_encryption_guide_for_aurora_member_targets_cluster(workspace):
    report = analyze(events(ENC), root_with(workspace, AURORA))
    result = only(report)
    assert result.target.terraform_address == "aws_rds_cluster.main"
    guide = report.bundle.files["migrations/rds-enc-aws_rds_cluster.main.md"]
    assert "Encrypt Aurora cluster `orders-cluster`" in guide
    assert 'resource "aws_db_cluster_snapshot" "main_pre_encryption" {' in guide
    assert "  instance_class     = aws_rds_cluster_instance.one.instance_class\n" in guide
    for address in ("aws_rds_cluster.main", "aws_rds_cluster_instance.one"):
        assert f"removed {{\n  from = {address}\n\n  lifecycle {{\n    destroy = false\n  }}\n}}\n" in guide
    assert "nimbus.patch" not in report.bundle.files


EVIL_NAME = 'app-${file("~/.aws/credentials")}'


def test_encryption_guide_never_echoes_unsafe_finding_name(workspace):
    text = PLAIN.replace('identifier     = "orders-db"', "identifier     = var.db_name")
    state = state_of(("aws_db_instance.orders", "db-ABCDEFGHIJ", ARN, None))
    report = analyze(events(ENC, name=EVIL_NAME), root_with(workspace, text), state=state)
    assert only(report).target.match_basis == MatchBasis.STATE_ID
    guide = report.bundle.files["migrations/rds-enc-aws_db_instance.orders.md"]
    assert "credentials" not in guide and "${" not in guide
    assert '  db_snapshot_identifier = "<DB identifier>-pre-encryption"\n' in guide
    assert f"blue/green deployment for `{ARN}`" in guide


def test_encryption_guide_prefers_config_literal_identifier(workspace):
    state = state_of(("aws_db_instance.orders", "db-ABCDEFGHIJ", ARN, None))
    report = analyze(events(ENC, name=EVIL_NAME), root_with(workspace, PLAIN), state=state)
    guide = report.bundle.files["migrations/rds-enc-aws_db_instance.orders.md"]
    assert "credentials" not in guide
    assert '  db_snapshot_identifier = "orders-db-pre-encryption"\n' in guide


@pytest.mark.parametrize("uid", [
    "arn:aws:rds:eu-west-1:123456789012:db:orders-db` # injected",  # control chars are refused by the adapter
    'arn:aws:rds:eu-west-1:123456789012:db:${file("x")}',
    "not-an-arn",
])
def test_encryption_guide_drops_unsafe_arn(workspace, uid):
    report = analyze(events(ENC, uid=uid), root_with(workspace, PLAIN))
    guide = report.bundle.files["migrations/rds-enc-aws_db_instance.orders.md"]
    assert "injected" not in guide and "${" not in guide and "not-an-arn" not in guide
    assert "blue/green deployment for the DB instance `orders-db` with" in guide


@pytest.mark.parametrize("literal", ['"bad\\"name"', '"has space"', '"9starts-with-digit"'])
def test_cluster_guide_drops_unsafe_cluster_identifier(workspace, literal):
    text = AURORA.replace('cluster_identifier = "orders-cluster"', f"cluster_identifier = {literal}")
    report = analyze(events(ENC), root_with(workspace, text))
    guide = report.bundle.files["migrations/rds-enc-aws_rds_cluster.main.md"]
    assert "Encrypt Aurora cluster `<cluster identifier>`" in guide
    assert '"<cluster identifier>-encrypted"' in guide
    assert "bad" not in guide and "has space" not in guide and "9starts" not in guide


def test_unresolved_cluster_message_omits_literal(workspace):
    text = AURORA.replace("cluster_identifier = aws_rds_cluster.main.id", 'cluster_identifier = "evil`name"')
    result = only(analyze(events(DEL), root_with(workspace, text)))
    assert result.reason_code == "UNRESOLVED_CLUSTER" and "evil" not in result.message


def test_encryption_declared_is_no_change(workspace):
    text = PLAIN.replace("  backup_retention_period = 0\n", "  storage_encrypted = true\n")
    report = analyze(events(ENC), root_with(workspace, text))
    result = only(report)
    assert result.status == State.NO_CHANGE and result.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert "replaces it" in result.message and report.bundle.files == {}


def test_module_instance_guide_uses_full_address(workspace):
    root = root_with(workspace, 'module "db" {\n  source = "./modules/db"\n}\n')
    (root / "modules/db").mkdir(parents=True)
    (root / "modules/db/main.tf").write_text(PLAIN)
    report = analyze(events(ENC, DEL), root)
    enc, dele = report.results
    guide = report.bundle.files["migrations/rds-enc-module.db.aws_db_instance.orders.md"]
    assert "from = module.db.aws_db_instance.orders\n" in guide
    assert "db_instance_identifier = aws_db_instance.orders.identifier\n" in guide
    assert "the module directory `modules/db`" in guide
    assert dele.target.terraform_address == "module.db.aws_db_instance.orders"
    assert report.bundle.files["nimbus.patch"].startswith("--- a/modules/db/main.tf\n+++ b/modules/db/main.tf\n")
