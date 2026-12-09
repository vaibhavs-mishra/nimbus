# SPDX-License-Identifier: Apache-2.0
"""RS-PUB, RS-UPG, EC-BAK, EC-MINOR, DOC-BAK, DOC-DEL, NEP-BAK, NEP-DEL: patches, no-ops, refusals, state matching."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.documentdb import DocDbBackup, DocDbDeletionProtection
from nimbus.rules.elasticache import ElasticacheBackup, ElasticacheMinorUpgrade
from nimbus.rules.neptune import NeptuneBackup, NeptuneDeletionProtection
from nimbus.rules.redshift import RedshiftNoPublicAccess, RedshiftVersionUpgrade

RS_ARN = "arn:aws:redshift:us-east-1:123456789012:cluster:analytics-rs"
EC_ARN = "arn:aws:elasticache:us-east-1:123456789012:replicationgroup:sessions-cache"
DOC_ARN = "arn:aws:rds:us-east-1:123456789012:cluster:orders-docdb"
NEP_ARN = "arn:aws:rds:us-east-1:123456789012:cluster:graph-neptune"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(RedshiftNoPublicAccess(), RedshiftVersionUpgrade(), ElasticacheBackup(), ElasticacheMinorUpgrade(),
              DocDbBackup(), DocDbDeletionProtection(), NeptuneBackup(), NeptuneDeletionProtection())


def findings(code, **fields):
    events = json.loads((FIXTURES / "ocsf" / "v04_data_fail.json").read_text())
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


# key: (check, rule id, type, label, identifier attribute, identifier, ARN, reason, disruption, attribute,
#       failing value, fixed value, compliant value, drift-refusing (absent attribute refuses))
CASES = {
    "rs-pub": ("redshift_cluster_public_access", "RS-PUB", "aws_redshift_cluster", "rs", "cluster_identifier",
               "analytics-rs", RS_ARN, "REDSHIFT_PUBLICLY_ACCESSIBLE", Disruption.CLIENT_IMPACT,
               "publicly_accessible", "true", "false", "false", False),
    "rs-upg": ("redshift_cluster_automatic_upgrades", "RS-UPG", "aws_redshift_cluster", "rs", "cluster_identifier",
               "analytics-rs", RS_ARN, "REDSHIFT_VERSION_UPGRADE_DISABLED", Disruption.MAINTENANCE_WINDOW,
               "allow_version_upgrade", "false", "true", "true", True),
    "ec-bak": ("elasticache_redis_cluster_backup_enabled", "EC-BAK", "aws_elasticache_replication_group", "rg",
               "replication_group_id", "sessions-cache", EC_ARN, "ELASTICACHE_BACKUP_DISABLED", Disruption.NONE,
               "snapshot_retention_limit", "0", "7", "7", False),
    "ec-minor": ("elasticache_redis_cluster_auto_minor_version_upgrades", "EC-MINOR",
                 "aws_elasticache_replication_group", "rg", "replication_group_id", "sessions-cache", EC_ARN,
                 "ELASTICACHE_MINOR_UPGRADE_DISABLED", Disruption.MAINTENANCE_WINDOW,
                 "auto_minor_version_upgrade", "false", "true", "true", False),
    "doc-bak": ("documentdb_cluster_backup_enabled", "DOC-BAK", "aws_docdb_cluster", "d", "cluster_identifier",
                "orders-docdb", DOC_ARN, "DOCDB_BACKUP_RETENTION_SHORT", Disruption.NONE,
                "backup_retention_period", "1", "7", "7", False),
    "doc-del": ("documentdb_cluster_deletion_protection", "DOC-DEL", "aws_docdb_cluster", "d", "cluster_identifier",
                "orders-docdb", DOC_ARN, "DOCDB_DELETION_PROTECTION_DISABLED", Disruption.NONE,
                "deletion_protection", "false", "true", "true", False),
    "nep-bak": ("neptune_cluster_backup_enabled", "NEP-BAK", "aws_neptune_cluster", "n", "cluster_identifier",
                "graph-neptune", NEP_ARN, "NEPTUNE_BACKUP_RETENTION_SHORT", Disruption.NONE,
                "backup_retention_period", "1", "7", "7", False),
    "nep-del": ("neptune_cluster_deletion_protection", "NEP-DEL", "aws_neptune_cluster", "n", "cluster_identifier",
                "graph-neptune", NEP_ARN, "NEPTUNE_DELETION_PROTECTION_DISABLED", Disruption.NONE,
                "deletion_protection", "false", "true", "true", False),
}
DRIFT = [case for case in CASES if CASES[case][13]]
INSERTED = [case for case in CASES if not CASES[case][13]]


def block(case, extra="", label=None, identifier=None, with_failing=False):
    _, _, rtype, lbl, id_attr, literal, *_ = CASES[case]
    attr, failing = CASES[case][9], CASES[case][10]
    body = f"  {attr} = {failing}\n" if with_failing else ""
    return (f'resource "{rtype}" "{label or lbl}" {{\n  {id_attr} = "{identifier or literal}"\n'
            f"{body}{extra}}}\n")


def attr_line(case, value):
    return f"  {CASES[case][9]} = {value}\n"


@pytest.mark.parametrize("case", CASES)
def test_inplace_patch_replaces_failing_literal(workspace, case):
    code, rule_id, rtype, label, id_attr, literal, _, reason, disruption, attr, failing, fixed, _, _ = CASES[case]
    report = analyze(findings(code), root_with(workspace, block(case, with_failing=True)))
    result = only(report)
    assert result.rule_id == rule_id and result.status == State.PROPOSED and result.reason_code == reason
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == disruption
    assert result.target.terraform_address == f"{rtype}.{label}"
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [(f"{rtype}.{label}", ["update"])]
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,4 @@\n"
        f' resource "{rtype}" "{label}" {{\n   {id_attr} = "{literal}"\n'
        f"-  {attr} = {failing}\n+  {attr} = {fixed}\n }}\n"
    )
    assert result.message.endswith("no cloud change was applied.")
    assert result.remediation.notes


@pytest.mark.parametrize("case", INSERTED)
def test_absent_attribute_is_inserted(workspace, case):
    code, _, rtype, label, id_attr, literal, *_, attr, _, fixed, _, _ = CASES[case]
    report = analyze(findings(code), root_with(workspace, block(case)))
    assert only(report).status == State.PROPOSED
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,5 @@\n"
        f' resource "{rtype}" "{label}" {{\n   {id_attr} = "{literal}"\n'
        f"+\n+  {attr} = {fixed}\n }}\n"
    )


def test_rs_pub_absent_attribute_is_made_explicit_for_provider_v5(workspace):
    """v5 defaults publicly_accessible to true, v6 to false: an absent attribute proves nothing (B01)."""
    report = analyze(findings(CASES["rs-pub"][0]), root_with(workspace, block("rs-pub")))
    result = only(report)
    assert result.reason_code == "REDSHIFT_PUBLICLY_ACCESSIBLE"
    assert any("true on AWS provider v5" in note for note in result.remediation.notes)
    declared = analyze(findings(CASES["rs-pub"][0]), root_with(workspace, block("rs-pub", with_failing=True)))
    assert not any("provider v5" in note for note in only(declared).remediation.notes)


@pytest.mark.parametrize("case", DRIFT)
def test_absent_attribute_is_drift(workspace, case):
    """The provider default already passes the check, so the live setting differs from Terraform."""
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case)))
    result = only(report)
    assert result.reason_code == "DRIFT_DETECTED" and report.bundle.files == {}
    assert CASES[case][9] in result.message


@pytest.mark.parametrize("case", CASES)
def test_already_compliant(workspace, case):
    extra = attr_line(case, CASES[case][12])
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, extra)))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_expression_refused(workspace, case):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, attr_line(case, "var.value"))))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_lifecycle_ignore_refused(workspace, case):
    extra = f"\n  lifecycle {{\n    ignore_changes = [{CASES[case][9]}]\n  }}\n"
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, extra, with_failing=True)))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_count_refused(workspace, case):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, "  count = 2\n", with_failing=True)))
    result = only(report)
    assert result.status == State.REFUSED and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_ambiguous(workspace, case):
    text = block(case, with_failing=True) + "\n" + block(case, label="twin", with_failing=True)
    report = analyze(findings(CASES[case][0]), root_with(workspace, text))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


@pytest.mark.parametrize("case", CASES)
def test_pass_finding_suppressed(workspace, case):
    data = findings(CASES[case][0], status_code="PASS", status="Suppressed")
    report = analyze(data, root_with(workspace, block(case, with_failing=True)))
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"


@pytest.mark.parametrize("case", CASES)
def test_state_match_by_arn(workspace, case):
    rtype, label, id_attr, arn = CASES[case][2], CASES[case][3], CASES[case][4], CASES[case][6]
    text = block(case, with_failing=True).replace(f'{id_attr} = "{CASES[case][5]}"', f"{id_attr} = var.identifier")
    report = analyze(findings(CASES[case][0]), root_with(workspace, text),
                     state=state_of(f"{rtype}.{label}", "opaque-id", arn))
    result = only(report)
    assert result.status == State.PROPOSED and result.target.match_basis == MatchBasis.STATE_ID
    assert f"+  {CASES[case][9]} = {CASES[case][11]}\n" in report.bundle.files["nimbus.patch"]


@pytest.mark.parametrize("case", CASES)
def test_identifier_mismatch_does_not_match(workspace, case):
    report = analyze(findings(CASES[case][0]),
                     root_with(workspace, block(case, with_failing=True, identifier="other-cluster")))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


# --- backup retention: only lengthened ----------------------------------------------------------------

BACKUP = ["ec-bak", "doc-bak", "nep-bak"]


@pytest.mark.parametrize("case", BACKUP)
@pytest.mark.parametrize("value", ["10", "7", '"14"'])
def test_backup_is_never_shortened(workspace, case, value):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, attr_line(case, value))))
    result = only(report)
    assert result.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


@pytest.mark.parametrize("case", BACKUP)
@pytest.mark.parametrize("value", ["3", "0", '"5"'])
def test_backup_below_threshold_is_raised_to_seven(workspace, case, value):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, attr_line(case, value))))
    patch = report.bundle.files["nimbus.patch"]
    assert only(report).status == State.PROPOSED
    assert f"+  {CASES[case][9]} = 7\n" in patch and f"-  {CASES[case][9]} = {value}\n" in patch


@pytest.mark.parametrize("case", BACKUP)
def test_backup_non_numeric_string_refused(workspace, case):
    report = analyze(findings(CASES[case][0]), root_with(workspace, block(case, attr_line(case, '"many"'))))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


# --- EC-MINOR: the provider has no default, so an absent attribute is simply inserted ---------------

def test_ec_minor_absent_is_not_drift(workspace):
    report = analyze(findings(CASES["ec-minor"][0]), root_with(workspace, block("ec-minor")))
    assert only(report).status == State.PROPOSED and only(report).reason_code == "ELASTICACHE_MINOR_UPGRADE_DISABLED"


# --- drift rules: the check FAILs although the declared/default value passes -----------------------

@pytest.mark.parametrize("case", DRIFT)
def test_drift_writes_nothing_even_with_state(workspace, case):
    rtype, label, arn = CASES[case][2], CASES[case][3], CASES[case][6]
    text = block(case).replace(f'cluster_identifier = "{CASES[case][5]}"', "cluster_identifier = var.identifier")
    report = analyze(findings(CASES[case][0]), root_with(workspace, text),
                     state=state_of(f"{rtype}.{label}", "opaque-id", arn))
    assert only(report).reason_code == "DRIFT_DETECTED" and report.bundle.files == {}
