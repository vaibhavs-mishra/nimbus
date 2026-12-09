# SPDX-License-Identifier: Apache-2.0
"""NEP-TAG and RDS-CTAG: copy_tags_to_snapshot on Neptune and RDS clusters (state-only vs literal-name matching)."""
import copy
import json
import shutil
import subprocess

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.neptune import NeptuneCopyTags
from nimbus.rules.rds import RdsClusterCopyTags
from nimbus.terraform_reader import parse_file

NEP_CHECK = "neptune_cluster_copy_tags_to_snapshots"
RDS_CHECK = "rds_cluster_copy_tags_to_snapshots"
NEP_ID = "cluster-ABCDEFGHIJKLMNOPQRSTUVWXYZ"  # Prowler's `name` for the Neptune check: not the identifier
NEP_ARN = "arn:aws:rds:us-east-1:123456789012:cluster:graph-neptune"
RDS_ARN = "arn:aws:rds:us-east-1:123456789012:cluster:orders-aurora"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(NeptuneCopyTags(), RdsClusterCopyTags())


def events(filename, check, name=None):
    data = json.loads((FIXTURES / "ocsf" / filename).read_text())
    return [copy.deepcopy(e) for e in data if e["metadata"]["event_code"] == check
            and (name is None or e["resources"][0]["name"] == name)]


def nep_findings(**top):
    (event,) = events("v06_neptune_fail.json", NEP_CHECK)
    event.update(top)
    return json.dumps([event]).encode()


def rds_findings(name="orders-aurora"):
    return json.dumps(events("v06_rdscluster_fail.json", RDS_CHECK, name)).encode()


def root_with(workspace, text, extra_files=None):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
    (root / "main.tf").write_text(text)
    for name, content in (extra_files or {}).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content)
    return root


def state_of(*resources):
    """Identifier-only state; each resource is (address, id, arn)."""
    entries = []
    for address, rid, arn in resources:
        kind, name = address.rsplit(".", 1)
        entries.append({"address": address, "mode": "managed", "type": kind.split(".")[-1], "name": name,
                        "values": {"id": rid, "arn": arn}})
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": entries}}}).encode()


def module_state(module, kind, name, rid, arn):
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": module, "resources": [{
            "address": f"{module}.{kind}.{name}", "mode": "managed", "type": kind, "name": name,
            "values": {"id": rid, "arn": arn}}]}]}}}).encode()


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def nep_block(extra="", label="graph"):
    return (f'resource "aws_neptune_cluster" "{label}" {{\n  cluster_identifier = var.graph_identifier\n'
            f'  engine             = "neptune"\n{extra}}}\n')


def rds_block(extra="", label="orders", identifier="orders-aurora"):
    return (f'resource "aws_rds_cluster" "{label}" {{\n  cluster_identifier = "{identifier}"\n'
            f'  engine             = "aurora-postgresql"\n{extra}}}\n')


NEP_STATE = state_of(("aws_neptune_cluster.graph", NEP_ID, NEP_ARN))
ATTR = "copy_tags_to_snapshot"


def apply(root, patch, workspace):
    """The patched tree as `git apply` produces it (skips when git is missing)."""
    if shutil.which("git") is None:
        pytest.skip("git not available")
    patched = workspace / "patched"
    shutil.rmtree(patched, ignore_errors=True)
    shutil.copytree(root, patched)
    (workspace / "nimbus.patch").write_text(patch)
    subprocess.run(["git", "apply", str(workspace / "nimbus.patch")], cwd=patched, check=True, shell=False,
                   capture_output=True, timeout=30)
    return patched


# --- NEP-TAG: state-only ----------------------------------------------------------------------------

def test_nep_absent_attribute_is_inserted_via_state_id(workspace):
    report = analyze(nep_findings(), root_with(workspace, nep_block()), state=NEP_STATE)
    result = only(report)
    assert (result.rule_id, result.status, result.reason_code) == ("NEP-TAG", State.PROPOSED, "NEPTUNE_COPY_TAGS_DISABLED")
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert (result.target.terraform_address, result.target.match_basis) == ("aws_neptune_cluster.graph", MatchBasis.STATE_ID)
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [("aws_neptune_cluster.graph", ["update"])]
    assert any("snapshots created after" in note for note in result.remediation.notes)
    assert result.message.endswith("no cloud change was applied.")
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,6 @@\n"
        ' resource "aws_neptune_cluster" "graph" {\n   cluster_identifier = var.graph_identifier\n'
        '   engine             = "neptune"\n+\n+  copy_tags_to_snapshot = true\n }\n'
    )


def test_nep_matches_by_arn_when_id_differs(workspace):
    state = state_of(("aws_neptune_cluster.graph", "something-else", NEP_ARN))
    report = analyze(nep_findings(), root_with(workspace, nep_block()), state=state)
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID


def test_nep_false_literal_is_rewritten(workspace):
    report = analyze(nep_findings(), root_with(workspace, nep_block(f"  {ATTR} = false\n")), state=NEP_STATE)
    assert only(report).status == State.PROPOSED
    patch = report.bundle.files["nimbus.patch"]
    assert f"-  {ATTR} = false\n+  {ATTR} = true\n" in patch


def test_nep_already_true_is_no_change(workspace):
    report = analyze(nep_findings(), root_with(workspace, nep_block(f"  {ATTR} = true\n")), state=NEP_STATE)
    assert only(report).status == State.NO_CHANGE and only(report).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_nep_expression_is_refused(workspace):
    report = analyze(nep_findings(), root_with(workspace, nep_block(f"  {ATTR} = var.copy\n")), state=NEP_STATE)
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_nep_lifecycle_ignore_is_refused(workspace):
    extra = f"\n  lifecycle {{\n    ignore_changes = [{ATTR}]\n  }}\n"
    report = analyze(nep_findings(), root_with(workspace, nep_block(extra)), state=NEP_STATE)
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_nep_count_in_config_is_refused(workspace):
    report = analyze(nep_findings(), root_with(workspace, nep_block("  count = 2\n")), state=NEP_STATE)
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_nep_counted_state_instance_is_refused(workspace):
    state = json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [{
        "address": "aws_neptune_cluster.graph[0]", "mode": "managed", "type": "aws_neptune_cluster",
        "name": "graph", "index": 0, "values": {"id": NEP_ID, "arn": NEP_ARN}}]}}}).encode()
    report = analyze(nep_findings(), root_with(workspace, nep_block("  count = 2\n")), state=state)
    assert only(report).reason_code == "MULTI_INSTANCE_RESOURCE" and report.bundle.files == {}


def test_nep_needs_state_even_when_a_literal_identifier_is_declared(workspace):
    text = nep_block().replace("var.graph_identifier", '"graph-neptune"')
    report = analyze(nep_findings(), root_with(workspace, text))
    assert only(report).reason_code == "STATE_REQUIRED" and report.bundle.files == {}


@pytest.mark.parametrize("rid, arn", [
    ("cluster-OTHER", "arn:aws:rds:us-east-1:123456789012:cluster:other"),
    (NEP_ID[:-1], NEP_ARN + "-2"),  # prefixes are never matched
    (NEP_ID + "X", NEP_ARN.replace("graph", "graph-neptune")),
], ids=["different", "prefix", "extended"])
def test_nep_state_match_is_exact(workspace, rid, arn):
    state = state_of(("aws_neptune_cluster.graph", rid, arn))
    report = analyze(nep_findings(), root_with(workspace, nep_block()), state=state)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_nep_state_resource_not_declared_is_refused(workspace):
    state = state_of(("aws_neptune_cluster.gone", NEP_ID, NEP_ARN))
    report = analyze(nep_findings(), root_with(workspace, nep_block()), state=state)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_nep_two_state_resources_with_the_identifier_are_ambiguous(workspace):
    state = state_of(("aws_neptune_cluster.graph", NEP_ID, NEP_ARN), ("aws_neptune_cluster.twin", NEP_ID, NEP_ARN))
    report = analyze(nep_findings(), root_with(workspace, nep_block() + nep_block(label="twin")), state=state)
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_nep_state_of_another_resource_type_does_not_match(workspace):
    state = state_of(("aws_rds_cluster.graph", NEP_ID, NEP_ARN))
    report = analyze(nep_findings(), root_with(workspace, nep_block()), state=state)
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_nep_patch_applies_converges_and_reparses(workspace):
    fixture = workspace / "fixtures" / "terraform" / "v06_neptune_tags"
    report = analyze(nep_findings(), fixture, state=NEP_STATE)
    assert only(report).status == State.PROPOSED
    patched = apply(fixture, report.bundle.files["nimbus.patch"], workspace)
    text = (patched / "main.tf").read_text()
    (resource,) = parse_file(text, "main.tf").resources
    assert resource.address == "aws_neptune_cluster.graph" and ATTR in resource.attributes
    again = analyze(nep_findings(), patched, state=NEP_STATE)
    assert only(again).status == State.NO_CHANGE and only(again).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


# --- RDS-CTAG: literal-name matching --------------------------------------------------------------------

def test_rds_absent_attribute_is_inserted_as_the_default_is_false(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block()))
    result = only(report)
    assert (result.rule_id, result.status, result.reason_code) == (
        "RDS-CTAG", State.PROPOSED, "RDS_CLUSTER_COPY_TAGS_DISABLED")
    assert result.remediation.impact == Impact.IN_PLACE
    assert result.remediation.disruption == Disruption.MAINTENANCE_WINDOW
    assert (result.target.terraform_address, result.target.match_basis) == ("aws_rds_cluster.orders", MatchBasis.LITERAL_NAME)
    assert [(a.address, a.actions) for a in result.remediation.expected_plan] == [("aws_rds_cluster.orders", ["update"])]
    assert any("snapshots created after" in n for n in result.remediation.notes)
    assert any("apply_immediately" in n for n in result.remediation.notes)
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,4 +1,6 @@\n"
        ' resource "aws_rds_cluster" "orders" {\n   cluster_identifier = "orders-aurora"\n'
        '   engine             = "aurora-postgresql"\n+\n+  copy_tags_to_snapshot = true\n }\n'
    )


def test_rds_false_literal_is_rewritten(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block(f"  {ATTR} = false\n")))
    assert only(report).status == State.PROPOSED
    assert f"-  {ATTR} = false\n+  {ATTR} = true\n" in report.bundle.files["nimbus.patch"]


def test_rds_already_true_is_no_change(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block(f"  {ATTR} = true\n")))
    assert only(report).status == State.NO_CHANGE and only(report).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_rds_expression_is_refused(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block(f"  {ATTR} = var.copy\n")))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_rds_lifecycle_ignore_is_refused(workspace):
    extra = f"\n  lifecycle {{\n    ignore_changes = [{ATTR}]\n  }}\n"
    report = analyze(rds_findings(), root_with(workspace, rds_block(extra)))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_rds_count_is_refused(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block("  count = 2\n")))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_rds_ambiguous_literal_name(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block() + "\n" + rds_block(label="twin")))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_rds_other_identifier_does_not_match(workspace):
    report = analyze(rds_findings(), root_with(workspace, rds_block(identifier="orders-aurora-2")))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_rds_state_matches_by_arn_when_the_identifier_is_an_expression(workspace):
    text = rds_block().replace('"orders-aurora"', "var.identifier")
    state = state_of(("aws_rds_cluster.orders", "opaque", RDS_ARN))
    report = analyze(rds_findings(), root_with(workspace, text), state=state)
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID
    without = analyze(rds_findings(), root_with(workspace, text))
    assert only(without).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


@pytest.mark.parametrize("with_state", [False, True], ids=["no-state", "state"])
def test_rds_listing_of_a_neptune_cluster_is_never_edited(workspace, with_state):
    """Prowler's RDS service also lists Neptune clusters; they are declared as aws_neptune_cluster."""
    fixture = workspace / "fixtures" / "terraform" / "v06_rdscluster_tags"
    state = state_of(("aws_neptune_cluster.graph", NEP_ID, NEP_ARN)) if with_state else None
    report = analyze(rds_findings("graph-neptune"), fixture, state=state)
    assert only(report).status == State.REFUSED and only(report).reason_code == "NO_MATCHING_RESOURCE"
    assert report.bundle.files == {}


def test_rds_neptune_listing_does_not_block_the_aurora_cluster(workspace):
    fixture = workspace / "fixtures" / "terraform" / "v06_rdscluster_tags"
    both = json.dumps(events("v06_rdscluster_fail.json", RDS_CHECK)).encode()
    report = analyze(both, fixture)
    assert [(r.finding.resource_name, r.status) for r in report.results] == [
        ("orders-aurora", State.PROPOSED), ("graph-neptune", State.REFUSED)]
    assert report.exit_code == 2
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("+  copy_tags_to_snapshot = true") == 1
    assert patch.count("@@") == 2 and "graph-neptune" not in patch.split("@@")[-1]


def test_rds_patch_applies_converges_and_reparses(workspace):
    fixture = workspace / "fixtures" / "terraform" / "v06_rdscluster_tags"
    report = analyze(rds_findings(), fixture)
    patched = apply(fixture, report.bundle.files["nimbus.patch"], workspace)
    text = (patched / "main.tf").read_text()
    declared = {r.address: r for r in parse_file(text, "main.tf").resources}
    assert ATTR in declared["aws_rds_cluster.orders"].attributes
    assert ATTR not in declared["aws_neptune_cluster.graph"].attributes
    again = analyze(rds_findings(), patched)
    assert only(again).status == State.NO_CHANGE and only(again).reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert again.bundle.files == {}


# --- modules: one instantiation is patched, two are a guide --------------------------------------------

MODULE_BODY = {
    "modules/db/main.tf": 'resource "aws_rds_cluster" "this" {\n  cluster_identifier = "orders-aurora"\n'
                          '  engine             = "aurora-postgresql"\n}\n',
}


def test_rds_module_instantiated_once_is_patched(workspace):
    root = root_with(workspace, 'module "db" {\n  source = "./modules/db"\n}\n', MODULE_BODY)
    report = analyze(rds_findings(), root)
    result = only(report)
    assert result.status == State.PROPOSED and result.target.terraform_address == "module.db.aws_rds_cluster.this"
    assert "modules/db/main.tf" in report.bundle.files["nimbus.patch"]


def test_rds_module_called_twice_is_ambiguous_by_literal_name(workspace):
    text = 'module "a" {\n  source = "./modules/db"\n}\n\nmodule "b" {\n  source = "./modules/db"\n}\n'
    report = analyze(rds_findings(), root_with(workspace, text, MODULE_BODY))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_rds_module_called_twice_gives_a_guide_through_state(workspace):
    text = 'module "a" {\n  source = "./modules/db"\n}\n\nmodule "b" {\n  source = "./modules/db"\n}\n'
    state = module_state("module.a", "aws_rds_cluster", "this", "opaque", RDS_ARN)
    report = analyze(rds_findings(), root_with(workspace, text, MODULE_BODY), state=state)
    result = only(report)
    assert (result.status, result.reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert result.remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}


def test_nep_module_instantiated_once_is_patched_through_state(workspace):
    body = {"modules/g/main.tf": 'resource "aws_neptune_cluster" "this" {\n  cluster_identifier = var.id\n}\n'}
    root = root_with(workspace, 'module "g" {\n  source = "./modules/g"\n}\n', body)
    state = module_state("module.g", "aws_neptune_cluster", "this", NEP_ID, NEP_ARN)
    report = analyze(nep_findings(), root, state=state)
    assert only(report).status == State.PROPOSED
    assert only(report).target.terraform_address == "module.g.aws_neptune_cluster.this"
    assert "modules/g/main.tf" in report.bundle.files["nimbus.patch"]


def test_nep_module_called_twice_gives_a_guide_through_state(workspace):
    body = {"modules/g/main.tf": 'resource "aws_neptune_cluster" "this" {\n  cluster_identifier = var.id\n}\n'}
    text = 'module "a" {\n  source = "./modules/g"\n}\n\nmodule "b" {\n  source = "./modules/g"\n}\n'
    state = module_state("module.a", "aws_neptune_cluster", "this", NEP_ID, NEP_ARN)
    report = analyze(nep_findings(), root_with(workspace, text, body), state=state)
    assert (only(report).status, only(report).reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert "nimbus.patch" not in report.bundle.files
