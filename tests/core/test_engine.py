# SPDX-License-Identifier: Apache-2.0
"""Engine merge, conflict, allowlist and migration behaviour with synthetic rules."""
import json
import os
import subprocess

import pytest

from nimbus.engine import analyze, run_analysis
from nimbus.errors import NimbusError
from nimbus.impact import CREATABLE, FORCE_NEW, IN_PLACE
from nimbus.models import Impact, State
from nimbus.rules import registry
from nimbus.rules.base import (
    MigrationGuide,
    NewResource,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    migration_guide,
    target_of,
)
from nimbus.terraform_reader import TerraformIndex, parse_file
from nimbus.validation import check_format

CHECK = "fake_check"
DB_TF = ('resource "aws_db_instance" "a" {\n  identifier = "db-a"\n}\n\n'
         'resource "aws_db_instance" "b" {\n  identifier          = "db-b"\n  deletion_protection = true\n}\n')


def event(name, check=CHECK, status="FAIL"):
    return {"class_uid": 2004, "metadata": {"event_code": check}, "status_code": status,
            "resources": [{"name": name}]}


class FakeRule(PerFindingRule):
    rule_id = "FAKE"
    title = "fake"
    check_ids = frozenset({CHECK})

    def __init__(self, decide):
        self.decide = decide

    def remediate(self, finding, ctx: RuleContext):
        db, basis = match_resource(ctx, finding, "aws_db_instance", "identifier")
        return self.decide(self, finding, db, target_of(db, basis))


def setup(workspace, monkeypatch, decide, tf=DB_TF):
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    monkeypatch.setattr("nimbus.engine.RULES", (FakeRule(decide),))
    monkeypatch.setattr("nimbus.engine.SUPPORTED_CHECKS", frozenset({CHECK}))
    return root


def run(root, *events):
    return analyze(json.dumps(list(events)).encode(), root)


def set_attr(path, value, impact=Impact.IN_PLACE):
    def decide(rule, finding, db, target):
        return rule.proposed((finding,), target, impact, "FAKE_FIX", "fake",
                             edits=(SetAttribute(db, path, value),))
    return decide


def test_two_findings_one_resource_merge_into_one_hunk(workspace, monkeypatch):
    def decide(rule, finding, db, target):
        path, value = (("deletion_protection",), "true") if finding.finding_uid == "one" \
            else (("backup_retention_period",), "7")
        return rule.proposed((finding,), target, Impact.IN_PLACE, "FAKE_FIX", "fake",
                             edits=(SetAttribute(db, path, value),))
    root = setup(workspace, monkeypatch, decide)
    report = run(root, *({**event("db-a"), "finding_info": {"uid": uid}} for uid in ("one", "two")))
    assert report.status == State.PROPOSED and report.exit_code == 0
    patch = report.bundle.files["nimbus.patch"]
    assert patch.count("@@ ") == 1
    assert "+  deletion_protection     = true\n+  backup_retention_period = 7\n" in patch


def test_conflicting_values_refuse_every_party(workspace, monkeypatch):
    def decide(rule, finding, db, target):
        value = "7" if finding.finding_uid == "one" else "14"
        return rule.proposed((finding,), target, Impact.IN_PLACE, "FAKE_FIX", "fake",
                             edits=(SetAttribute(db, ("backup_retention_period",), value),))
    root = setup(workspace, monkeypatch, decide)
    events = [{**event("db-a"), "finding_info": {"uid": uid}} for uid in ("one", "two")]
    report = run(root, *events)
    assert [r.reason_code for r in report.results] == ["CONFLICTING_EDITS", "CONFLICTING_EDITS"]
    assert report.status == State.REFUSED and report.exit_code == 2
    assert report.bundle.files == {}


def test_attribute_outside_allowlist_is_internal(workspace, monkeypatch):
    root = setup(workspace, monkeypatch, set_attr(("storage_encrypted",), "true"))
    report = run(root, event("db-a"))
    assert report.results[0].reason_code == "INTERNAL_ERROR" and report.exit_code == 3


def test_already_compliant_is_no_change(workspace, monkeypatch):
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    report = run(root, event("db-b"))
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.exit_code == 0 and report.artifacts == []


def test_partial_refusal_keeps_good_patch(workspace, monkeypatch, tmp_path):
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    report = run_analysis(json.dumps([event("missing-db"), event("db-a")]).encode(), root, "out")
    assert report.status == State.PROPOSED and report.reason_code == "PARTIALLY_REFUSED"
    assert report.exit_code == 2
    assert [r.status for r in report.results] == [State.REFUSED, State.PROPOSED]
    patch = (workspace / "out/nimbus.patch").read_text()
    assert patch.startswith("--- a/main.tf\n+++ b/main.tf\n")
    assert "+  deletion_protection = true\n" in patch
    assert report.results[1].remediation.expected_plan[0].actions == ["update"]
    assert "Expected `terraform plan` actions" in (workspace / "out/summary.md").read_text()


def test_migration_writes_guide_and_no_patch(workspace, monkeypatch):
    def decide(rule, finding, db, target):
        guide = migration_guide("FAKE", db.address, title="Encrypt", why="ForceNew", steps=["Snapshot", "Restore"],
                                snippets=[("Retire", 'removed {\n  from = aws_db_instance.a\n}\n')])
        return rule.proposed((finding,), target, Impact.MIGRATION, "FAKE_MIGRATION", "fake", guide=guide)
    root = setup(workspace, monkeypatch, decide)
    report = run_analysis(json.dumps([event("db-a")]).encode(), root, "out")
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.results[0].remediation.redeploy_required is True
    assert report.artifacts == ["migrations/fake-aws_db_instance.a.md", "summary.md"]
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "migrations", "report.json", "summary.md"]
    text = (workspace / "out/migrations/fake-aws_db_instance.a.md").read_text()
    assert "1. Snapshot\n2. Restore" in text and "```hcl\nremoved {" in text


def test_new_resource_collision_and_type_guard(workspace, monkeypatch):
    def decide(rule, finding, db, target):
        kind = "aws_db_instance" if finding.resource_name == "db-a" else "aws_s3_bucket_versioning"
        label = "b" if kind == "aws_db_instance" else "nimbus_b"
        hcl = f'resource "{kind}" "{label}" {{\n}}\n'
        return rule.proposed((finding,), target, Impact.ADDITIVE, "FAKE_NEW", "fake",
                             edits=(NewResource.beside(db, kind, label, hcl, "nimbus_fake.tf"),))
    root = setup(workspace, monkeypatch, decide)
    report = run(root, event("db-a"), event("db-b"))
    assert report.results[0].reason_code == "INTERNAL_ERROR"  # not creatable
    assert report.results[1].status == State.PROPOSED
    assert report.bundle.new_files == {"nimbus_fake.tf": report.bundle.files["nimbus_fake.tf"]}


def test_shared_module_becomes_migration(workspace, monkeypatch):
    text = 'resource "aws_db_instance" "a" {\n  identifier = "db-a"\n}\n'
    parsed = parse_file(text, "modules/db/main.tf", directory="modules/db", module_path=("one",))
    index = TerraformIndex(tuple(parsed.resources), sources={"modules/db/main.tf": text},
                           directory_instances={"": 1, "modules/db": 2})
    monkeypatch.setattr("nimbus.engine.index_root", lambda *a, **k: index)
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    report = run(root, event("db-a"))
    result = report.results[0]
    assert result.reason_code == "SHARED_MODULE" and result.remediation.impact == Impact.MIGRATION
    assert result.target.terraform_address == "module.one.aws_db_instance.a"
    assert "nimbus.patch" not in report.bundle.files


def test_results_follow_input_order_and_skip_unsupported(workspace, monkeypatch):
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    report = run(root, event("db-b"), event("x", check="other"), event("db-a"), event("db-a", status="PASS"))
    assert [r.finding.resource_name for r in report.results] == ["db-b", "db-a"]
    assert report.summary.model_dump() == {
        "findings_total": 4, "eligible": 2, "proposed": 1, "migration": 0, "no_change": 1,
        "refused": 0, "skipped_unsupported": 1}


def test_multi_resource_eligible_finding_refused_alone(workspace, monkeypatch):
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    bad = {**event("db-a"), "resources": [{"name": "db-a"}, {"name": "db-b"}]}
    report = run(root, bad, event("db-a"))
    assert [r.reason_code for r in report.results] == ["INVALID_OCSF_PROFILE", "FAKE_FIX"]


def test_rule_must_cover_every_finding(workspace, monkeypatch):
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"))
    monkeypatch.setattr(FakeRule, "plan", lambda self, findings, ctx: [])
    assert run(root, event("db-a")).reason_code == "INTERNAL_ERROR"


def test_catalog_invariants():
    for kind, paths in IN_PLACE.items():
        assert all(path[0] not in FORCE_NEW.get(kind, frozenset()) for path in paths), kind
    assert CREATABLE <= set(IN_PLACE)
    checks = [c for rule in registry.RULES for c in rule.check_ids]
    assert len(checks) == len(set(checks)) == len(registry.SUPPORTED_CHECKS)


def test_migration_guide_requires_no_edits():
    rule = FakeRule(None)
    with pytest.raises(NimbusError):
        rule.proposed((), None, Impact.MIGRATION, "X", "x", guide=MigrationGuide("n", "m"),
                      edits=(object(),))


def test_migration_in_shared_module_is_refused(workspace, monkeypatch):
    text = 'resource "aws_db_instance" "a" {\n  identifier = "db-a"\n}\n'
    parsed = parse_file(text, "modules/db/main.tf", directory="modules/db", module_path=("one",))
    index = TerraformIndex(tuple(parsed.resources), sources={"modules/db/main.tf": text},
                           directory_instances={"": 1, "modules/db": 2})
    monkeypatch.setattr("nimbus.engine.index_root", lambda *a, **k: index)

    def decide(rule, finding, db, target):
        guide = migration_guide("FAKE", db.address, title="t", why="w", steps=["s"])
        return rule.proposed((finding,), target, Impact.MIGRATION, "FAKE_MIGRATION", "fake", guide=guide)
    root = setup(workspace, monkeypatch, decide)
    report = run(root, event("db-a"))
    assert report.results[0].reason_code == "SHARED_MODULE_MIGRATION"
    assert report.status == State.REFUSED and report.bundle.files == {}


@pytest.mark.parametrize("separator", ["\u2028", "\x85", "\x0c", "\x0b", "\r"])
def test_patch_splits_lines_on_lf_only(workspace, monkeypatch, separator):
    import subprocess
    tf = f'# note{separator}more\nresource "aws_db_instance" "a" {{\n  identifier = "db-a"\n}}\n'
    root = setup(workspace, monkeypatch, set_attr(("deletion_protection",), "true"), tf)
    report = run_analysis(json.dumps([event("db-a")]).encode(), root, "out")
    assert report.status == State.PROPOSED
    assert "No newline" not in report.bundle.files["nimbus.patch"]
    subprocess.run(["git", "apply", "--check", str(workspace / "out/nimbus.patch")], cwd=root,
                   check=True, shell=False, capture_output=True, timeout=30)


def test_colliding_guide_names_get_counter_suffixes(workspace, monkeypatch):
    def decide(rule, finding, db, target):
        guide = migration_guide("FAKE", "aws_db_instance.shared", title="Encrypt", why=f"{finding.resource_name} is old",
                                steps=["Snapshot"])
        return rule.proposed((finding,), target, Impact.MIGRATION, "FAKE_MIGRATION", "fake", guide=guide)
    tf = "".join(f'resource "aws_db_instance" "{n}" {{\n  identifier = "db-{n}"\n}}\n\n' for n in "abc")
    root = setup(workspace, monkeypatch, decide, tf)
    report = run(root, event("db-a"), event("db-b"), event("db-c"), event("db-a"))
    assert [r.artifacts for r in report.results] == [
        ["migrations/fake-aws_db_instance.shared.md"], ["migrations/fake-aws_db_instance.shared-2.md"],
        ["migrations/fake-aws_db_instance.shared-3.md"], ["migrations/fake-aws_db_instance.shared.md"]]
    assert "db-c is old" in report.bundle.files["migrations/fake-aws_db_instance.shared-3.md"]


# --- optional `terraform fmt -check` (A09, P05) -------------------------------------------------------------------

FILES = {"nimbus_public_access.tf": 'resource "x" "y" {}\n', "modules/s3/nimbus_s3_tls.tf": 'resource "x" "z" {}\n'}


def fake_terraform(directory, code, listed=""):
    directory.mkdir(exist_ok=True)
    log = directory / "calls.log"
    script = directory / "terraform"
    script.write_text(f'#!/bin/sh\nfind . -name "*.tf" | sort >> "{log}"\necho "$@" >> "{log}"\n'
                      f'printf "{listed}"\nexit {code}\n')
    script.chmod(0o755)
    return log


@pytest.mark.parametrize("code,syntax", [(0, "PASS"), (3, "FAIL"), (1, "UNAVAILABLE"), (2, "UNAVAILABLE")])
def test_fmt_check_runs_once_and_only_exit_3_fails(workspace, monkeypatch, code, syntax):
    log = fake_terraform(workspace / "bin", code, listed="modules/s3/nimbus_s3_tls.tf\\n")
    monkeypatch.setenv("PATH", str(workspace / "bin"))
    validation = check_format(FILES)
    assert validation.syntax == syntax
    calls = log.read_text().splitlines()
    assert calls == ["./modules/s3/nimbus_s3_tls.tf", "./nimbus_public_access.tf",
                     "fmt -check -recursive -no-color -diff=false ."]  # one process, real generated names
    if code == 3:
        assert "modules/s3/nimbus_s3_tls.tf" in validation.details
        assert "nimbus_public_access.tf" not in validation.details
    if code in (1, 2):
        assert f"exited with code {code}" in validation.details


def test_fmt_check_timeout_and_os_error_are_unavailable(workspace, monkeypatch):
    fake_terraform(workspace / "bin", 0)
    monkeypatch.setenv("PATH", str(workspace / "bin"))

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 10)

    def broken(*args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr("nimbus.validation.subprocess.run", timeout)
    assert (check_format(FILES).syntax, "timed out" in check_format(FILES).details) == ("UNAVAILABLE", True)
    monkeypatch.setattr("nimbus.validation.subprocess.run", broken)
    result = check_format(FILES)
    assert result.syntax == "UNAVAILABLE" and "PermissionError" in result.details and "denied" not in result.details


def test_fmt_check_ignores_relative_path_entries(workspace, monkeypatch):
    log = fake_terraform(workspace / "bin", 3)
    monkeypatch.setenv("PATH", os.pathsep.join(["bin", "./bin", ""]))
    result = check_format(FILES)
    assert result.syntax == "UNAVAILABLE" and "unavailable" in result.details
    assert not log.exists()
