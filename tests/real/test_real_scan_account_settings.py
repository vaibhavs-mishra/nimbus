# SPDX-License-Identifier: Apache-2.0
"""Sanitized output of a second real Prowler 5.51.0 scan and a real Terraform run.

`fixtures/ocsf/real_v04.json` is real Prowler OCSF output (`--scan-unused-services`) for the estate
`fixtures/terraform/real_v04`; all ten events are real FAILs, none is derived. `fixtures/plans/real_v04_plan.json`
is the reduced real plan of the Nimbus patch.
"""
import json
import shutil
import subprocess

from nimbus.engine import analyze, run_analysis
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.plan_verify import verify_plan

FINDINGS = "fixtures/ocsf/real_v04.json"
ROOT = "fixtures/terraform/real_v04"
STATE = "fixtures/state/real_v04.json"
PLAN = "fixtures/plans/real_v04_plan.json"
ACCOUNT_CHECKS = {
    "ec2_instance_account_imdsv2_enabled", "ec2_ebs_snapshot_account_block_public_access",
    "s3_account_level_public_access_blocks",
}


def snapshot(root):
    """Artifact bytes; the output `.gitignore` (`*`) is not stored in the goldens, where git would ignore them."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.name != ".gitignore"}


def test_real_scan_matches_golden_artifacts(workspace):
    report = run_analysis(FINDINGS, ROOT, "out", state=STATE)
    assert report.status == State.PROPOSED and report.reason_code == "REMEDIATIONS_PROPOSED" and report.exit_code == 0
    assert report.summary.model_dump() == {
        "findings_total": 10, "eligible": 10, "proposed": 10, "migration": 0, "no_change": 0,
        "refused": 0, "skipped_unsupported": 0}
    assert snapshot(workspace / "out") == snapshot(workspace / "fixtures/expected/real_v04")


def test_real_events_are_unmodified_fails_with_observed_identifiers(workspace):
    events = json.loads((workspace / FINDINGS).read_text())
    assert all(e["class_uid"] == 2004 and e["metadata"]["product"]["name"] == "Prowler" for e in events)
    assert all(e["status_code"] == "FAIL" and "derived" not in e["status_detail"] for e in events)
    by_check = {e["metadata"]["event_code"]: e["resources"][0] for e in events}
    assert len(by_check) == 10
    for check in ACCOUNT_CHECKS:  # account/region checks report the account id, not a resource name
        assert by_check[check]["name"] == "123456789012" and by_check[check]["uid"].endswith(":123456789012:account")
    assert {by_check[c]["name"] for c in by_check if c.startswith("elb_")} == {"cfxv4-elb"}
    assert by_check["elbv2_desync_mitigation_mode"]["name"] == "cfxv4-alb"
    assert by_check["rds_instance_iam_authentication_enabled"]["name"] == "cfxv4-app"
    assert {by_check[c]["name"] for c in by_check if c.startswith("elasticache_")} == {"cfxv4-rg"}


def test_real_names_equal_the_literals_so_matching_works_without_state(workspace):
    with_state = {r.finding.check_id: r for r in analyze(FINDINGS, ROOT, state=STATE).results}
    without = {r.finding.check_id: r for r in analyze(FINDINGS, ROOT).results}
    assert set(with_state) == set(without) and len(without) == 10
    for check, result in without.items():
        assert result.status == State.PROPOSED, check
        assert result.target.match_basis == (MatchBasis.SINGLETON if check in ACCOUNT_CHECKS
                                             else MatchBasis.LITERAL_NAME), check
        assert with_state[check].target.match_basis == (MatchBasis.SINGLETON if check in ACCOUNT_CHECKS
                                                        else MatchBasis.STATE_ID), check


def test_real_account_settings_become_new_resources_or_in_place_edits(workspace):
    results = {r.rule_id: r for r in analyze(FINDINGS, ROOT, state=STATE).results}
    for rule in ("EC2-IMDSD", "EBS-SNAP"):  # not declared in the estate: new sibling resources
        assert results[rule].remediation.impact == Impact.ADDITIVE and results[rule].remediation.remote_overwrite
    assert results["S3-ACCT"].remediation.impact == Impact.IN_PLACE  # declared with both flags false


def test_real_rds_iam_change_waits_for_the_maintenance_window(workspace):
    # Observed on the real instance: with apply_immediately = false the change stays pending and plan shows an update.
    result = {r.rule_id: r for r in analyze(FINDINGS, ROOT, state=STATE).results}["RDS-IAM"]
    assert result.remediation.disruption == Disruption.MAINTENANCE_WINDOW


def test_real_plan_confirms_the_drop_in_claim(workspace):
    verdict = verify_plan(workspace / "fixtures/expected/real_v04/report.json", workspace / PLAN)
    assert verdict.status == "PASS" and verdict.reason_code == "DROP_IN_CONFIRMED"


def test_real_patch_applies_and_converges(workspace):
    first = run_analysis(FINDINGS, ROOT, "out", state=STATE)
    patched = workspace / "patched"
    shutil.copytree(workspace / ROOT, patched)
    for step in (["git", "apply", "--check"], ["git", "apply"]):
        subprocess.run([*step, str(workspace / "out/nimbus.patch")], cwd=patched,
                       check=True, shell=False, capture_output=True, timeout=30)
    for path, text in first.bundle.new_files.items():
        assert (patched / path).read_text() == text
    again = analyze(FINDINGS, "patched", state=STATE)
    assert len(again.results) == len(first.results)
    for result in again.results:
        assert (result.status, result.reason_code) == (State.NO_CHANGE, "CONFIG_ALREADY_COMPLIANT"), \
            result.finding.check_id
    assert "nimbus.patch" not in again.bundle.files
