# SPDX-License-Identifier: Apache-2.0
"""Sanitized output of a real Prowler 5.51.0 scan and a real Terraform run.

`fixtures/ocsf/real_v03.json` is real Prowler OCSF output for the estate `fixtures/terraform/real_v03`
(two PASS events were turned into FAIL events to exercise the S3-OWN and RDS-PUB rules; their `message` says so),
`fixtures/plans/real_v03_plan.json` is the reduced real plan of the Nimbus patch.
"""
import json
import shutil
import subprocess

from nimbus.engine import analyze, run_analysis
from nimbus.models import Impact, MatchBasis, State
from nimbus.plan_verify import verify_plan

FINDINGS = "fixtures/ocsf/real_v03.json"
ROOT = "fixtures/terraform/real_v03"
STATE = "fixtures/state/real_v03.json"
PLAN = "fixtures/plans/real_v03_plan.json"


def snapshot(root):
    """Artifact bytes; the output `.gitignore` (`*`) is not stored in the goldens, where git would ignore them."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.name != ".gitignore"}


def test_real_scan_matches_golden_artifacts(workspace):
    report = run_analysis(FINDINGS, ROOT, "out", state=STATE)
    assert report.status == State.PROPOSED and report.reason_code == "PARTIALLY_REFUSED" and report.exit_code == 2
    assert report.summary.model_dump() == {
        "findings_total": 44, "eligible": 38, "proposed": 34, "migration": 3, "no_change": 0,
        "refused": 1, "skipped_unsupported": 0}
    assert snapshot(workspace / "out") == snapshot(workspace / "fixtures/expected/real_v03")


def test_real_events_are_parsed_and_derived_events_are_labelled(workspace):
    events = json.loads((workspace / FINDINGS).read_text())
    assert all(e["class_uid"] == 2004 and e["metadata"]["product"]["name"] == "Prowler" for e in events)
    derived = [e for e in events if e["message"].startswith("[derived from a real Prowler PASS]")]
    assert sorted(e["metadata"]["event_code"] for e in derived) == [
        "rds_instance_no_public_access", "s3_bucket_acl_prohibited"]
    assert all(e["status_code"] == "FAIL" and "derived" in e["status_detail"] for e in derived)


def test_real_queue_name_is_a_url_so_sqs_needs_state(workspace):
    events = json.loads((workspace / FINDINGS).read_text())
    queue = next(e for e in events if e["metadata"]["event_code"] == "sqs_queues_server_side_encryption_enabled")
    assert queue["resources"][0]["name"].startswith("https://sqs.us-east-1.amazonaws.com/")
    with_state = {r.rule_id: r for r in analyze(FINDINGS, ROOT, state=STATE).results}["SQS-SSE"]
    assert with_state.status == State.PROPOSED and with_state.target.match_basis == MatchBasis.STATE_ID
    without = {r.rule_id: r for r in analyze(FINDINGS, ROOT).results}["SQS-SSE"]
    assert without.status == State.REFUSED and without.reason_code == "STATE_REQUIRED"


def test_real_instance_root_volume_is_refused_not_guessed(workspace):
    results = [r for r in analyze(FINDINGS, ROOT, state=STATE).results if r.rule_id == "EBS-ENC"]
    assert sorted((r.status, r.reason_code) for r in results) == [
        (State.PROPOSED, "EBS_VOLUME_UNENCRYPTED"), (State.REFUSED, "INLINE_BLOCK_DEVICE")]


def test_real_plan_confirms_the_drop_in_claim(workspace):
    verdict = verify_plan(workspace / "fixtures/expected/real_v03/report.json", workspace / PLAN)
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
    previous = {r.finding.finding_uid: r for r in first.results}
    assert len(again.results) == len(first.results)
    for result in again.results:
        before = previous[result.finding.finding_uid]
        if before.status == State.PROPOSED and before.remediation.impact != Impact.MIGRATION:
            assert (result.status, result.reason_code) == (State.NO_CHANGE, "CONFIG_ALREADY_COMPLIANT"), \
                result.finding.check_id
        else:
            assert (result.status, result.reason_code) == (before.status, before.reason_code)
    assert "nimbus.patch" not in again.bundle.files
