# SPDX-License-Identifier: Apache-2.0
"""Sanitized output of a third real Prowler 5.51.0 scan and the full fast-path cycle.

`fixtures/ocsf/real_v06.json` is real Prowler OCSF output (`--scan-unused-services`) for the estate
`fixtures/terraform/real_v06`; `real_v06_rescan1.json` is the real rescan after applying the safe tier and
`real_v06_rescan2.json` the real rescan after applying the rest, each produced by a maintainer-run validation. The two
plans are the reduced real `terraform show -json` plans of those applies.
"""
import json
from pathlib import Path

from nimbus.deliver import apply_patch, run_fix
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.plan_verify import verify_plan
from nimbus.rescan import confirm

FINDINGS = Path("fixtures/ocsf/real_v06.json")
RESCAN1 = Path("fixtures/ocsf/real_v06_rescan1.json")
RESCAN2 = Path("fixtures/ocsf/real_v06_rescan2.json")
ROOT = Path("fixtures/terraform/real_v06")
STATE = Path("fixtures/state/real_v06.json")
STATE_AFTER_SAFE = Path("fixtures/state/real_v06_after_safe.json")
PLAN_SAFE = Path("fixtures/plans/real_v06_plan_safe.json")
PLAN_REST = Path("fixtures/plans/real_v06_plan_rest.json")
STATE_ONLY_CHECKS = {
    "sqs_queues_server_side_encryption_enabled", "kms_cmk_rotation_enabled", "vpc_subnet_no_public_ip_by_default",
    "cognito_user_pool_deletion_protection_enabled", "cognito_user_pool_password_policy_lowercase",
    "cognito_user_pool_password_policy_uppercase", "cognito_user_pool_password_policy_number",
    "cognito_user_pool_password_policy_symbol", "cognito_user_pool_password_policy_minimum_length_14",
}


def snapshot(root):
    """Artifact bytes; the output `.gitignore` (`*`) is not stored in the goldens, where git would ignore them."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.name != ".gitignore"}


def counts(report):
    return report.summary.model_dump()


def test_real_scan_matches_golden_artifacts(workspace):
    report, delivery = run_fix(FINDINGS, ROOT, Path("out"), state=STATE)
    assert (report.status, report.reason_code, report.exit_code) == (State.PROPOSED, "PARTIALLY_REFUSED", 2)
    assert counts(report) == {"findings_total": 27, "eligible": 24, "proposed": 18, "migration": 0,
                              "no_change": 0, "refused": 6, "skipped_unsupported": 0}
    assert [(t.name, t.fixes) for t in delivery.tiers] == [("safe", 12), ("all", 18)]
    assert snapshot(workspace / "out") == snapshot(workspace / "fixtures/expected/real_v06")


def test_real_events_report_the_names_the_rules_rely_on(workspace):
    events = json.loads((workspace / FINDINGS).read_text())
    assert all(e["class_uid"] == 2004 and e["metadata"]["product"]["name"] == "Prowler" for e in events)
    assert sum(e["status_code"] == "PASS" for e in events) == 3  # never eligible: two log groups, the bucket PAB
    names = {e["metadata"]["event_code"]: e["resources"][0] for e in events if e["status_code"] == "FAIL"}
    assert names["ec2_ami_account_block_public_access"]["name"] == "123456789012"
    assert names["sqs_queues_server_side_encryption_enabled"]["name"].startswith("https://sqs.")
    assert names["cognito_user_pool_deletion_protection_enabled"]["name"].startswith("us-east-1_")  # the pool id
    assert names["sns_topics_kms_encryption_at_rest_enabled"]["name"] == "cfxv6-alerts"  # the Terraform literal
    assert names["codebuild_project_s3_logs_encrypted"]["name"] == "cfxv6-build"
    assert all(e["resources"][0]["name"].startswith("subnet-") for e in events
               if e["metadata"]["event_code"] == "vpc_subnet_no_public_ip_by_default")


def test_state_only_rules_need_the_state_and_the_rest_matches_by_literal_name(workspace):
    results = analyze(FINDINGS, ROOT).results
    for result in results:
        if result.finding.check_id in STATE_ONLY_CHECKS:
            assert (result.status, result.reason_code) == (State.REFUSED, "STATE_REQUIRED"), result.finding.check_id
        else:
            assert result.status == State.PROPOSED, result.finding.check_id
            assert result.target.match_basis in (MatchBasis.LITERAL_NAME, MatchBasis.SINGLETON)


def test_unmanaged_default_vpc_subnets_are_refused_not_guessed(workspace):
    results = analyze(FINDINGS, ROOT, state=STATE).results
    subnets = [r for r in results if r.finding.check_id == "vpc_subnet_no_public_ip_by_default"]
    assert len(subnets) == 7
    refused = [r for r in subnets if r.status == State.REFUSED]
    assert len(refused) == 6 and {r.reason_code for r in refused} == {"NO_MATCHING_RESOURCE"}
    (managed,) = [r for r in subnets if r.status == State.PROPOSED]
    assert managed.target.terraform_address == "aws_subnet.public" and managed.target.match_basis == MatchBasis.STATE_ID


def test_disruption_tiers_split_the_estate(workspace):
    report = analyze(FINDINGS, ROOT, state=STATE)
    by_disruption: dict[Disruption, set[str]] = {}
    for result in report.results:
        if result.status == State.PROPOSED:
            by_disruption.setdefault(result.remediation.disruption, set()).add(result.rule_id)
    assert by_disruption == {
        Disruption.NONE: {"CB-S3ENC", "COG-DEL", "COG-PWD", "DDB-DEL", "DDB-PITR", "ECR-SCAN", "KMS-ROT", "S3-VER"},
        Disruption.CLIENT_IMPACT: {"AMI-BPA", "ECR-IMM", "S3-TLS", "SNS-ENC", "SQS-SSE", "SUB-PUB"},
    }
    ami = next(r for r in report.results if r.rule_id == "AMI-BPA")
    assert ami.remediation.impact == Impact.ADDITIVE and ami.remediation.remote_overwrite


def test_safe_tier_plan_is_drop_in_and_the_first_rescan_passes_every_finding_it_covers(workspace):
    report, _ = run_fix(FINDINGS, ROOT, Path("out-safe"), state=STATE, ceiling="none")
    assert report.exit_code == 2 and report.summary.proposed == 12
    assert {r.reason_code for r in report.results if r.status == State.REFUSED} == {
        "DISRUPTION_ABOVE_LIMIT", "NO_MATCHING_RESOURCE"}
    verdict = verify_plan(workspace / "out-safe/report.json", workspace / PLAN_SAFE)
    assert (verdict.status, verdict.reason_code) == ("PASS", "DROP_IN_CONFIRMED")
    done = confirm(workspace / "out-safe/report.json", workspace / RESCAN1)
    assert (done.status, done.reason_code) == ("PASS", "RESCAN_CONFIRMED")
    assert sum(i.verdict == "RESCAN_PASS" for i in done.items) == 12


def test_the_full_report_against_the_first_rescan_shows_what_is_left(workspace):
    left = confirm(workspace / "fixtures/expected/real_v06/report.json", workspace / RESCAN1)
    assert (left.status, left.reason_code, left.exit_code) == ("FAIL", "RESCAN_STILL_FAILING", 2)
    failing = {i.check_id for i in left.items if i.verdict == "RESCAN_FAIL"}
    assert failing == {"ec2_ami_account_block_public_access", "ecr_repositories_tag_immutability",
                       "s3_bucket_secure_transport_policy", "sns_topics_kms_encryption_at_rest_enabled",
                       "sqs_queues_server_side_encryption_enabled", "vpc_subnet_no_public_ip_by_default"}
    assert sum(i.verdict == "RESCAN_PASS" for i in left.items) == 12


def test_second_round_fixes_the_rest_from_the_rescan_and_the_final_rescan_passes(workspace):
    first, _ = run_fix(FINDINGS, ROOT, Path("out"), state=STATE)
    sources = {p.relative_to(workspace / ROOT).as_posix(): p.read_text() for p in sorted((workspace / ROOT).rglob("*.tf"))}
    patched = apply_patch(sources, (workspace / "out/tiers/safe.patch").read_text())
    after_safe = workspace / "after-safe"
    after_safe.mkdir()
    for path, text in {**sources, **patched}.items():
        (after_safe / path).write_text(text)

    second, delivery = run_fix(RESCAN1, Path("after-safe"), Path("out2"), state=STATE_AFTER_SAFE)
    assert second.exit_code == 2 and second.summary.proposed == 6 and delivery.tiers == ()
    assert {r.rule_id for r in second.results if r.status == State.PROPOSED} == {
        "AMI-BPA", "ECR-IMM", "S3-TLS", "SNS-ENC", "SQS-SSE", "SUB-PUB"}
    verdict = verify_plan(workspace / "out2/report.json", workspace / PLAN_REST)
    assert (verdict.status, verdict.reason_code) == ("PASS", "DROP_IN_CONFIRMED")

    final = confirm(workspace / "out2/report.json", workspace / RESCAN2)
    assert (final.status, final.reason_code) == ("PASS", "RESCAN_CONFIRMED")
    assert first.summary.proposed == 18


def test_one_remaining_failure_in_the_final_rescan_fails_the_comparison(workspace):
    events = json.loads((workspace / RESCAN2).read_text())
    victim = next(e for e in events if e["metadata"]["event_code"] == "sns_topics_kms_encryption_at_rest_enabled")
    victim["status_code"] = "FAIL"
    (workspace / "mutated.json").write_text(json.dumps(events))
    verdict = confirm(workspace / "fixtures/expected/real_v06/report.json", workspace / "mutated.json")
    assert verdict.status == "FAIL"
    assert [i.check_id for i in verdict.items if i.verdict == "RESCAN_FAIL"] == [
        "sns_topics_kms_encryption_at_rest_enabled"]
