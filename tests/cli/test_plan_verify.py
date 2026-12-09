# SPDX-License-Identifier: Apache-2.0
"""verify-plan: drop-in invariant checks on user-produced plan JSON (synthetic fixtures)."""
import json
import os
from pathlib import Path

import pytest

from nimbus.engine import analyze
from nimbus.plan_verify import verify_plan
from nimbus.rules.s3_public_access import S3PublicAccessBlock

PLANS = Path(__file__).resolve().parents[2] / "fixtures" / "plans"
SECRET = "nimbus-fake-secret-7f3a"
PAB = "aws_s3_bucket_public_access_block.nimbus_demo"
DB = "aws_db_instance.main"


def report(*results):
    return json.dumps({"schema_version": "1.0.0", "status": "PROPOSED", "results": list(results)}).encode()


def result(impact, *expected, status="PROPOSED"):
    return {"status": status, "remediation": {
        "impact": impact, "expected_plan": [{"address": a, "actions": acts} for a, acts in expected]}}


FULL = report(result("ADDITIVE", (PAB, ["create"])), result("IN_PLACE", (DB, ["update"])))


def plan(name):
    return (PLANS / name).read_bytes()


def plan_doc(*changes, version="1.2"):
    return json.dumps({"format_version": version, "planned_values": {}, "resource_changes": list(changes)}).encode()


def change(address, actions, **extra):
    body = {"actions": actions, "before": {"password": SECRET}, "after": {"password": SECRET}}
    body.update(extra.pop("body", {}))
    return {"address": address, "mode": "managed", "type": address.split(".")[-2], "change": body, **extra}


def by_address(verdict):
    return {c.address: c for c in verdict.checks}


@pytest.mark.parametrize("name,status,reason,exit_code", [
    ("create_and_update.json", "PASS", "DROP_IN_CONFIRMED", 0),
    ("replace_forced.json", "FAIL", "DESTRUCTIVE_ACTION", 2),
    ("forget.json", "FAIL", "DESTRUCTIVE_ACTION", 2),
    ("unrelated_update.json", "WARN", "UNRELATED_CHANGES", 0),
    ("create_only.json", "FAIL", "EXPECTED_CHANGE_MISSING", 2),
    ("format_v2.json", "REFUSED", "UNSUPPORTED_PLAN_FORMAT", 2),
])
def test_fixtures(name, status, reason, exit_code):
    raw = plan(name)
    assert "nimbus_fixture_note" in json.loads(raw)
    verdict = verify_plan(FULL, raw)
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == (status, reason, exit_code)
    text = verdict.json_text()
    assert SECRET not in text and "t3.small" not in text and "vol-0123456789abcdef0" not in text
    assert "exit_code" not in json.loads(text)


def test_pass_details():
    checks = by_address(verify_plan(FULL, plan("create_and_update.json")))
    assert set(checks) == {PAB, DB}  # no-op and data reads are ignored
    assert (checks[PAB].verdict, checks[PAB].expected, checks[PAB].actions) == ("PASS", ["create"], ["create"])
    assert (checks[DB].verdict, checks[DB].expected) == ("PASS", ["update"])


def test_replace_lists_paths_and_reason():
    db = by_address(verify_plan(FULL, plan("replace_forced.json")))[DB]
    assert db.verdict == "FAIL" and db.actions == ["delete", "create"] and db.expected == ["update"]
    assert db.replace_paths == [["storage_encrypted"]]
    assert db.action_reason == "replace_because_cannot_update"


def test_forget_flagged_even_when_untouched():
    checks = by_address(verify_plan(FULL, plan("forget.json")))
    legacy = checks["aws_ebs_volume.legacy"]
    assert (legacy.verdict, legacy.actions, legacy.expected) == ("FAIL", ["forget"], None)
    assert legacy.action_reason == "delete_because_no_resource_config"
    assert checks[DB].verdict == checks[PAB].verdict == "PASS"


def test_unrelated_update_warns():
    web = by_address(verify_plan(FULL, plan("unrelated_update.json")))["aws_instance.web"]
    assert (web.verdict, web.expected, web.actions) == ("WARN", None, ["update"])


def test_missing_expected_address():
    db = by_address(verify_plan(FULL, plan("create_only.json")))[DB]
    assert (db.verdict, db.actions, db.expected) == ("FAIL", [], ["update"])


def test_report_generated_by_engine(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    generated = analyze(Path("fixtures/ocsf/s3_public_access_fail.json"), "fixtures/terraform/insecure")
    raw = generated.json_text().encode()
    assert verify_plan(raw, plan("create_only.json")).status == "PASS"
    assert verify_plan(raw, plan("create_and_update.json")).status == "WARN"  # DB update not from Nimbus
    assert verify_plan(raw, plan("replace_forced.json")).status == "FAIL"


def test_path_inputs_within_workspace(workspace):
    (workspace / "report.json").write_bytes(FULL)
    verdict = verify_plan("report.json", "fixtures/plans/create_and_update.json")
    assert verdict.status == "PASS"
    os.symlink(workspace / "fixtures/plans/create_and_update.json", workspace / "link.json")
    assert verify_plan("report.json", "link.json").reason_code == "UNSAFE_PATH"
    assert verify_plan("report.json", "../outside.json").reason_code == "UNSAFE_PATH"


def test_migration_and_unproposed_results_are_not_expected():
    raw = report(result("MIGRATION", (DB, ["update"])), result("ADDITIVE", (PAB, ["create"])),
                 {"status": "REFUSED", "remediation": None})
    verdict = verify_plan(raw, plan("create_only.json"))
    assert verdict.status == "PASS"


def test_unexpected_action_on_expected_address():
    verdict = verify_plan(FULL, plan_doc(change(PAB, ["create"]), change(DB, ["no-op"])))
    assert (verdict.status, verdict.reason_code) == ("FAIL", "UNEXPECTED_ACTION")
    assert by_address(verdict)[DB].note.startswith("Nimbus expected")


def test_deposed_delete_on_expected_address_fails():
    verdict = verify_plan(FULL, plan_doc(change(PAB, ["create"]), change(DB, ["update"]),
                                         change(DB, ["delete"], deposed="00000001")))
    assert verdict.reason_code == "DESTRUCTIVE_ACTION"


@pytest.mark.parametrize("actions", [["create", "delete"], ["delete"], ["forget", "create"], ["teleport"]])
def test_any_destructive_or_unknown_action_fails(actions):
    verdict = verify_plan(FULL, plan_doc(change(PAB, ["create"]), change(DB, ["update"]),
                                         change("aws_s3_bucket.other", actions)))
    assert (verdict.status, verdict.reason_code) == ("FAIL", "DESTRUCTIVE_ACTION")


@pytest.mark.parametrize("actions,note", [(["update"], "imported, then updated in place"),
                                          (["no-op"], "imported unchanged")])
def test_import_satisfies_expected_create(actions, note):
    imported = change(PAB, actions, body={"importing": {"id": "demo-nimbus-insecure-bucket"}})
    verdict = verify_plan(FULL, plan_doc(imported, change(DB, ["update"])))
    assert (verdict.status, verdict.reason_code) == ("PASS", "DROP_IN_CONFIRMED")
    check = by_address(verdict)[PAB]
    assert (check.verdict, check.note, check.importing, check.expected) == ("PASS", note, True, ["create"])


@pytest.mark.parametrize("expected,actions,importing", [
    ((PAB, ["create"]), ["update"], False),  # update without import is not the proposed create
    ((DB, ["update"]), ["no-op"], True),     # import does not excuse a missing expected update
])
def test_import_exception_is_narrow(expected, actions, importing):
    body = {"importing": {"id": "x"}} if importing else {}
    verdict = verify_plan(report(result("IN_PLACE", expected)), plan_doc(change(expected[0], actions, body=body)))
    assert (verdict.status, verdict.reason_code) == ("FAIL", "UNEXPECTED_ACTION")


def test_import_and_move_warn():
    verdict = verify_plan(FULL, plan_doc(
        change(PAB, ["create"]), change(DB, ["update"]),
        change("aws_s3_bucket.imported", ["no-op"], body={"importing": {"id": "bucket"}}),
        change("aws_s3_bucket.renamed", ["no-op"], previous_address="aws_s3_bucket.old")))
    checks = by_address(verdict)
    assert verdict.status == "WARN"
    assert checks["aws_s3_bucket.imported"].importing
    assert checks["aws_s3_bucket.renamed"].previous_address == "aws_s3_bucket.old"


def test_empty_plan_without_resource_changes():
    raw = json.dumps({"format_version": "1.0", "planned_values": {}}).encode()
    assert verify_plan(report(), raw).status == "PASS"
    assert verify_plan(FULL, raw).reason_code == "EXPECTED_CHANGE_MISSING"


@pytest.mark.parametrize("raw,code", [
    (b'{"@level":"info","@message":"Terraform 1.9.8","@module":"terraform.ui","type":"version"}',
     "UNSUPPORTED_PLAN_FORMAT"),
    (b'{"@level":"info","type":"version"}\n{"@level":"info","type":"planned_change"}\n', "INVALID_JSON"),
    (json.dumps({"format_version": "1.0", "values": {"root_module": {}}}).encode(), "UNSUPPORTED_PLAN_FORMAT"),
    (json.dumps({"format_version": 1.2, "resource_changes": []}).encode(), "UNSUPPORTED_PLAN_FORMAT"),
    (json.dumps([]).encode(), "UNSUPPORTED_PLAN_FORMAT"),
    (b'{"format_version": "1.2", "format_version": "1.2"}', "INVALID_JSON"),
    (b'{"format_version": "1.2", "resource_changes": [NaN]}', "INVALID_JSON"),
    (json.dumps({"format_version": "1.2", "resource_changes": {}}).encode(), "INVALID_PLAN"),
    (json.dumps({"format_version": "1.2", "resource_changes": [{"address": "a.b"}]}).encode(), "INVALID_PLAN"),
])
def test_malformed_plans_refused(raw, code):
    verdict = verify_plan(FULL, raw)
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("REFUSED", code, 2)


@pytest.mark.parametrize("bad", [
    {"address": "a.b\nc", "mode": "managed", "type": "a", "change": {"actions": ["update"]}},
    {"address": "a.b", "mode": "managed", "type": "a", "change": {"actions": []}},
    {"address": "a.b", "mode": "managed", "type": "a", "change": {"actions": ["delete", "create"],
                                                                     "replace_paths": [[{"k": SECRET}]]}},
])
def test_invalid_entries_never_echo_values(bad):
    bad["change"].update({"before": {"password": SECRET}, "after": {"password": SECRET}})
    verdict = verify_plan(FULL, plan_doc(bad))
    assert verdict.status == "REFUSED" and verdict.reason_code == "INVALID_PLAN"
    assert SECRET not in verdict.json_text()


@pytest.mark.parametrize("raw", [
    json.dumps({"schema_version": "0.1.0", "results": []}).encode(),
    json.dumps({"schema_version": "0.2.0", "status": "PROPOSED", "results": []}).encode(),
    json.dumps({"schema_version": "1.0.0"}).encode(),
    report(result("ADDITIVE", (PAB, ["delete"]))),
    report(result("ADDITIVE", (PAB, ["create"])), result("IN_PLACE", (PAB, ["update"]))),
    report({"status": "PROPOSED", "remediation": {"impact": "ADDITIVE"}}),
])
def test_invalid_reports_refused(raw):
    verdict = verify_plan(raw, plan("create_and_update.json"))
    assert (verdict.status, verdict.reason_code) == ("REFUSED", "INVALID_REPORT")


def test_size_cap(monkeypatch, workspace):
    monkeypatch.setattr("nimbus.plan_verify.MAX_PLAN_BYTES", 1024)
    assert verify_plan(FULL, plan("create_and_update.json")).reason_code == "INPUT_TOO_LARGE"
    assert verify_plan(FULL, "fixtures/plans/create_and_update.json").reason_code == "INPUT_TOO_LARGE"


def test_internal_error_is_exit_three(monkeypatch):
    def boom(*args):
        raise RuntimeError(SECRET)
    monkeypatch.setattr("nimbus.plan_verify._verdict", boom)
    verdict = verify_plan(FULL, plan("create_and_update.json"))
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("REFUSED", "INTERNAL_ERROR", 3)
    assert SECRET not in verdict.json_text()


def test_real_terraform_plan_of_patched_estate():
    """Plan JSON produced by real Terraform 1.15.9 + aws 6.74.0 on the patched estate (synthetic state)."""
    root = Path(__file__).resolve().parents[2] / "fixtures"
    verdict = verify_plan((root / "expected/estate/report.json").read_bytes(),
                          (root / "plans/real_estate_offline.json").read_bytes())
    failing = [c for c in verdict.checks if c.verdict == "FAIL"]
    # The only miss: the DynamoDB table was excluded from the offline plan (provider calls AWS to plan it).
    assert [(c.address, c.actions) for c in failing] == [("aws_dynamodb_table.orders", [])]
    assert verdict.reason_code == "EXPECTED_CHANGE_MISSING"
    assert not any("delete" in c.actions or "forget" in c.actions for c in verdict.checks)
    assert sum(c.verdict == "PASS" for c in verdict.checks) == 13
