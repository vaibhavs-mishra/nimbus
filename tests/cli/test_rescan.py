# SPDX-License-Identifier: Apache-2.0
import json
import re

import pytest
from typer.testing import CliRunner

from nimbus.cli import app
from nimbus.rescan import confirm

runner = CliRunner()
ESTATE_FINDINGS = "fixtures/ocsf/estate.json"


@pytest.fixture
def report(workspace):
    result = runner.invoke(app, ["analyze", "--findings", ESTATE_FINDINGS, "--terraform-dir", "fixtures/terraform/estate",
                                 "--state", "fixtures/state/estate.json", "--output-dir", "out"])
    assert result.exit_code == 2
    return workspace / "out/report.json"


def events(workspace):
    return json.loads((workspace / ESTATE_FINDINGS).read_text())


def write(workspace, name, data):
    (workspace / name).write_text(json.dumps(data))
    return name


def passed(workspace):
    data = events(workspace)
    for event in data:
        if event["status_code"] == "FAIL":
            event["status_code"] = "PASS"
    return data


def by_verdict(verdict):
    out = {}
    for item in verdict.items:
        out.setdefault(item.verdict, []).append(item)
    return out


def test_all_proposed_findings_pass_in_the_rescan(workspace, report):
    verdict = confirm(report, write(workspace, "rescan.json", passed(workspace)))
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("PASS", "RESCAN_CONFIRMED", 0)
    groups = by_verdict(verdict)
    assert len(groups["RESCAN_PASS"]) == 18 and len(groups["MIGRATION_GUIDE"]) == 3 and set(groups) == {"RESCAN_PASS", "MIGRATION_GUIDE"}
    assert all(item.finding_uid for item in verdict.items)
    assert not re.search(r"\b(fixed|verified)\b", verdict.json_text(), re.IGNORECASE)
    assert "not a cloud verification" in verdict.scope


def test_a_finding_that_still_fails_fails_the_comparison(workspace, report):
    # The untouched original findings are the "rescan" of an account where nothing was applied.
    verdict = confirm(report, write(workspace, "rescan.json", events(workspace)))
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("FAIL", "RESCAN_STILL_FAILING", 2)
    failing = by_verdict(verdict)["RESCAN_FAIL"]
    assert len(failing) == 18
    assert any("maintenance window" in item.note for item in failing if item.disruption == "MAINTENANCE_WINDOW")
    assert any("was the patch applied" in item.note for item in failing if item.disruption != "MAINTENANCE_WINDOW")


def test_missing_ambiguous_manual_and_suppressed_events_never_count_as_pass(workspace, report):
    data = passed(workspace)
    results = json.loads(report.read_text())["results"]
    uids = [r["finding"]["finding_uid"] for r in results
            if r["status"] == "PROPOSED" and r["remediation"]["impact"] != "MIGRATION"]
    missing, duplicate, manual, suppressed = uids[:4]
    rescan = [e for e in data if e["finding_info"]["uid"] != missing]
    dup = next(e for e in rescan if e["finding_info"]["uid"] == duplicate)
    rescan.append({**dup, "status_code": "FAIL"})
    next(e for e in rescan if e["finding_info"]["uid"] == manual)["status_code"] = "MANUAL"
    victim = next(e for e in rescan if e["finding_info"]["uid"] == suppressed)
    victim.update(status_code="FAIL", status="Suppressed")
    verdict = confirm(report, write(workspace, "rescan.json", rescan))
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("WARN", "RESCAN_INCOMPLETE", 0)
    verdicts = {i.finding_uid: i.verdict for i in verdict.items}
    assert verdicts.get(missing) == "NOT_IN_RESCAN" and verdicts.get(duplicate) == "RESCAN_OTHER"
    assert verdicts.get(manual) == "RESCAN_OTHER" and verdicts.get(suppressed) == "RESCAN_OTHER"


def test_uid_matching_is_exact(workspace, report):
    data = passed(workspace)
    for event in data:
        event["finding_info"]["uid"] = event["finding_info"]["uid"].replace("eu-west-1", "eu-west-2")
    verdict = confirm(report, write(workspace, "rescan.json", data))
    assert verdict.status == "WARN" and {i.verdict for i in verdict.items} == {"NOT_IN_RESCAN", "MIGRATION_GUIDE"}


def test_a_report_without_drop_in_results_has_nothing_to_confirm(workspace):
    empty = {"schema_version": "1.0.0", "results": [{"finding": {"check_id": "c", "resource_name": "r"}, "status": "REFUSED"}]}
    verdict = confirm(json.dumps(empty).encode(), json.dumps(events(workspace)).encode())
    assert (verdict.status, verdict.reason_code, verdict.exit_code) == ("WARN", "NOTHING_TO_CONFIRM", 0)


def test_no_change_results_that_fail_in_the_rescan_say_why(workspace):
    report = {"schema_version": "1.0.0", "results": [{
        "finding": {"check_id": "s3_bucket_level_public_access_block", "resource_name": "b", "finding_uid": "u1"},
        "status": "NO_CHANGE", "rule_id": "S3-PAB"}]}
    event = events(workspace)[0]
    event["finding_info"]["uid"] = "u1"
    verdict = confirm(json.dumps(report).encode(), json.dumps([event]).encode())
    assert verdict.status == "FAIL" and "already looked compliant" in verdict.items[0].note


@pytest.mark.parametrize("bad_report", [
    b"not json", b"[]", b'{"schema_version": "0.1.0", "results": []}',
    b'{"schema_version": "0.2.0", "results": []}', b'{"schema_version": "1.0.0"}',
    b'{"schema_version": "1.0.0", "results": [1]}',
    b'{"schema_version": "1.0.0", "results": [{"status": "PROPOSED", "finding": {"check_id": "a\\nb", "resource_name": "r"}}]}',
    b'{"schema_version": "1.0.0", "results": [{"status": "FIXED", "finding": {}}]}',
])
def test_invalid_reports_are_refused(workspace, bad_report):
    verdict = confirm(bad_report, json.dumps(events(workspace)).encode())
    assert verdict.status == "REFUSED" and verdict.exit_code == 2 and verdict.items == []


@pytest.mark.parametrize("bad_rescan", [b"\xff", b"[]", b'{"class_uid": 1}', b"x" * (25 * 1024 * 1024 + 1)])
def test_invalid_rescans_are_refused(report, bad_rescan):
    verdict = confirm(report, bad_rescan)
    assert verdict.status == "REFUSED" and verdict.exit_code == 2


def test_paths_outside_the_workspace_are_refused(workspace, report):
    verdict = confirm(report, "/etc/passwd")
    assert verdict.status == "REFUSED" and verdict.reason_code == "UNSAFE_PATH"


def test_confirm_cli_exit_codes_and_output(workspace, report):
    write(workspace, "good.json", passed(workspace))
    ok = runner.invoke(app, ["confirm", "--report", "out/report.json", "--rescan", "good.json"])
    assert ok.exit_code == 0 and json.loads(ok.stdout)["status"] == "PASS"
    write(workspace, "bad.json", events(workspace))
    bad = runner.invoke(app, ["confirm", "--report", "out/report.json", "--rescan", "bad.json"])
    assert bad.exit_code == 2 and json.loads(bad.stdout)["reason_code"] == "RESCAN_STILL_FAILING"
    assert (workspace / "out/report.json").read_bytes() == report.read_bytes()
