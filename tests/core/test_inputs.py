# SPDX-License-Identifier: Apache-2.0
"""Step 5 inputs: directories, Prowler CSV and ASFF, de-duplication, limits and path safety.

The CSV and ASFF files are derived from the real OCSF fixture inside the tests (nothing generated is committed).
"""
import csv
import io
import json
import os
import sys
import unicodedata
from pathlib import Path

import pytest

from conftest import FIXTURES
from nimbus import inputs
from nimbus.deliver import run_fix
from nimbus.engine import analyze, load_inputs
from nimbus.errors import NimbusError
from nimbus.inputs import load_findings_any, parse_asff_findings, parse_csv_findings
from nimbus.models import State
from nimbus.ocsf_adapter import MAX_FINDINGS, MAX_JSON_BYTES, actionable, parse_findings
from nimbus.rescan import confirm
from nimbus.safe_io import has_control, read_bytes, scrub


def load_findings(path):
    """The single-file OCSF reader every other input path must match."""
    return parse_findings(read_bytes(path, MAX_JSON_BYTES))


FINDINGS = Path("fixtures/ocsf/real_v06.json")
RESCAN1 = Path("fixtures/ocsf/real_v06_rescan1.json")
ROOT = Path("fixtures/terraform/real_v06")
STATE = Path("fixtures/state/real_v06.json")
HEADER = (FIXTURES / "ocsf/v07_csv_header.txt").read_text().strip().split(";")
REQUIRED = ("CHECK_ID", "STATUS", "MUTED", "RESOURCE_UID", "RESOURCE_NAME", "REGION", "ACCOUNT_UID",
            "SEVERITY", "FINDING_UID", "CHECK_TITLE")
STATE_ONLY_CHECKS = {
    "sqs_queues_server_side_encryption_enabled", "kms_cmk_rotation_enabled", "vpc_subnet_no_public_ip_by_default",
    "cognito_user_pool_deletion_protection_enabled", "cognito_user_pool_password_policy_lowercase",
    "cognito_user_pool_password_policy_uppercase", "cognito_user_pool_password_policy_number",
    "cognito_user_pool_password_policy_symbol", "cognito_user_pool_password_policy_minimum_length_14",
}


# --- helpers: derive the other representations from the real OCSF scan -------------------------------------------

def ocsf_events(workspace, path=FINDINGS):
    return json.loads((workspace / path).read_text())


def escaped(value):
    """Prowler's formula escape (`utils.sanitize_csv_value`)."""
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def csv_row(event, **overrides):
    resource = event["resources"][0]
    row = dict.fromkeys(HEADER, "")
    row.update(
        AUTH_METHOD="profile", PROVIDER="aws", PROWLER_VERSION="5.51.0", PARTITION="aws",
        ACCOUNT_UID=event["cloud"]["account"]["uid"], FINDING_UID=event["finding_info"]["uid"],
        CHECK_ID=event["metadata"]["event_code"], CHECK_TITLE=event["finding_info"]["title"],
        STATUS=event["status_code"], MUTED="True" if event.get("status") == "Suppressed" else "False",
        SEVERITY=event["severity"].lower(), RESOURCE_UID=resource.get("uid", ""), RESOURCE_NAME=resource["name"],
        REGION=resource.get("region", ""), STATUS_EXTENDED=event.get("status_detail", ""),
    )
    row.update(overrides)
    return row


def to_csv(events, *, columns=HEADER, rows=None, newline="\r\n"):
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=";", lineterminator=newline)
    writer.writerow(columns)
    for row in rows if rows is not None else [csv_row(e) for e in events]:
        writer.writerow([escaped(row[c]) if c in row else "" for c in columns])
    return out.getvalue().encode()


def asff_event(event):
    resource = event["resources"][0]
    muted = event.get("status") == "Suppressed"
    status = "WARNING" if muted else {"PASS": "PASSED", "FAIL": "FAILED"}[event["status_code"]]
    return {
        "SchemaVersion": "2018-10-08",
        "Id": "prowler-" + event["finding_info"]["uid"],
        "GeneratorId": "prowler-" + event["metadata"]["event_code"],
        "AwsAccountId": event["cloud"]["account"]["uid"],
        "Severity": {"Label": event["severity"].lower()},
        "Title": event["finding_info"]["title"],
        "Resources": [{"Id": resource.get("uid") or resource["name"], "Region": resource.get("region", ""),
                       "Type": "Other", "Partition": "aws"}],
        "Compliance": {"Status": status},
    }


def to_asff(events):
    return json.dumps([asff_event(e) for e in events if e["status_code"] != "MANUAL"]).encode()


def view(report, *, names=True):
    results = [(r.finding.check_id, r.finding.resource_name if names else None, r.status, r.reason_code,
                r.target and (r.target.terraform_address, r.target.source_file, r.target.match_basis),
                r.remediation and (r.remediation.impact, r.remediation.disruption))
               for r in report.results]
    return results, report.summary


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def code(excinfo):
    return excinfo.value.code


# --- the fixture header ------------------------------------------------------------------------------------------

def test_header_fixture_is_the_prowler_5_51_0_csv_header():
    assert len(HEADER) == 44 and len(set(HEADER)) == 44
    assert HEADER[:3] == ["AUTH_METHOD", "TIMESTAMP", "ACCOUNT_UID"] and HEADER[-2:] == ["ACCOUNT_OU_UID", "ACCOUNT_OU_NAME"]
    assert set(REQUIRED) <= set(HEADER)


# --- CSV ---------------------------------------------------------------------------------------------------------

def test_csv_run_matches_the_ocsf_run(workspace):
    (workspace / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    ocsf = analyze(FINDINGS, ROOT, state=STATE)
    from_csv = analyze("scan.csv", ROOT, state=STATE)
    assert view(from_csv) == view(ocsf)
    assert view(analyze("scan.csv", ROOT)) == view(analyze(FINDINGS, ROOT))
    assert [f.finding_uid for f in load_findings_any(["scan.csv"])] == [f.finding_uid for f in load_findings(FINDINGS)]


def test_csv_fix_writes_the_golden_bundle(workspace):
    (workspace / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    report, _ = run_fix(Path("scan.csv"), ROOT, Path("out"), state=STATE)
    assert (report.status, report.reason_code) == (State.PROPOSED, "PARTIALLY_REFUSED")
    ocsf_report, _ = run_fix(FINDINGS, ROOT, Path("out-ocsf"), state=STATE)
    csv_files, ocsf_files = snapshot(workspace / "out"), snapshot(workspace / "out-ocsf")
    assert csv_files.keys() == ocsf_files.keys()
    # only the output directory name (printed in the recipes) and the finding severity casing may differ
    assert {n: b for n, b in csv_files.items() if n != "report.json"} == \
        {n: b.replace(b"out-ocsf", b"out") for n, b in ocsf_files.items() if n != "report.json"}
    assert view(report) == view(ocsf_report)


def test_csv_normalization():
    rows = [csv_row(ocsf_event(), RESOURCE_UID="", SEVERITY="", REGION="", CHECK_TITLE="", FINDING_UID="")]
    (finding,) = parse_csv_findings(to_csv(None, rows=rows))
    assert (finding.check_result, finding.workflow_status) == ("FAIL", None)
    assert (finding.resource_uid, finding.severity, finding.region, finding.finding_uid) == (None,) * 4
    assert finding.resource_count == 1 and finding.account_id == "123456789012"


def ocsf_event():
    return {
        "class_uid": 2004, "metadata": {"event_code": "s3_bucket_secure_transport_policy"},
        "finding_info": {"uid": "prowler-uid-1", "title": "TLS"}, "severity": "High", "status_code": "FAIL",
        "cloud": {"account": {"uid": "123456789012"}},
        "resources": [{"name": "my-bucket", "uid": "arn:aws:s3:::my-bucket", "region": "us-east-1"}],
    }


def test_muted_csv_row_is_not_eligible(workspace):
    event = ocsf_event()
    muted = csv_row(event, MUTED="True")
    (finding,) = parse_csv_findings(to_csv(None, rows=[muted]))
    assert finding.workflow_status == "Suppressed" and not actionable(finding)
    (workspace / "muted.csv").write_bytes(to_csv(None, rows=[muted]))
    (workspace / "open.csv").write_bytes(to_csv(None, rows=[csv_row(event)]))
    assert analyze("muted.csv", "fixtures/terraform/insecure").summary.eligible == 0
    assert analyze("open.csv", "fixtures/terraform/insecure").summary.eligible == 1


def test_muted_must_be_a_boolean_word():
    for bad in ("", "yes", "1"):
        with pytest.raises(NimbusError) as exc:
            parse_csv_findings(to_csv(None, rows=[csv_row(ocsf_event(), MUTED=bad)]))
        assert code(exc) == "INVALID_OCSF_PROFILE"
    (finding,) = parse_csv_findings(to_csv(None, rows=[csv_row(ocsf_event(), MUTED="true")]))
    assert finding.workflow_status == "Suppressed"


@pytest.mark.parametrize("cell, expected", [
    ("'=SUM(A1)", "=SUM(A1)"), ("'+1", "+1"), ("'-x", "-x"), ("'@name", "@name"),
    ("''=x", "''=x"), ("'plain", "'plain"), ("'", "'"), ("=raw", "=raw"), ("a'=b", "a'=b"),
])
def test_formula_escape_strips_exactly_one_quote(cell, expected):
    row = csv_row(ocsf_event(), RESOURCE_NAME=cell, TIMESTAMP="x")
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=";", lineterminator="\r\n")
    writer.writerow(HEADER)
    writer.writerow([cell if c == "RESOURCE_NAME" else row[c] for c in HEADER])
    (finding,) = parse_csv_findings(out.getvalue().encode())
    assert finding.resource_name == expected


def test_formula_escape_roundtrip_with_prowler_writer():
    names = ["=cmd|' /C calc'!A0", "+1+1", "-5x", "@SUM(1)", "normal"]
    rows = [csv_row(ocsf_event(), RESOURCE_NAME=n) for n in names]
    assert [f.resource_name for f in parse_csv_findings(to_csv(None, rows=rows))] == names


def test_csv_accepts_lf_embedded_newlines_in_unused_cells_and_a_bom():
    row = csv_row(ocsf_event(), RISK="line one\nline two; with a delimiter")
    raw = to_csv(None, rows=[row], newline="\n")
    assert len(parse_csv_findings(raw)) == 1
    assert len(parse_csv_findings(b"\xef\xbb\xbf" + raw)) == 1


def test_csv_needs_only_the_ten_required_columns():
    rows = [csv_row(ocsf_event())]
    assert len(parse_csv_findings(to_csv(None, columns=REQUIRED, rows=rows))) == 1


@pytest.mark.parametrize("column", REQUIRED)
def test_csv_missing_required_column(column):
    columns = [c for c in HEADER if c != column]
    with pytest.raises(NimbusError) as exc:
        parse_csv_findings(to_csv(None, columns=columns, rows=[csv_row(ocsf_event())]))
    assert code(exc) == "INVALID_OCSF_PROFILE"


def test_csv_duplicate_header_is_refused():
    with pytest.raises(NimbusError) as exc:
        parse_csv_findings(to_csv(None, columns=[*HEADER, "STATUS"], rows=[csv_row(ocsf_event())]))
    assert code(exc) == "INVALID_OCSF_PROFILE"


@pytest.mark.parametrize("raw", [
    b"", b"\n", b"just text", b"\xff\xfe\x00", b"CHECK_ID;STATUS\r\n",  # not a findings CSV
    ";".join(HEADER).encode() + b"\r\n",  # header only: nothing to analyze
])
def test_csv_garbage_and_empty(raw):
    with pytest.raises(NimbusError) as exc:
        parse_csv_findings(raw)
    assert code(exc) == "INVALID_OCSF_PROFILE"


def test_csv_ragged_rows_status_and_control_characters():
    good = ";".join(csv_row(ocsf_event())[c] for c in REQUIRED)
    head = ";".join(REQUIRED)
    for body in (good + ";extra", ";".join(good.split(";")[:-1])):
        with pytest.raises(NimbusError) as exc:
            parse_csv_findings(f"{head}\r\n{body}\r\n".encode())
        assert code(exc) == "INVALID_OCSF_PROFILE"
    for status in ("", "pass", "FAILED", "NOT_AVAILABLE"):
        with pytest.raises(NimbusError) as exc:
            parse_csv_findings(to_csv(None, rows=[csv_row(ocsf_event(), STATUS=status)]))
        assert code(exc) == "MISSING_RESULT"
    for column in ("CHECK_ID", "RESOURCE_NAME"):
        for value in ("", "  ", "a\tb", "a\x07b"):
            with pytest.raises(NimbusError) as exc:
                parse_csv_findings(to_csv(None, rows=[csv_row(ocsf_event(), **{column: value})]))
            assert code(exc) == "INVALID_OCSF_PROFILE"
    # optional cells: an empty or control-character value is absent, never a refusal (CHECK_TITLE is not read)
    rows = [csv_row(ocsf_event(), SEVERITY="hi\x01gh", REGION="eu-\u202ewest-1", CHECK_TITLE="a\tb")]
    (finding,) = parse_csv_findings(to_csv(None, rows=rows))
    assert (finding.severity, finding.region) == (None, None)


def test_csv_field_limit_is_local_and_restored():
    before = csv.field_size_limit()
    huge = csv_row(ocsf_event(), RISK="x" * ((1 << 20) + 1))
    with pytest.raises(NimbusError) as exc:
        parse_csv_findings(to_csv(None, rows=[huge]))
    assert code(exc) == "INVALID_OCSF_PROFILE"
    assert csv.field_size_limit() == before
    ok = csv_row(ocsf_event(), RISK="x" * (1 << 19))
    assert len(parse_csv_findings(to_csv(None, rows=[ok]))) == 1
    assert csv.field_size_limit() == before


# --- ASFF --------------------------------------------------------------------------------------------------------

def test_asff_normalization():
    event = ocsf_event()
    (finding,) = parse_asff_findings(to_asff([event]))
    assert finding.check_id == "s3_bucket_secure_transport_policy"
    assert (finding.check_result, finding.workflow_status, finding.severity) == ("FAIL", None, "high")
    assert finding.resource_uid == finding.resource_name == "arn:aws:s3:::my-bucket"
    assert (finding.region, finding.account_id) == ("us-east-1", "123456789012")
    assert finding.finding_uid == "prowler-prowler-uid-1" and finding.resource_count == 1


def test_asff_muted_warning_is_never_eligible():
    muted = ocsf_event()
    muted["status"] = "Suppressed"
    (finding,) = parse_asff_findings(to_asff([muted]))
    assert (finding.check_result, finding.workflow_status) == ("MANUAL", "Suppressed") and not actionable(finding)


def test_asff_pass_and_refusals():
    passed = ocsf_event()
    passed["status_code"] = "PASS"
    assert parse_asff_findings(to_asff([passed]))[0].check_result == "PASS"
    base = asff_event(ocsf_event())
    for mutate, expected in [
        (lambda e: e["Compliance"].update(Status="NOT_AVAILABLE"), "MISSING_RESULT"),
        (lambda e: e.pop("Compliance"), "MISSING_RESULT"),
        (lambda e: e.update(Resources=[]), "INVALID_OCSF_PROFILE"),
        (lambda e: e["Resources"][0].update(Id=""), "INVALID_OCSF_PROFILE"),
        (lambda e: e.update(GeneratorId="prowler-"), "INVALID_OCSF_PROFILE"),
        (lambda e: e.update(GeneratorId=7), "INVALID_OCSF_PROFILE"),
    ]:
        event = json.loads(json.dumps(base))
        mutate(event)
        with pytest.raises(NimbusError) as exc:
            parse_asff_findings(json.dumps([event]).encode())
        assert code(exc) == expected
    for raw, expected in [(b"{}", "INVALID_OCSF_PROFILE"), (b"[]", "INVALID_OCSF_PROFILE"), (b"[1]", "INVALID_OCSF_PROFILE"),
                          (b"{", "INVALID_JSON")]:
        with pytest.raises(NimbusError) as exc:
            parse_asff_findings(raw)
        assert code(exc) == expected


def test_asff_run_cannot_match_by_literal_name_and_needs_state(workspace):
    (workspace / "scan.asff.json").write_bytes(to_asff(ocsf_events(workspace)))
    ocsf = analyze(FINDINGS, ROOT, state=STATE)
    without = analyze("scan.asff.json", ROOT)
    eligible = [r for r in without.results if r.finding.check_result == "FAIL"]
    assert len(eligible) == 24
    for result in eligible:
        if result.status == State.PROPOSED:  # account-level singletons need no name
            assert result.target.match_basis.value == "SINGLETON", result.finding.check_id
            continue
        assert result.status == State.REFUSED
        expected = "STATE_REQUIRED" if result.finding.check_id in STATE_ONLY_CHECKS else "NO_MATCHING_RESOURCE"
        assert result.reason_code == expected, result.finding.check_id
    assert sum(r.status == State.REFUSED for r in eligible) >= 20
    assert not any(r.target and r.target.match_basis.value == "LITERAL_NAME" for r in without.results)
    # With the state the resource ARN is the identifier: the state-ARN rules match exactly like the OCSF run.
    with_state = analyze("scan.asff.json", ROOT, state=STATE)
    ocsf_by_uid = {r.finding.resource_uid + r.finding.check_id: r for r in ocsf.results}
    matched = 0
    for result in with_state.results:
        if result.finding.check_id in STATE_ONLY_CHECKS and result.finding.check_result == "FAIL":
            twin = ocsf_by_uid[result.finding.resource_uid + result.finding.check_id]
            assert (result.status, result.reason_code, result.target, result.remediation.impact if result.remediation else None) == \
                (twin.status, twin.reason_code, twin.target, twin.remediation.impact if twin.remediation else None)
            matched += result.status == State.PROPOSED
    assert matched >= 1


def test_asff_state_arn_beats_literal_name(workspace):
    (workspace / "scan.asff.json").write_bytes(to_asff(ocsf_events(workspace)))
    with_state = analyze("scan.asff.json", ROOT, state=STATE)
    proposed = [r for r in with_state.results if r.status == State.PROPOSED]
    bases = {r.target.match_basis.value for r in proposed}
    assert "STATE_ID" in bases and "LITERAL_NAME" not in bases


# --- sniffing and dispatch ---------------------------------------------------------------------------------------

def test_unknown_suffix_is_sniffed(workspace):
    events = ocsf_events(workspace)
    (workspace / "a.json").write_bytes(to_asff(events))
    (workspace / "b.json").write_bytes((workspace / FINDINGS).read_bytes())
    (workspace / "c.txt").write_bytes(to_csv(events))
    (workspace / "d.data").write_bytes(json.dumps(events[0]).encode())  # a single OCSF object is OCSF
    assert load_findings_any(["a.json"])[0].finding_uid.startswith("prowler-prowler-")
    assert load_findings_any(["b.json"]) == load_findings(FINDINGS)
    assert load_findings_any(["c.txt"])[0].finding_uid == events[0]["finding_info"]["uid"]
    assert len(load_findings_any(["d.data"])) == 1


@pytest.mark.parametrize("raw, expected", [
    (b"{", "INVALID_JSON"), (b"hello", "INVALID_JSON"), (b"[]", "INVALID_OCSF_PROFILE"),
    (b'[{"class_uid": 3002}]', "UNSUPPORTED_CLASS"), (b"[{}]", "UNSUPPORTED_CLASS"), (b"null", "INVALID_OCSF_PROFILE"),
    (b'[{"class_uid": 2004, "metadata": {"event_code": "x"}}]', "MISSING_RESULT"),
])
def test_a_single_json_file_keeps_the_ocsf_refusal_codes(workspace, raw, expected):
    (workspace / "x.json").write_bytes(raw)
    with pytest.raises(NimbusError) as via_any:
        load_findings_any(["x.json"])
    with pytest.raises(NimbusError) as via_ocsf:
        load_findings("x.json")
    assert (via_any.value.code, str(via_any.value)) == (via_ocsf.value.code, str(via_ocsf.value))


def test_single_ocsf_path_is_unchanged_for_every_fixture(workspace):
    for path in sorted((workspace / "fixtures/ocsf").glob("*.json")):
        relative = path.relative_to(workspace)
        try:
            expected = load_findings(relative)
        except NimbusError as error:
            with pytest.raises(NimbusError) as exc:
                load_findings_any([relative])
            assert (exc.value.code, str(exc.value)) == (error.code, str(error)), path.name
        else:
            assert load_findings_any([relative]) == expected, path.name


def test_load_inputs_dispatch(workspace):
    raw = (workspace / FINDINGS).read_bytes()
    parsed = load_findings(FINDINGS)
    assert load_inputs(raw, None) == parsed
    assert load_inputs(FINDINGS, None) == parsed
    assert load_inputs(str(FINDINGS), None) == parsed
    assert load_inputs([FINDINGS], None) == parsed
    assert load_inputs(parsed, None) == parsed
    with pytest.raises(NimbusError) as exc:  # an empty list is refused like load_findings_any([])
        load_inputs([], None)
    assert code(exc) == "INVALID_OCSF_PROFILE"
    (workspace / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    assert len(load_inputs([FINDINGS, Path("scan.csv")], None)) == 27  # later file wins; same uids collapse
    assert len(load_inputs(Path("scan.csv"), None)) == 27
    with pytest.raises(NimbusError):  # bytes stay OCSF-only
        load_inputs(to_csv(ocsf_events(workspace)), None)


# --- directories and de-duplication ------------------------------------------------------------------------------

def make_scan_dir(workspace, name="scans"):
    directory = workspace / name
    directory.mkdir()
    return directory


def test_directory_prefers_ocsf_then_csv_then_asff(workspace):
    events = ocsf_events(workspace)
    directory = make_scan_dir(workspace)
    stem = "prowler-output-123456789012-20261129"
    (directory / f"{stem}.ocsf.json").write_bytes((workspace / FINDINGS).read_bytes())
    (directory / f"{stem}.csv").write_bytes(to_csv(events[:2]))
    (directory / f"{stem}.asff.json").write_bytes(to_asff(events[:1]))
    (directory / "ignored.json").write_bytes(b"garbage")
    (directory / "notes.txt").write_bytes(b"garbage")
    (directory / "sub.csv.d").mkdir()
    assert load_findings_any(["scans"]) == load_findings(FINDINGS)
    # without the OCSF file the CSV is chosen, then ASFF
    (directory / f"{stem}.ocsf.json").unlink()
    assert len(load_findings_any(["scans"])) == 2
    (directory / f"{stem}.csv").unlink()
    assert len(load_findings_any(["scans"])) == 1
    assert load_findings_any([directory])[0].finding_uid.startswith("prowler-prowler-")  # absolute path too


def test_directory_scans_are_ordered_by_name_and_the_later_scan_wins(workspace):
    events = ocsf_events(workspace)
    directory = make_scan_dir(workspace)
    older = [dict(e) for e in events]
    newer = [dict(e, status_code="PASS") for e in events[:3]]  # the same three finding uids, now PASS
    (directory / "prowler-output-123456789012-20261128.ocsf.json").write_text(json.dumps(older))
    (directory / "prowler-output-123456789012-20261129.csv").write_bytes(to_csv(newer))
    loaded = load_findings_any(["scans"])
    assert len(loaded) == 27
    by_uid = {f.finding_uid: f for f in loaded}
    assert [by_uid[e["finding_info"]["uid"]].check_result for e in events[:3]] == ["PASS"] * 3
    assert [f.check_result for f in loaded[:-3]] == [e["status_code"] for e in events[3:]]
    # the winner keeps the position of the later file; the older copies are dropped
    assert [f.finding_uid for f in loaded[-3:]] == [e["finding_info"]["uid"] for e in events[:3]]


def test_explicit_path_order_decides_the_winner(workspace):
    events = ocsf_events(workspace)
    (workspace / "a.csv").write_bytes(to_csv(events[:2]))
    (workspace / "b.csv").write_bytes(to_csv([dict(e, status_code="PASS") for e in events[:2]]))
    assert [f.check_result for f in load_findings_any(["a.csv", "b.csv"])] == ["PASS", "PASS"]
    assert [f.check_result for f in load_findings_any(["b.csv", "a.csv"])] == [e["status_code"] for e in events[:2]]


def test_duplicates_inside_one_file_are_untouched_and_null_uids_are_kept(workspace):
    event = ocsf_event()
    rows = [csv_row(event), csv_row(event), csv_row(event, FINDING_UID=""), csv_row(event, FINDING_UID="")]
    (workspace / "dups.csv").write_bytes(to_csv(None, rows=rows))
    (workspace / "other.csv").write_bytes(to_csv(None, rows=[csv_row(event, FINDING_UID="")]))
    assert len(load_findings_any(["dups.csv"])) == 4
    # no uid occurs in two files, and rows without a finding_uid are never de-duplicated
    assert len(load_findings_any(["dups.csv", "other.csv"])) == 5


def test_directory_without_supported_files_or_with_empty_scan(workspace):
    directory = make_scan_dir(workspace, "empty")
    (directory / "readme.txt").write_text("x")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["empty"])
    assert code(exc) == "INVALID_OCSF_PROFILE"
    (directory / "scan.ocsf.json").write_text("[]")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["empty"])
    assert code(exc) == "INVALID_OCSF_PROFILE"


def test_no_paths_is_refused():
    with pytest.raises(NimbusError) as exc:
        load_findings_any([])
    assert code(exc) == "INVALID_OCSF_PROFILE"


def test_fix_accepts_several_files_and_a_directory(workspace):
    events = ocsf_events(workspace)
    directory = make_scan_dir(workspace)
    (directory / "one-20261128.csv").write_bytes(to_csv(events[:10]))
    (directory / "one-20261129.csv").write_bytes(to_csv(events[10:]))
    report, _ = run_fix(Path("scans"), ROOT, Path("out"), state=STATE)
    golden, _ = run_fix(FINDINGS, ROOT, Path("out-ocsf"), state=STATE)
    assert view(report) == view(golden) or sorted(map(str, view(report)[0])) == sorted(map(str, view(golden)[0]))
    assert report.summary == golden.summary
    report2, _ = run_fix([Path("scans/one-20261128.csv"), Path("scans/one-20261129.csv")], ROOT, Path("out2"), state=STATE)
    assert report2.summary == golden.summary


# --- limits ------------------------------------------------------------------------------------------------------

def minimal_rows(count, prefix="u"):
    return [csv_row(ocsf_event(), FINDING_UID=f"{prefix}-{i}") for i in range(count)]


def test_event_count_limit_per_file_and_across_files(workspace):
    over = to_csv(None, columns=REQUIRED, rows=minimal_rows(MAX_FINDINGS + 1))
    with pytest.raises(NimbusError) as exc:
        parse_csv_findings(over)
    assert code(exc) == "INPUT_TOO_LARGE"
    half = MAX_FINDINGS // 2 + 1
    (workspace / "a.csv").write_bytes(to_csv(None, columns=REQUIRED, rows=minimal_rows(half, "a")))
    (workspace / "b.csv").write_bytes(to_csv(None, columns=REQUIRED, rows=minimal_rows(half, "b")))
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["a.csv", "b.csv"])
    assert code(exc) == "INPUT_TOO_LARGE"
    assert len(load_findings_any(["a.csv"])) == half


def test_events_that_collapse_by_deduplication_still_count_against_the_limit(workspace):
    half = MAX_FINDINGS // 2 + 1
    rows = minimal_rows(half)
    for name in ("a.csv", "b.csv"):
        (workspace / name).write_bytes(to_csv(None, columns=REQUIRED, rows=rows))
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["a.csv", "b.csv"])
    assert code(exc) == "INPUT_TOO_LARGE"


def test_asff_event_count_limit():
    raw = json.dumps([{}] * (MAX_FINDINGS + 1)).encode()
    with pytest.raises(NimbusError) as exc:
        parse_asff_findings(raw)
    assert code(exc) == "INPUT_TOO_LARGE"


@pytest.mark.parametrize("name", ["big.csv", "big.asff.json", "big.ocsf.json", "big.json", "big.dat"])
def test_file_size_limit_is_checked_before_parsing(workspace, name):
    (workspace / name).write_bytes(b" " * (MAX_JSON_BYTES + 1))
    with pytest.raises(NimbusError) as exc:
        load_findings_any([name])
    assert code(exc) == "INPUT_TOO_LARGE"


def test_directory_file_limit(workspace, monkeypatch):
    monkeypatch.setattr(inputs, "MAX_FILES", 2)
    directory = make_scan_dir(workspace)
    for stem in ("a", "b", "c"):
        (directory / f"{stem}.csv").write_bytes(to_csv(None, rows=[csv_row(ocsf_event(), FINDING_UID=stem)]))
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "INPUT_TOO_LARGE"


# --- path safety -------------------------------------------------------------------------------------------------

def test_symlinks_hardlinks_and_escapes_are_refused(workspace, tmp_path_factory):
    events = ocsf_events(workspace)
    (workspace / "scan.csv").write_bytes(to_csv(events))
    (workspace / "alias.csv").symlink_to(workspace / "scan.csv")
    os.link(workspace / "scan.csv", workspace / "hard.csv")
    os.mkfifo(workspace / "pipe.csv")
    outside = tmp_path_factory.mktemp("outside")
    (outside / "scan.csv").write_bytes(to_csv(events))
    for bad in ("alias.csv", "hard.csv", "pipe.csv", "../scan.csv", str(outside / "scan.csv"),
                "back\\slash.csv", "tab\t.csv", "bidi\u202e.csv", "zero\u200bwidth.csv"):
        with pytest.raises(NimbusError) as exc:
            load_findings_any([bad])
        assert code(exc) == "UNSAFE_PATH", bad
    # the first path is fine, a later bad one still refuses the whole input
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scan.csv", "alias.csv"])
    assert code(exc) == "UNSAFE_PATH"


def test_directory_members_symlinks_and_special_files_are_refused(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    directory = make_scan_dir(workspace)
    (directory / "good.csv").write_bytes(to_csv(ocsf_events(workspace)[:1]))
    (directory / "link.csv").symlink_to(outside / "scan.csv")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "UNSAFE_PATH"
    (directory / "link.csv").unlink()
    (directory / "dir.ocsf.json").mkdir()
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "UNSAFE_PATH"
    (directory / "dir.ocsf.json").rmdir()
    os.link(directory / "good.csv", directory / "twin.csv")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "UNSAFE_PATH"


def test_symlinked_or_escaping_directories_are_refused(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    (workspace / "linkdir").symlink_to(outside, target_is_directory=True)
    for bad in ("linkdir", str(outside), "../" + outside.name, "scans/../scans"):
        with pytest.raises(NimbusError) as exc:
            load_findings_any([bad])
        assert code(exc) == "UNSAFE_PATH", bad
    directory = make_scan_dir(workspace)
    (directory / "nested").symlink_to(outside, target_is_directory=True)
    with pytest.raises(NimbusError):
        load_findings_any(["scans/nested/scan.csv"])


def test_workspace_boundary_applies_to_directories(workspace):
    sub = workspace / "ws"
    sub.mkdir()
    (sub / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)))
    assert len(load_findings_any(["scan.csv"], workspace=sub)) == 27
    assert len(load_findings_any(["."], workspace=sub)) == 27
    with pytest.raises(NimbusError) as exc:
        load_findings_any([workspace / "fixtures/ocsf"], workspace=sub)
    assert code(exc) == "UNSAFE_PATH"


def test_messages_never_echo_cell_values():
    secret = "SECRET-VALUE-123"
    for kwargs in ({"STATUS": secret}, {"MUTED": secret}, {"CHECK_ID": secret + "\x01"}):
        with pytest.raises(NimbusError) as exc:
            parse_csv_findings(to_csv(None, rows=[csv_row(ocsf_event(), **kwargs)]))
        assert secret not in str(exc.value)


# --- confirm --rescan --------------------------------------------------------------------------------------------

def test_confirm_accepts_csv_and_directory_rescans(workspace):
    report, _ = run_fix(FINDINGS, ROOT, Path("out"), state=STATE)
    assert report.exit_code == 2
    rescan = ocsf_events(workspace, RESCAN1)
    (workspace / "rescan.csv").write_bytes(to_csv(rescan))
    directory = make_scan_dir(workspace, "rescans")
    (directory / "scan-1.csv").write_bytes(to_csv(rescan))
    expected = confirm("out/report.json", RESCAN1).model_dump()
    assert expected["status"] in ("PASS", "FAIL", "WARN") and expected["items"]
    assert confirm("out/report.json", "rescan.csv").model_dump() == expected
    assert confirm("out/report.json", "rescans").model_dump() == expected
    assert confirm("out/report.json", (workspace / RESCAN1).read_bytes()).model_dump() == expected
    assert confirm("out/report.json", to_csv(rescan)).status == "REFUSED"  # bytes stay OCSF-only
    assert confirm("out/report.json", "missing-dir").status == "REFUSED"


# --- 0.9.0: missing inputs, repeated paths, parent workspaces, one control-character definition --------------------

@pytest.mark.parametrize("path", ["missing.csv", "missing.json", "missing-dir/scan.ocsf.json"])
def test_missing_findings_are_input_not_found(workspace, path):
    with pytest.raises(NimbusError) as exc:
        load_findings_any([path])
    assert code(exc) == "INPUT_NOT_FOUND"


def test_missing_state_is_input_not_found(workspace):
    report = analyze(FINDINGS, ROOT, state="missing-state.json")
    assert (report.status, report.reason_code) == (State.REFUSED, "INPUT_NOT_FOUND")


def test_the_same_file_given_twice_is_read_once(workspace):
    events = ocsf_events(workspace)
    for event in events:
        event["finding_info"].pop("uid", None)  # uid-less events are never de-duplicated by uid
    (workspace / "nouid.json").write_text(json.dumps(events))
    once = load_findings_any(["nouid.json"])
    assert load_findings_any(["nouid.json", "nouid.json", str(workspace / "nouid.json")]) == once
    scans = make_scan_dir(workspace)
    (scans / "a.ocsf.json").write_text(json.dumps(events))
    assert load_findings_any(["scans", "scans/a.ocsf.json"]) == once
    report = analyze(["nouid.json", "nouid.json"], ROOT, state=STATE)
    assert report.summary.findings_total == len(once)


def test_workspace_may_be_named_through_a_parent_component(workspace):
    (workspace / "inner").mkdir()
    expected = load_findings(FINDINGS)
    assert load_findings_any([FINDINGS], workspace="inner/..") == expected
    assert load_findings_any([FINDINGS], workspace=workspace / "inner" / "..") == expected
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["../" + str(FINDINGS)], workspace="inner")
    assert code(exc) == "UNSAFE_PATH"
    (workspace / "linked").symlink_to(workspace / "fixtures", target_is_directory=True)
    with pytest.raises(NimbusError) as exc:  # a symlink below the resolved boundary is still refused
        load_findings_any(["linked/ocsf/real_v06.json"], workspace="inner/..")
    assert code(exc) == "UNSAFE_PATH"


def test_control_character_helper_covers_every_format_character():
    expected = {c for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) == "Cf"}
    expected |= set(range(0x20)) | {0x7F} | set(range(0x80, 0xA0))
    assert {c for c in expected if not has_control(chr(c))} == set()  # every C0, DEL, C1, bidi and Cf
    assert not any(has_control(text) for text in ("plain", "ünïcode ✓", "日本語", "a b", "\u00a0", "e\u0301"))
    assert scrub("a\x1b[0m\u202eb\u200bc\td") == "a?[0m?b?c?d"


def test_directory_fifo_member_with_a_matching_suffix_is_refused_not_opened(workspace):
    directory = make_scan_dir(workspace)
    os.mkfifo(directory / "pipe.ocsf.json")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "UNSAFE_PATH"


def test_directory_entry_limit_counts_every_entry(workspace, monkeypatch):
    monkeypatch.setattr(inputs, "MAX_DIRECTORY_ENTRIES", 3)
    directory = make_scan_dir(workspace)
    (directory / "scan.csv").write_bytes(to_csv(ocsf_events(workspace)[:1]))
    for name in ("a.txt", "b.txt"):
        (directory / name).write_text("x")
    assert len(load_findings_any(["scans"])) == 1  # exactly at the limit
    (directory / "c.txt").write_text("x")
    with pytest.raises(NimbusError) as exc:
        load_findings_any(["scans"])
    assert code(exc) == "INPUT_TOO_LARGE"


def test_csv_row_with_extra_cells_is_refused_with_its_own_message():
    good = ";".join(csv_row(ocsf_event())[c] for c in REQUIRED)
    with pytest.raises(NimbusError, match="more cells than the header") as exc:
        parse_csv_findings(f"{';'.join(REQUIRED)}\r\n{good};extra;more\r\n".encode())
    assert code(exc) == "INVALID_OCSF_PROFILE"
