# SPDX-License-Identifier: Apache-2.0
import json
import os

import pytest

from conftest import FIXTURES
from nimbus.errors import NimbusError
from nimbus.ocsf_adapter import MAX_FINDINGS, MAX_JSON_BYTES, actionable, parse_findings
from nimbus.safe_io import read_bytes


def load_findings(path):
    return parse_findings(read_bytes(path, MAX_JSON_BYTES))


def event():
    return json.loads((FIXTURES / "ocsf/s3_public_access_fail.json").read_bytes())


def test_normalizes_failure():
    finding = parse_findings(json.dumps(event()).encode())[0]
    assert finding.check_result == "FAIL"
    assert finding.workflow_status == "New"
    assert finding.resource_name == "demo-nimbus-insecure-bucket"
    assert finding.region == "ap-south-1" and finding.account_id == "123456789012"
    assert finding.severity == "High" and finding.resource_count == 1
    assert finding.finding_uid.startswith("prowler-aws-s3_bucket_level_public_access_block-")
    assert actionable(finding)


@pytest.mark.parametrize("filename", ["s3_public_access_pass", "s3_public_access_suppressed"])
def test_not_actionable(filename):
    assert not any(actionable(f) for f in parse_findings((FIXTURES / f"ocsf/{filename}.json").read_bytes()))


def test_manual_is_valid_but_not_actionable():
    data = event()
    data["status_code"] = "MANUAL"
    assert not actionable(parse_findings(json.dumps(data).encode())[0])


def test_new_status_never_replaces_status_code():
    data = event()
    data["status_code"] = "PASS"
    data["status"] = "New"
    assert not actionable(parse_findings(json.dumps(data).encode())[0])


@pytest.mark.parametrize("filename,code", [
    ("wrong_class", "UNSUPPORTED_CLASS"),
    ("missing_status_code", "MISSING_RESULT"),
    ("conflicting_check_ids", "CHECK_ID_CONFLICT"),
])
def test_fixture_refusals(filename, code):
    with pytest.raises(NimbusError) as exc:
        parse_findings((FIXTURES / f"ocsf/{filename}.json").read_bytes())
    assert exc.value.code == code


def test_duplicate_failures_parse_as_batch():
    assert len(parse_findings((FIXTURES / "ocsf/two_failures.json").read_bytes())) == 2


def test_check_id_fallback():
    data = event()
    del data["metadata"]["event_code"]
    assert parse_findings(json.dumps(data).encode())[0].check_id == "s3_bucket_level_public_access_block"


def test_multiple_resources_are_counted():
    data = event()
    data["resources"] = [{"name": "x"}, {"name": "y"}]
    assert parse_findings(json.dumps(data).encode())[0].resource_count == 2


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(class_uid=True),
    lambda d: d.update(resources=[]),
    lambda d: d.update(resources=[{"name": ""}]),
    lambda d: d.update(metadata=[]),
    lambda d: d.update(status_code=42),
    lambda d: d.update(status_code="UNKNOWN"),
    lambda d: d.update(status_code="fail"),
    lambda d: d.update(status_code=None),
    lambda d: d.update(finding_info={"analytic": []}),
    lambda d: d.update(cloud={"region": 5}),
    lambda d: d.update(cloud=[]),
])
def test_malformed_profile(mutation):
    data = event()
    mutation(data)
    with pytest.raises(NimbusError):
        parse_findings(json.dumps(data).encode())


def test_unused_or_empty_optional_fields_never_refuse_the_batch():
    data = event()
    data["finding_info"]["title"] = "S3\tbucket"  # never read
    data["metadata"]["product"] = {"name": 7}  # never read
    data["cloud"]["region"] = ""
    data["resources"][0].pop("region", None)
    data["resources"][0]["uid"] = ""
    data["finding_info"]["uid"] = "uid-\u202e"
    data["severity"] = ""
    (finding,) = parse_findings(json.dumps(data).encode())
    assert (finding.region, finding.resource_uid, finding.finding_uid, finding.severity) == (None,) * 4
    assert finding.resource_name == "demo-nimbus-insecure-bucket" and actionable(finding)


@pytest.mark.parametrize("name", ["", "a\tb", "bucket\u200b"])
def test_required_strings_still_refuse_control_characters(name):
    data = event()
    data["resources"][0]["name"] = name
    with pytest.raises(NimbusError) as exc:
        parse_findings(json.dumps(data).encode())
    assert exc.value.code == "INVALID_OCSF_PROFILE"


@pytest.mark.parametrize("raw", [b"{", b"\xff", b"null", b"[]", b"[1]", b'{"a":1,"a":2}', b'{"a":NaN}', b"\x00"])
def test_bad_json(raw):
    with pytest.raises(NimbusError):
        parse_findings(raw)


def test_size_limit():
    with pytest.raises(NimbusError) as exc:
        parse_findings(b" " * (MAX_JSON_BYTES + 1))
    assert exc.value.code == "INPUT_TOO_LARGE"


def test_count_limit():
    with pytest.raises(NimbusError) as exc:
        parse_findings(json.dumps([{}] * (MAX_FINDINGS + 1)).encode())
    assert exc.value.code == "INPUT_TOO_LARGE"


def test_load_with_workspace_boundary(workspace):
    assert len(load_findings("fixtures/ocsf/s3_public_access_fail.json")) == 1
    with pytest.raises(NimbusError):
        load_findings("../escape.json")


def test_batch_checks_all_events():
    good = event()
    passed = event()
    passed["status_code"] = "PASS"
    assert [actionable(f) for f in parse_findings(json.dumps([passed, good]).encode())] == [False, True]
    with pytest.raises(NimbusError):
        parse_findings(json.dumps([good, {"class_uid": 2004}]).encode())


def test_findings_symlinks_hardlinks_and_fifo(workspace):
    source = workspace / "fixtures/ocsf/s3_public_access_fail.json"
    (workspace / "alias.json").symlink_to(source)
    with pytest.raises(NimbusError):
        load_findings("alias.json")
    os.link(source, workspace / "hard.json")
    with pytest.raises(NimbusError):
        load_findings("hard.json")
    os.mkfifo(workspace / "pipe.json")
    with pytest.raises(NimbusError):
        load_findings("pipe.json")


def test_file_size_checked_before_json_parse(workspace):
    (workspace / "large.json").write_bytes(b" " * (MAX_JSON_BYTES + 1))
    with pytest.raises(NimbusError) as exc:
        load_findings("large.json")
    assert exc.value.code == "INPUT_TOO_LARGE"
