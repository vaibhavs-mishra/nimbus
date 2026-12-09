# SPDX-License-Identifier: Apache-2.0
import json

import hcl2
import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import State

FAIL_JSON = "fixtures/ocsf/s3_public_access_fail.json"


def test_golden_proposal(workspace):
    report = analyze(FAIL_JSON, "fixtures/terraform/insecure")
    hcl = report.bundle.new_files["nimbus_public_access.tf"]
    assert hcl == (workspace / "fixtures/expected/nimbus_public_access.tf").read_text()
    patch = report.bundle.files["nimbus.patch"]
    assert patch.startswith("--- /dev/null\n+++ b/nimbus_public_access.tf\n")
    assert "resource" in hcl2.loads(hcl)
    assert hcl.count("= true") == 4
    remediation = report.results[0].remediation
    assert remediation.impact == "ADDITIVE" and not remediation.redeploy_required
    assert [(a.address, a.actions) for a in remediation.expected_plan] == [
        ("aws_s3_bucket_public_access_block.nimbus_demo", ["create"])]


def test_engine_refuses_ambiguous(workspace):
    report = analyze(FAIL_JSON, "fixtures/terraform/ambiguous")
    assert report.status == State.REFUSED and report.exit_code == 2
    assert report.reason_code == "AMBIGUOUS_RESOURCE"
    assert report.artifacts == [] and report.bundle.files == {}


def test_owned_compliant_block_is_no_change(workspace):
    report = analyze(FAIL_JSON, "fixtures/terraform/secure")
    assert report.status == State.NO_CHANGE and report.exit_code == 0
    assert report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.artifacts == []


@pytest.mark.parametrize("body", [
    "bucket = aws_s3_bucket.demo.id",
    "bucket = aws_s3_bucket.demo.bucket",
    'bucket = "demo-nimbus-insecure-bucket"',
])
def test_owned_incomplete_block_is_completed_in_place(workspace, body):
    root = _root_with_pab(workspace, "existing", body + "\n  ignore_public_acls = false")
    report = analyze(FAIL_JSON, root)
    assert report.status == State.PROPOSED and report.reason_code == "S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE"
    assert report.results[0].remediation.impact == "IN_PLACE"
    patch = report.bundle.files["nimbus.patch"]
    assert patch.startswith("--- a/pab.tf\n+++ b/pab.tf\n")
    assert "-  ignore_public_acls = false\n+  ignore_public_acls = true\n" in patch
    assert "+  restrict_public_buckets = true\n" in patch
    assert report.bundle.new_files == {}


def _root_with_pab(workspace, label, body):
    root = workspace / "fixtures/terraform/insecure"
    (root / "pab.tf").write_text(
        'resource "aws_s3_bucket" "other" {\n  bucket = "another-bucket"\n}\n'
        f'resource "aws_s3_bucket_public_access_block" "{label}" {{\n  {body}\n}}\n'
    )
    return root


@pytest.mark.parametrize("body", [
    "bucket = var.other",
    "bucket = local.name",
    "bucket = aws_s3_bucket.demo.arn",
    "bucket = aws_s3_bucket.missing.id",
    "bucket = aws_s3_bucket.other[0].id",
    "bucket = (aws_s3_bucket.other.id)",
    "bucket = data.aws_s3_bucket.other.id",
    'bucket = "another-bucket"\n  count = 1',
    'bucket = "another-bucket"\n  provider = aws.other',
    "block_public_acls = true",
])
def test_pab_that_may_target_bucket_refuses(workspace, body):
    report = analyze(FAIL_JSON, _root_with_pab(workspace, "existing", body))
    assert report.status == State.REFUSED
    assert report.reason_code == "EXISTING_PUBLIC_ACCESS_BLOCK"
    assert report.bundle.files == {}


@pytest.mark.parametrize("body", [
    'bucket = "another-bucket"',
    "bucket = aws_s3_bucket.other.id",
    "bucket = aws_s3_bucket.other.bucket",
])
def test_pab_for_different_literal_bucket_is_ignored(workspace, body):
    report = analyze(FAIL_JSON, _root_with_pab(workspace, "existing", body))
    assert report.status == State.PROPOSED
    expected = (workspace / "fixtures/expected/nimbus_public_access.tf").read_text()
    assert report.bundle.new_files["nimbus_public_access.tf"] == expected


def test_generated_label_collision_refuses(workspace):
    report = analyze(FAIL_JSON, _root_with_pab(workspace, "nimbus_demo", 'bucket = "another-bucket"'))
    assert report.reason_code == "EXISTING_PUBLIC_ACCESS_BLOCK"


def test_generated_file_already_present_refuses(workspace):
    (workspace / "fixtures/terraform/insecure/nimbus_public_access.tf").write_text("# earlier proposal\n")
    report = analyze(FAIL_JSON, "fixtures/terraform/insecure")
    assert report.reason_code == "GENERATED_FILE_EXISTS"


@pytest.mark.parametrize("filename", ["s3_public_access_pass", "s3_public_access_suppressed", "unsupported_check"])
def test_engine_nochange_without_reading_root(workspace, filename):
    report = analyze(f"fixtures/ocsf/{filename}.json", "absent-root")
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.results == [] and report.artifacts == []


def test_unsupported_failure_is_counted(workspace):
    report = analyze("fixtures/ocsf/unsupported_check.json", "absent-root")
    assert report.summary.skipped_unsupported == 1 and report.summary.eligible == 0


def test_report_schema(workspace):
    report = analyze(FAIL_JSON, "fixtures/terraform/insecure")
    data = report.model_dump(mode="json")
    assert set(data) == {"schema_version", "status", "reason_code", "message", "summary", "results",
                         "artifacts", "validation", "caveats"}
    assert data["schema_version"] == "1.0.0"
    assert data["status"] == "PROPOSED"
    assert data["reason_code"] == "S3_PUBLIC_ACCESS_BLOCK_MISSING"
    assert data["results"][0]["target"]["source_file"] == "main.tf"
    # The specification's complete report example is the report golden contract.
    contract = (FIXTURES.parent / "docs/data-contract.md").read_text()
    expected = json.loads(contract.split("```json\n", 1)[1].split("```", 1)[0])
    assert data == expected


def test_safe_internal_error(workspace, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("SECRET VALUE")
    monkeypatch.setattr("nimbus.engine.index_root", broken)
    report = analyze(FAIL_JSON, "fixtures/terraform/insecure")
    assert report.status == State.REFUSED and report.exit_code == 3
    assert report.reason_code == "INTERNAL_ERROR"
    assert "SECRET" not in report.json_text()
