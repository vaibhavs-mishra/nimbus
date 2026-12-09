# SPDX-License-Identifier: Apache-2.0
"""v0.7 command-line surface: hints, schema, report.html, parameters, variable files and directory input."""
import copy
import json

import pytest
from typer.testing import CliRunner

from conftest import FIXTURES
from nimbus.cli import app

runner = CliRunner()
ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
BUCKET_EVENT = json.loads((FIXTURES / "ocsf" / "s3_public_access_fail.json").read_text())
TEMPLATE = BUCKET_EVENT[0] if isinstance(BUCKET_EVENT, list) else BUCKET_EVENT


def event(code, name, uid=None):
    found = copy.deepcopy(TEMPLATE)
    found["metadata"]["event_code"] = code
    found["finding_info"]["analytic"]["uid"] = code
    found["finding_info"]["uid"] = uid or f"prowler-aws-{code}-{name}"
    found["resources"][0]["name"] = name
    found["resources"][0]["uid"] = f"arn:aws:s3:::{name}"
    return found


def write(workspace, name, text):
    path = workspace / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if isinstance(text, str) else json.dumps(text))
    return name


def fix(*args):
    result = runner.invoke(app, ["fix", "--json", *args])
    return result, json.loads(result.stdout)


def test_hints_prints_one_sentence_per_code():
    result = runner.invoke(app, ["hints", "--json"])
    assert result.exit_code == 0
    hints = json.loads(result.stdout)
    assert "NO_MATCHING_RESOURCE" in hints and all(isinstance(v, str) and v for v in hints.values())


def test_schema_prints_the_three_contracts_and_rejects_others():
    for name in ("report", "plan-verdict", "confirm"):
        result = runner.invoke(app, ["schema", "--name", name])
        assert result.exit_code == 0 and "properties" in json.loads(result.stdout)
    assert runner.invoke(app, ["schema", "--name", "other"]).exit_code == 2


def test_fix_html_adds_one_self_contained_file_and_report_command_never_overwrites(workspace):
    result, data = fix("--findings", "fixtures/ocsf/estate.json", "--terraform-dir", "fixtures/terraform/estate",
                       "--state", "fixtures/state/estate.json", "--output-dir", "out", "--html")
    assert result.exit_code == 2 and "report.html" in data["artifacts"]
    page = (workspace / "out/report.html").read_text()
    assert 'id="nimbus-data"' in page and "Content-Security-Policy" in page
    # The only links are documentation URLs inside the embedded hint texts; nothing is loaded from the network.
    page_links = page.replace("https://vaibhavs-mishra.github.io/nimbus/docs/configuration/", "")
    assert "http://" not in page_links.replace("http://www.w3.org", "") and "https://" not in page_links
    again = runner.invoke(app, ["report", "--report", "out/report.json", "--output", "review.html"])
    assert again.exit_code == 0, again.output
    review = (workspace / "review.html").read_text()
    assert "nimbus.patch" in review and len(review) < 2 * len(page)  # report.html is not embedded in itself
    assert runner.invoke(app, ["report", "--report", "out/report.json", "--output", "review.html"]).exit_code == 0
    (workspace / "taken.html").write_text("different")
    clash = runner.invoke(app, ["report", "--report", "out/report.json", "--output", "taken.html"])
    assert clash.exit_code == 2 and "OUTPUT_CONFLICT" in clash.output
    assert (workspace / "taken.html").read_text() == "different"


def test_fix_without_html_writes_no_html(workspace):
    result, data = fix("--findings", "fixtures/ocsf/estate.json", "--terraform-dir", "fixtures/terraform/estate",
                       "--state", "fixtures/state/estate.json", "--output-dir", "out")
    assert "report.html" not in data["artifacts"] and not (workspace / "out/report.html").exists()


def test_report_command_refuses_outside_paths_and_bad_reports(workspace):
    (workspace / "bad.json").write_text("[]")
    assert runner.invoke(app, ["report", "--report", "bad.json", "--output", "x.html"]).exit_code == 2
    assert runner.invoke(app, ["report", "--report", "../report.json", "--output", "x.html"]).exit_code == 2
    assert not (workspace / "x.html").exists()


def test_report_command_writes_a_private_html_file_outside_terraform_directories(workspace):
    assert fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir",
               "fixtures/terraform/insecure", "--output-dir", "out")[0].exit_code == 0
    for output in ("review.txt", "fixtures/terraform/insecure/review.html", "fixtures/terraform/insecure/sub/r.html"):
        refused = runner.invoke(app, ["report", "--report", "out/report.json", "--output", output])
        assert refused.exit_code == 2 and refused.stderr.startswith("UNSAFE_PATH: "), output
    assert not (workspace / "review.txt").exists()
    assert not (workspace / "fixtures/terraform/insecure/review.html").exists()
    written = runner.invoke(app, ["report", "--report", "out/report.json", "--output", "review.html"])
    assert written.exit_code == 0, written.output
    assert (workspace / "review.html").stat().st_mode & 0o777 == 0o600


@pytest.fixture
def log_group(workspace):
    write(workspace, "tf/main.tf", 'resource "aws_cloudwatch_log_group" "app" {\n  name = "/app"\n}\n')
    write(workspace, "findings.json", [event("cloudwatch_log_group_kms_encryption_enabled", "/app")])


def test_kms_rule_refuses_without_a_configured_key_and_patches_with_one(workspace, log_group):
    base = ["--findings", "findings.json", "--terraform-dir", "tf"]
    result, data = fix(*base, "--output-dir", "o1")
    assert result.exit_code == 2
    assert [r["reason_code"] for r in data["results"]] == ["PARAMETER_REQUIRED"]
    write(workspace, "nimbus.toml", f'[parameters.kms_key_arn]\ndefault = "{ARN}"\n')
    result, data = fix(*base, "--output-dir", "o2")
    assert result.exit_code == 0, result.output
    assert [r["status"] for r in data["results"]] == ["PROPOSED"]
    assert f'+  kms_key_id = "{ARN}"' in (workspace / "o2/nimbus.patch").read_text()
    assert (workspace / "tf/main.tf").read_text().count("kms_key_id") == 0  # sources are never modified


def test_var_file_resolves_names_for_matching_only(workspace):
    write(workspace, "tf/main.tf", 'variable "env" {\n  default = "dev"\n}\n\n'
          'resource "aws_s3_bucket" "assets" {\n  bucket = "${var.env}-assets"\n}\n')
    write(workspace, "env/prod.tfvars", 'env = "prod"\n')
    write(workspace, "findings.json", [event("s3_bucket_level_public_access_block", "prod-assets")])
    base = ["--findings", "findings.json", "--terraform-dir", "tf"]
    _, data = fix(*base, "--output-dir", "o1")
    assert [r["reason_code"] for r in data["results"]] == ["NO_MATCHING_RESOURCE"]
    result, data = fix(*base, "--output-dir", "o2", "--var-file", "env/prod.tfvars")
    assert result.exit_code == 0, result.output
    assert data["results"][0]["target"]["terraform_address"] == "aws_s3_bucket.assets"
    assert "prod" not in json.dumps(data["results"][0]["target"])  # values are never echoed


def test_directory_input_with_several_representations_runs_once(workspace):
    write(workspace, "tf/main.tf", 'resource "aws_s3_bucket" "assets" {\n  bucket = "nimbus-assets"\n}\n')
    scan = [event("s3_bucket_level_public_access_block", "nimbus-assets")]
    write(workspace, "scan/prowler-output-1.ocsf.json", scan)
    result, data = fix("--findings", "scan", "--terraform-dir", "tf", "--output-dir", "o")
    assert result.exit_code == 0 and data["summary"]["findings_total"] == 1
    two = fix("--findings", "scan/prowler-output-1.ocsf.json", "--findings", "scan/prowler-output-1.ocsf.json",
              "--terraform-dir", "tf", "--output-dir", "o2")[1]
    assert two["summary"]["findings_total"] == 1  # the same finding uid in two files is one finding
