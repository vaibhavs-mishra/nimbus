# SPDX-License-Identifier: Apache-2.0
"""Generate the public S3 sample from the reviewed synthetic fixtures."""
from html import escape
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory


def _code_block(label: str, text: str) -> str:
    return f'<pre tabindex="0" aria-label="{escape(label)}"><code>{escape(text)}</code></pre>'


def stage_sample(stage: Path, fixture_sources: dict[str, Path]) -> None:
    """Run the real fix command in isolation and publish only its approved sample files."""
    from nimbus.deliver import run_fix
    from nimbus.models import Impact, MatchBasis, State
    from nimbus.render import PATCH_FILENAME, REPORT_FILENAME

    finding = fixture_sources["fixtures/ocsf/s3_public_access_fail.json"].read_bytes()
    hcl = fixture_sources["fixtures/terraform/insecure/main.tf"].read_bytes()
    plan = fixture_sources["fixtures/plans/create_only.json"]
    finding_path = Path("finding.json")
    infra = Path("infra")
    source_path = infra / "main.tf"
    review = Path("review")

    with TemporaryDirectory(prefix="nimbus-site-sample-") as temp:
        workspace = Path(temp).resolve()
        (workspace / infra).mkdir()
        (workspace / finding_path).write_bytes(finding)
        (workspace / source_path).write_bytes(hcl)
        report, _ = run_fix(finding_path, infra, review, workspace=workspace)
        if report.exit_code != 0:
            raise ValueError(f"sample fix exited {report.exit_code}: {report.reason_code}")
        if len(report.results) != 1:
            raise ValueError(f"sample fix must yield one result, got {len(report.results)}")

        result = report.results[0]
        target, remediation = result.target, result.remediation
        if (result.status != State.PROPOSED or result.rule_id != "S3-PAB"
                or target is None or target.terraform_address != "aws_s3_bucket.demo"
                or target.match_basis != MatchBasis.LITERAL_NAME
                or remediation is None or remediation.impact != Impact.ADDITIVE):
            raise ValueError("sample fix must propose one additive S3-PAB change for aws_s3_bucket.demo by literal name")
        expected = [(item.address, item.actions) for item in remediation.expected_plan]
        if expected != [("aws_s3_bucket_public_access_block.nimbus_demo", ["create"])]:
            raise ValueError("sample report must expect only creation of the bucket-level public access block")
        address, actions = expected[0]

        artifacts = workspace / review
        patch = (artifacts / PATCH_FILENAME).read_bytes()
        if not patch.strip():
            raise ValueError("sample fix wrote an empty patch")

        page = stage / "demo.md"
        text = page.read_text(encoding="utf-8")
        rows = (
            ("Check ID:", result.finding.check_id),
            ("Rule:", result.rule_id),
            ("Terraform target:", target.terraform_address),
            ("Match basis:", target.match_basis),
            ("Status:", result.status),
            ("Impact:", remediation.impact),
            ("Expected action:", f"{', '.join(actions)} {address}"),
        )
        result_text = "".join(f"{label:<17} {value}\n" for label, value in rows)
        blocks = {
            "inputs": (
                "<h3>finding.json</h3>\n" + _code_block("Synthetic finding", finding.decode("utf-8"))
                + "\n<h3>infra/main.tf</h3>\n" + _code_block("Terraform input", hcl.decode("utf-8"))
            ),
            "result": _code_block("Proposal result", result_text),
            "patch": _code_block("Unified diff", patch.decode("utf-8")),
        }
        for name, block in blocks.items():
            marker = f"<!-- sample:{name} -->"
            if text.count(marker) != 1:
                raise ValueError(f"demo.md must contain exactly one {marker} marker")
            text = text.replace(marker, block)

        sample = stage / "samples" / "s3"
        sample.mkdir(parents=True)
        (sample / infra).mkdir()
        (sample / finding_path).write_bytes(finding)
        (sample / source_path).write_bytes(hcl)
        copyfile(artifacts / REPORT_FILENAME, sample / REPORT_FILENAME)
        (sample / PATCH_FILENAME).write_bytes(patch)
        copyfile(plan, sample / "plan.json")
        page.write_text(text, encoding="utf-8")
