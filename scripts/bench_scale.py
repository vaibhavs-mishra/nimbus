# SPDX-License-Identifier: Apache-2.0
"""Time `nimbus fix` on a generated root (400 buckets, 1200 findings). Not run in CI.

    python scripts/bench_scale.py [--runs 3] [--buckets 400]     # from any directory

It writes a scratch workspace under the system temp directory, runs the in-process
`run_fix` and prints the best wall time. Nothing is executed outside Python.
"""
import argparse
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from nimbus.deliver import run_fix

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

CHECKS = {
    "s3_bucket_level_public_access_block": "S3 bucket has bucket-level Block Public Access enabled",
    "s3_bucket_kms_encryption": "S3 bucket is encrypted with KMS",
    "s3_bucket_object_versioning": "S3 bucket has object versioning enabled",
}


def generate(workspace: Path, buckets: int) -> None:
    root = workspace / "tf"
    root.mkdir()
    (root / "s3.tf").write_text("".join(
        f'resource "aws_s3_bucket" "b{n}" {{\n  bucket = "scale-bucket-{n}"\n}}\n\n' for n in range(buckets)))
    template = json.loads((FIXTURES / "ocsf/estate.json").read_text())[0]
    events = []
    for n in range(buckets):
        for check, title in CHECKS.items():
            event = json.loads(json.dumps(template))
            name = f"scale-bucket-{n}"
            event["metadata"]["event_code"] = check
            event["finding_info"].update(
                uid=f"prowler-aws-{check}-123456789012-eu-west-1-{name}", title=title,
                analytic={"uid": check, "name": title})
            event["resources"][0].update(name=name, uid=f"arn:aws:s3:::{name}")
            events.append(event)
    (workspace / "findings.json").write_text(json.dumps(events))


def main() -> None:
    def positive(text: str) -> int:
        value = int(text)
        if value < 1:
            raise argparse.ArgumentTypeError("must be at least 1")
        return value

    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=positive, default=3)
    parser.add_argument("--buckets", type=positive, default=400)
    args = parser.parse_args()
    scratch = Path(tempfile.mkdtemp(prefix="nimbus-bench-")).resolve()
    previous = Path.cwd()
    try:
        generate(scratch, args.buckets)
        os.chdir(scratch)
        times = []
        for run in range(args.runs):
            started = time.perf_counter()
            report, _ = run_fix(Path("findings.json"), Path("tf"), Path(f"out-{run}"))
            times.append(time.perf_counter() - started)
        print(f"findings={report.summary.findings_total} proposed={report.summary.proposed} "
              f"status={report.status.value}/{report.reason_code}")
        print("runs: " + " ".join(f"{t:.2f}s" for t in times) + f"   best {min(times):.2f}s")
    finally:
        os.chdir(previous)
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    main()
