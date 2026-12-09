---
title: Generate your first proposal
description: Run Nimbus against a synthetic S3 finding and inspect the resulting patch without deploying anything.
---

# Generate your first proposal

Use a fresh workspace with the [Nimbus CLI](../install.md) on your PATH. The inputs are synthetic; you do not need AWS credentials, Terraform, or a state file. Do not deploy this fixture.

1. Create and enter an empty workspace; create an `infra` directory inside it.
2. Save the [synthetic finding](../samples/s3/finding.json) as `finding.json` at the workspace root. Save the [Terraform source](../samples/s3/infra/main.tf) as `infra/main.tf`.
3. From the workspace root, run:

```sh
nimbus fix --findings finding.json --terraform-dir infra --output-dir review
```

Expect exit `0` and one `PROPOSED` / `ADDITIVE` result. Open `review/report.json` for the finding and match evidence, then `review/nimbus.patch` for the proposed addition: `aws_s3_bucket_public_access_block.nimbus_demo` alongside the original bucket `aws_s3_bucket.demo`. `infra/main.tf` is unchanged. Nimbus writes the proposal to `review/`; it does not run the delivery recipes it prints.

Without the CLI, open the [generated report](../samples/s3/report.json) and [literal patch](../samples/s3/nimbus.patch), or use the [sample inspector](../demo.md). Next, learn how to [prepare your own inputs](inputs.md) or [review the sample output](review-output.md).
