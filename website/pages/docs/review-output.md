---
title: Review a proposal and its artifacts
description: Read the finding, match evidence, expected action, and patch before choosing what to take forward.
---

# Review a proposal and its artifacts

Open the [sample report](../samples/s3/report.json) or your own `review/report.json`. Read a result in this order:

1. **Finding:** `results[].finding.check_id` is `s3_bucket_level_public_access_block`. The finding says `FAIL` and the selected rule is `S3-PAB`.
2. **Target:** `results[].target.terraform_address` is `aws_s3_bucket.demo` in `main.tf`; `target.match_basis` is `LITERAL_NAME`. Verify this is the resource you meant to change.
3. **Expected action:** `results[].remediation.expected_plan` lists a `create` for `aws_s3_bucket_public_access_block.nimbus_demo`, not a replacement of the bucket. Read `remediation.notes` and open the [sample diff](../samples/s3/nimbus.patch) or your `review/nimbus.patch`. Confirm that the new resource references the right bucket and sets `block_public_acls`, `ignore_public_acls`, `block_public_policy`, and `restrict_public_buckets` to `true`.

### Read three labels separately

- **Lifecycle** (`PROPOSED`, `NO_CHANGE`, `REFUSED`) tells you whether Nimbus proposed a change, found nothing to change under its rules and policy, or declined to make a proposal. `PROPOSED` is not applied.
- **Impact** (`ADDITIVE`, `IN_PLACE`, `MIGRATION`) tells you what the proposal is. `PROPOSED` / `MIGRATION` means a guide, not a patch for that result.
- **Runtime disruption** (`NONE`, `MAINTENANCE_WINDOW`, `CLIENT_IMPACT`) is separate from Terraform's resource action. It is not a guarantee about your workload. The sample is labeled `NONE`, but blocking public access can still break intentionally public clients.

When `remote_overwrite` is `true`, check the existing remote setting and who owns it. In the sample the provider operation can replace an existing bucket-level block managed outside this configuration; review adoption or coordination before proceeding.

### Pick the files for review

Use `summary.md` to scan the run, `report.json` for each reason and its artifact list, and `nimbus.patch` to review the actual edits. Open the referenced migration guides for non-patch proposals. `fix` can also provide `pr.md` and `NEXT_STEPS.md`; these are review text and recipes, not executed steps. `PARTIALLY_REFUSED` (exit `2`) means there are proposals and refusals in the same run. Inspect both: any patch covers only the included changes.

Disruption tiers are cumulative, from `safe` to `maintenance` to `all`. Nimbus emits tier files only when there are at least two distinct nonempty tier diffs; empty tiers and duplicate diffs are omitted. The single-tier sample correctly has no `tiers/` files. Choose **one** patch against the original tree; do not apply cumulative patches on top of one another. For a plan comparison, use a report that describes the patch you selected (for example, rerun `fix` with the matching `--max-disruption` and a fresh output directory).

Next, [compare a saved plan and a later rescan](plan-and-rescan.md).
