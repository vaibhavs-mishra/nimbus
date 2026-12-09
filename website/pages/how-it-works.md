---
template: broadcast.html
title: How it works
bar: Operating manual
description: "How Nimbus turns Prowler findings into a reviewable Terraform patch: read, match, patch, prove, deliver."
---

# How it works

Nimbus reads a Prowler export and a Terraform root, then writes a proposal for you to review. It never edits your Terraform sources or deploys a change.

## An S3 finding becomes a patch

<ol class="pipeline">
<li><strong>READ</strong>The synthetic sample has one unsuppressed FAIL for <code>s3_bucket_level_public_access_block</code>.</li>
<li><strong>MATCH</strong>Nimbus finds <code>aws_s3_bucket.demo</code> by the exact bucket name in the finding. If more than one declaration could match, it refuses rather than guessing.</li>
<li><strong>PATCH</strong>No Terraform declaration manages the sample bucket's block, so Nimbus proposes one new <code>aws_s3_bucket_public_access_block</code> resource. The existing bucket declaration is unchanged.</li>
<li><strong>CHECK</strong>Nimbus parses the proposed sources again and checks that they contain only the intended structural changes. It does not run a provider plan.</li>
<li><strong>DELIVER</strong>The patch and report go to a separate output directory. The report marks the result <code>PROPOSED</code> / <code>ADDITIVE</code> and identifies the expected create action.</li>
</ol>

The report also flags a decision: adding this resource could overwrite a setting configured outside Terraform. Check ownership and any intended public access before accepting the proposal. [Explore the sample](demo.md) or [learn how to review the output](docs/review-output.md).

## An encrypted database needs a migration

Terraform cannot switch on storage encryption for an existing unencrypted RDS instance in place: editing `storage_encrypted` would require replacing the instance. Nimbus writes a migration guide instead of a patch for that finding. The guide outlines a migration to an encrypted instance; you still need to plan the cutover, data validation and rollback.

## Check the plan before you deploy

Nimbus expects only creates of new resources or in-place updates from its drop-in patches. Provider behavior, drift or other changes in the workspace can affect your actual plan. [Review your plan and compare your rescan](docs/plan-and-rescan.md) before you draw conclusions about the change.
