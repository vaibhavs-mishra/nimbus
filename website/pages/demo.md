---
template: broadcast.html
title: Explore a sample proposal
bar: Sample inspector
description: Inspect a synthetic Prowler finding, its Terraform match and the patch Nimbus actually generates.
---

# Explore a sample proposal

<p class="tele">Synthetic example · read-only · nothing runs in your browser.</p>

One finding says a bucket lacks bucket-level S3 Block Public Access. Follow it from the original files to a patch Nimbus generated when the site was built. No installation, AWS account or recording is needed.

<details class="transcript-box" open>
<summary>Inputs</summary>
<p>Look for <code>FAIL</code> in the finding's <code>status_code</code> field and compare <code>resources[0].name</code> with the literal <code>bucket</code> name in the Terraform source.</p>
<!-- sample:inputs -->
</details>

<details class="transcript-box">
<summary>Result</summary>
<!-- sample:result -->
<p>The bucket name matches one declaration exactly. <code>PROPOSED</code> means there is a change to review, not a change that was applied. <code>ADDITIVE</code> means the patch adds a resource; the expected action describes that new address, not a whole provider plan.</p>
</details>

<details class="transcript-box">
<summary>Patch</summary>
<!-- sample:patch -->
<p>The diff adds <code>aws_s3_bucket_<wbr>public_access_block.<wbr>nimbus_demo</code> in a new file and leaves <code>infra/main.tf</code> unchanged. Check that its <code>bucket</code> references <code>aws_s3_bucket.demo.id</code> and that all four switches are <code>true</code>:</p>
<ul>
<li><code>block_public_acls</code> rejects new public ACLs.</li>
<li><code>block_public_policy</code> rejects new public bucket policies.</li>
<li><code>ignore_public_acls</code> stops existing public ACLs from granting access.</li>
<li><code>restrict_public_<wbr>buckets</code> restricts public and cross-account access when the bucket policy is public.</li>
</ul>
<p>Do not deploy this fixture. For a real bucket, review any Block Public Access settings managed outside Terraform and whether clients rely on public access.</p>
</details>

## Sample files

- Inputs: [finding.json](samples/s3/finding.json) and [infra/main.tf](samples/s3/infra/main.tf)
- Nimbus output: [report.json](samples/s3/report.json) and [nimbus.patch](samples/s3/nimbus.patch)
- Plan-check example: [plan.json](samples/s3/plan.json), a synthetic create-only plan, not Terraform output

Continue to [Your first proposal](docs/first-proposal.md) to use the same inputs locally, or <a href="../#demo">watch the recorded demonstration</a> from a real account.
