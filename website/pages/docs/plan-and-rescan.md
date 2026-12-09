---
title: Compare a plan and a rescan
description: Check a synthetic plan offline, then learn how to compare your own post-deployment Prowler evidence.
---

# Compare a plan and a rescan

### Try the plan comparison without Terraform

Use `review/report.json` from the [first proposal](first-proposal.md), or save the [sample report](../samples/s3/report.json) there. Save the [synthetic create-only plan](../samples/s3/plan.json) as `plan.json` in the workspace. It was not produced by Terraform and is not deployable. Run:

```sh
nimbus verify-plan --report review/report.json --plan plan.json
```

Expect JSON with `status: PASS` and `reason_code: DROP_IN_CONFIRMED` (exit `0`). The bucket itself is unchanged in the sample; the plan creates the separate public access block. This comparison checks actions and addresses, not the live account or the safety of every attribute value.

### Review a real change in your own workflow

1. Review and, if appropriate, apply the selected patch **to source** in a review branch or workspace copy. This is not a cloud deployment.
2. Produce a saved plan with your own trusted Terraform workflow, export it as JSON, and check it against the report for the selected patch. Keep the plan private. A delete, replacement, or removal from state anywhere in the plan yields `FAIL` / `DESTRUCTIVE_ACTION`; do not apply before investigating. Unrelated non-destructive changes yield `WARN` / `UNRELATED_CHANGES` if the expected changes otherwise match. Review them even though WARN exits `0`.
3. Review the entire saved plan and provider and client effects. You alone decide whether to deploy using its approved workflow. Nimbus does not run Terraform or deploy.
4. After deployment, obtain your own Prowler rescan for the same scope and with the same export format. For an OCSF rescan saved in the workspace, run:

```sh
nimbus confirm --report review/report.json --rescan rescan.ocsf.json
```

Nimbus compares by exact `finding_uid`, not by similar names or the same check ID. A single matching PASS is `RESCAN_PASS`; a matching FAIL is `RESCAN_FAIL`. Missing UID or missing event means `NOT_IN_RESCAN`, not PASS. Duplicate matches or results other than PASS or FAIL are not treated as passing. Migration guides and policy exclusions are not evaluated. Read the per-finding verdicts and use your own deployment and scan records alongside them; this is a file comparison, not cloud verification.

Next, [pick a review interface](interfaces.md).
