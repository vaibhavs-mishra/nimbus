---
template: broadcast.html
title: Safety
bar: Advisories
description: What Nimbus reads and writes, what a drop-in proposal means, and what to check before deployment or sharing.
---

# Safety

Nimbus proposes changes for a person to review. Analysis runs offline without AWS credentials or API calls. Nimbus never edits your Terraform sources: it writes the patch, report and other artifacts to a separate output directory outside the Terraform root.

## What Nimbus does not run

Nimbus does not run `terraform init`, `validate`, `plan`, `apply` or `destroy`. The optional formatting check runs `terraform fmt -check` only on newly generated files in a temporary directory. Delivery recipes are printed text; Nimbus does not run them or make changes through Git or GitHub.

`nimbus report` and `--html` write one `report.html` that opens from a file and needs no server or network; it has a strict content security policy. In GitHub Actions, installation and optional artifact upload are separate from offline analysis and can use the network. See [review interfaces](docs/interfaces.md).

## What a drop-in proposal means

Nimbus matches an exact name, an exact state identifier or a resource with a single valid candidate for the rule. It refuses ambiguous matches. For a drop-in patch, it allows only supported new resources or in-place attribute edits and checks the proposed Terraform structure. If the supported change requires replacement, Nimbus may write a migration guide instead.

Expected plan actions describe what the proposal is intended to do, not what the provider will do with your state and configuration. Check your actual saved plan, including unrelated changes and any destruction or replacement, before deciding whether to deploy.

Even a plan with no destroys can affect clients: an S3 public access block can stop intentionally public content from being served, or an encryption change can require new key permissions. If the report flags `remote_overwrite`, check whether the setting already exists outside Terraform and whether to import it before making changes. See [review the output](docs/review-output.md) and [check a plan and compare a rescan](docs/plan-and-rescan.md).

## Keep inputs and reports private by default

State and plan exports may contain secrets. Nimbus uses selected identifiers and action metadata from them, but reports and patches can still contain resource names, ARNs and configuration details. Inspect artifacts before sharing them, including HTML reports and CI bundles. Workspace path and size limits are described in [prepare your inputs](docs/inputs.md).

A proposal is not evidence of a deployed fix. A value read from Terraform or a variable file is not evidence of the live value. `verify-plan` and `confirm` compare files you provide; neither queries AWS or verifies a cloud resource.

## Reporting a vulnerability

Email nimbus-iac@voidey.world, or use GitHub Security Advisories on the [repository](https://github.com/vaibhavs-mishra/nimbus) (Security tab → Report a vulnerability). Please do not open a public issue. Reports are acknowledged within seven days; the aim is to acknowledge reports within seven days.
