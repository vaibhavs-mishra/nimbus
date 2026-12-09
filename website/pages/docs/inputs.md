---
title: Prepare findings and Terraform inputs
description: Arrange a safe local workspace and choose the right evidence for an exact Terraform match.
---

# Prepare findings and Terraform inputs

Run from a workspace that contains both the Terraform root and a separate output location. For example, put your Terraform under `infra/`, your exports under `scans/`, and leave `review/` as a fresh sibling of `infra/`:

```sh
nimbus fix --findings scans/first.ocsf.json --findings scans/second.csv --terraform-dir infra --output-dir review
```

### Choose an export

Use Prowler AWS OCSF Detection Finding JSON, Prowler findings CSV, or Prowler JSON-ASFF. `--findings` is repeatable on `fix` and `analyze`. It also accepts a directory: Nimbus looks only at direct children with `.ocsf.json`, `.csv`, or `.asff.json` suffixes, and for each common basename prefers OCSF, then CSV, then ASFF. Across files the later occurrence of the same `finding_uid` wins.

Only supported, unsuppressed `FAIL` findings are eligible. OCSF workflow status `New` does not mean failure; `status_code` is the result. `PASS`, `MANUAL`, and suppressed failures do not generate proposals. Search the [rule catalog](../rules.md) by the Prowler check ID.

### Supply exact identity when needed

Matching is rule-specific: an exact name read from Terraform, an exact state ID or ARN, or a rule-defined singleton. Similar names or ARN fragments are not evidence. If a rule needs a runtime identifier, supply a private `terraform show -json` **state** export for the same configuration and environment via `--state state.json`. This is a read-only identity aid, not raw state or proof of live compliance. ASFF normally carries an ID rather than a name; an exact state match may be needed where the rule supports one. A **plan** export comes from an operator-produced saved plan (`terraform show -json` with that plan file) and goes to `verify-plan`, not `--state`. Keep both exports private.

Variable defaults, locals, standard `terraform.tfvars` and `*.auto.tfvars` files (including JSON variants), and explicit variable files can help Nimbus resolve simple values for matching and compliance reads. Pass explicit files with repeatable `fix --var-file` options or [configure them in TOML](configuration.md). Nimbus does not rewrite those files or the expressions that use them.

### Stay inside the supported workspace

Use regular files and directories inside the workspace; avoid `..` path components and symbolic or hard-linked inputs. Put output outside the Terraform root, not under `infra/`. Findings are limited to 25 MiB per file and 20,000 events per run; state, plan, and report JSON to 50 MiB each; Terraform source to 1 MiB per `.tf` file and 5 MiB total across followed directories. Nimbus does not inspect downloaded or remote modules. It follows supported literal local module sources inside the root up to three levels and does not patch a shared module directory. Where it can propose a shared-module migration, it emits a guide instead.

Expect `report.json` to explain each eligible finding's outcome and show `target.match_basis` when a match was made. If a match is missing or ambiguous, [read the refusal](troubleshooting.md) instead of guessing. Next, [review the report and patch](review-output.md).
