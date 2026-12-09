---
title: Configure a review policy
description: Set Nimbus defaults, finding filters, read-only variable inputs, rule parameters, and dated exceptions.
---

# Configure a review policy

Put `nimbus.toml` in the workspace root, or select another workspace-local TOML file with `--config`. With no file Nimbus uses built-in defaults. An explicit CLI flag overrides the corresponding file setting, which overrides the built-in default. A repeated option replaces the corresponding file list rather than appending to it. Paths in the file are relative to the workspace, not the config file's directory or the Terraform root.

Start with this policy:

```toml
[defaults]
max_disruption = "maintenance"

[filters]
min_severity = "high"
```

On `fix`, the primary patch omits changes above the maintenance ceiling. Supported findings with recognized severity below high are reported as `NO_CHANGE` / `EXCLUDED_BY_FILTER` rather than silently removed. The high-severity synthetic S3 finding still qualifies with this policy.

| Section | Accepted keys and values |
| --- | --- |
| `[defaults]` | `max_disruption`: `none`, `maintenance`, or `client` (default `client`); `branch` and `base`: plain git refs for printed recipes (defaults `nimbus/fixes` and `main`). |
| `[filters]` | `min_severity`: `informational`, `low`, `medium`, `high`, or `critical`; `include_checks`, `exclude_checks`: lists of Prowler check IDs; `regions`: list of AWS Region strings; `accounts`: list of 12-digit account ID strings. Unset filters do not restrict those dimensions. |
| `[terraform]` | `var_files`: ordered list of up to 20 workspace-local `.tfvars` or `.tfvars.json` paths. Later explicit files take precedence over earlier ones and are read after automatic root files. Nimbus does not edit these files. |
| `[parameters]` | `log_retention_days`: one of `365`, `400`, `545`, `731`, `1096`, `1827`, `2192`, `2557`, `2922`, `3288`, `3653`. `kms_key_arn`: configure as the nested table `[parameters.kms_key_arn]`. |
| `[parameters.kms_key_arn]` | Keys are Nimbus rule IDs or the explicit fallback key `default`. Values must be full KMS key or alias ARNs. A rule-specific entry takes precedence over the fallback where the rule uses this parameter. |
| `[[exceptions]]` | Repeatable entries require `check` (Prowler check ID), `resource` (exact finding name or UID, or `"*"` for all resources for that check), `reason`, and `expires` (an unquoted TOML date, such as `2027-03-01`). |

An active exception wins over filters and remains visible as `NO_CHANGE` / `ACCEPTED_BY_EXCEPTION` through its expiry date (UTC). An expired exception no longer excludes the finding. Keep exception reasons suitable for inclusion in local review artifacts. Unknown keys and invalid values are refused as `INVALID_CONFIG`.

A rule that requires a missing operator choice returns `PARAMETER_REQUIRED`; Nimbus does not invent a customer-managed key. Before setting a KMS ARN, verify the intended key and the access of every service and client that needs it. Review recurring key, request, and retention costs where relevant. See the [rule catalog](../rules.md) for the rule's scope and [troubleshooting](troubleshooting.md) if it still refuses.
