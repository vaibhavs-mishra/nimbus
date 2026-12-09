---
title: Nimbus CLI command reference
description: Look up required paths, optional flags, outputs, and exit codes for each Nimbus command.
---

# Nimbus CLI command reference

Run commands from the workspace root. The examples use files from the [first proposal](first-proposal.md) unless noted. Output directories are separate from the Terraform root. Append `--help` to a command for its installed option list; bad CLI syntax is a usage error (exit `2`), not a run verdict.

## `nimbus --version`

```sh
nimbus --version
```

No paths required. Prints the installed version to stdout and exits `0`.

## `nimbus fix`

```sh
nimbus fix --findings finding.json --terraform-dir infra --output-dir review-fix
```

Required: `--findings` (repeatable file or directory) and `--terraform-dir`. Optional `--output-dir` defaults to a timestamped `.nimbus-…` directory. Other options:

- Inputs and policy: `--state`, `--config`, repeatable `--var-file`.
- Rollout and delivery recipes: `--max-disruption` (`none`, `maintenance`, `client`), `--branch`, `--base`. These do not run any delivery command.
- Filters: `--min-severity` (`informational`, `low`, `medium`, `high`, `critical`), repeatable `--include-check`, `--exclude-check`, `--region`, `--account`.
- Presentation and checks: `--json` prints the report instead of the summary; `--quiet` omits printed recipes; `--html` writes a self-contained `report.html`. `--format-check` optionally runs only `terraform fmt -check` on isolated generated HCL and requires Terraform for that check.

Stdout normally contains a summary and any delivery recipes. Files include `report.json` when output is writable, plus applicable patches, generated HCL, guides, and review material. Exit `0` means proposals or no change without refusals; `2` means refusal, including a partial one; `3` means internal failure.

## `nimbus analyze`

```sh
nimbus analyze --findings finding.json --terraform-dir infra --output-dir review-analysis
```

Required: `--findings` (repeatable file or directory), `--terraform-dir`, `--output-dir`. Optional: `--state`, `--config`, repeatable `--var-file`, the same filters as `fix` (`--min-severity`, repeatable `--include-check`, `--exclude-check`, `--region`, `--account`), `--format-check`, `--html` (also writes `report.html`) and `--json`, which is accepted for uniformity because JSON is already the default. This is the lower-level command: it prints the JSON report and writes it plus applicable patches, generated files, guides, and summary, but does not package delivery recipes or rollout tiers. `--max-disruption`, `--branch` and `--base` belong to `fix`. Exit `0` means proposals or no change without refusals; `2` means refusal, including a partial one; `3` means internal failure.

## `nimbus verify-plan`

```sh
nimbus verify-plan --report review/report.json --plan plan.json
```

Required: `--report` (Nimbus report JSON) and `--plan` (JSON export of a saved plan, or the [synthetic plan](../samples/s3/plan.json) for the example). Optional `--json` is accepted for uniformity; the verdict is always JSON. Prints a JSON verdict; writes no files. Exit `0` for PASS or WARN, `2` for FAIL or input refusal, `3` for an internal error. Review WARN even though it exits `0`.

## `nimbus confirm`

```sh
nimbus confirm --report review/report.json --rescan rescan.ocsf.json
```

Required: `--report` and `--rescan` (your own later Prowler export file or directory). Optional `--json` is accepted for uniformity. Prints a JSON verdict; writes no files. Exit `0` for PASS or WARN, `2` for FAIL or input refusal, `3` for an internal error. See [plan and rescan](plan-and-rescan.md) for exact identity and missing evidence.

## `nimbus report`

```sh
nimbus report --report review/report.json --output review.html
```

Required: `--report` and `--output` (a new workspace-local HTML file). No additional command options. Reads companion artifacts from the report's directory and writes one offline HTML file, printing its output path. Exit `0` on success, `2` for a refusal such as invalid input or an occupied output path, `3` for a reported internal error.

## `nimbus rules`

```sh
nimbus rules --format json
```

No paths required. Optional `--format`: `json` (default) or `markdown`. Prints the catalog to stdout and writes no files; exit `0` on success, `2` for an invalid format. See the [filterable rule catalog](../rules.md).

## `nimbus hints`

```sh
nimbus hints
```

No paths. By default prints one `CODE  advice` line per reason code; `--json` prints one JSON object mapping reason codes to next actions. Writes no files and exits `0` on success.

## `nimbus schema`

```sh
nimbus schema --name report
```

No paths required. Optional `--name`: `report` (default), `plan-verdict`, or `confirm`. Prints the JSON Schema offline and writes no files; exit `0` on success, `2` for an invalid name. The published schemas are [report 1.0.0](../schema/report-1.0.0.schema.json), [plan verdict](../schema/plan-verdict.schema.json), and [confirm verdict](../schema/confirm-verdict.schema.json).

Next, [set a review policy](configuration.md) or [look up a refusal](troubleshooting.md).
