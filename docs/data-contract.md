# Data contract

This document specifies the inputs Nimbus accepts, the normalized model, the report JSON, the CLI behaviour and
exit codes, the `verify-plan` and `confirm` verdicts, the `nimbus.toml` configuration and the `report.html` viewer.
## 1. Important source-specific distinction

Prowler's OCSF Detection Finding exporter writes `metadata.event_code` (the check ID), `finding_info.analytic.uid`
(also the check ID), `resources` (`name`, `uid`, `region`), `cloud.account.uid`, `cloud.region` and `status_code`
(the original `PASS`, `FAIL` or `MANUAL`). It also writes `status`/`status_id` describing *finding workflow
state* such as New or Suppressed. **A check failed only when `status_code == "FAIL"`; never test
`status == "New"`.**

Official source: https://github.com/prowler-cloud/prowler/blob/master/prowler/lib/outputs/ocsf/ocsf.py (look for
`status_code=finding.status`, `event_code=finding.metadata.CheckID`, `analytic.uid`).

The JSON files in `fixtures/ocsf/` are small **synthetic, Prowler-shaped examples** (severity `High`/`4`,
`prowler-aws-…` finding uids, region, `cloud`, partition); they are **not recorded live scan results and not
claimed to pass full OCSF schema validation**. OCSF Detection Finding class UID is `2004`.

## 2. Accepted input envelope

- Local UTF-8 JSON, ≤ 25 MiB, strict (duplicate keys, `NaN`/`Infinity` → `INVALID_JSON`).
- One JSON object or a non-empty JSON array of ≤ 20 000 objects (batch input; `INPUT_TOO_LARGE` beyond).
- **Every** event is validated; one malformed event refuses the whole input (no partial best effort).
- Each event: integer `class_uid == 2004` (else `UNSUPPORTED_CLASS`) and an object `metadata`.
- `metadata.event_code` or `finding_info.analytic.uid` must be a non-empty string; if both, they must be equal
  (`CHECK_ID_CONFLICT`).
- `status_code` must be exactly `"PASS"`, `"FAIL"` or `"MANUAL"` (else `MISSING_RESULT`). Only `FAIL` can be
  eligible; `MANUAL` (Prowler could not evaluate) is accepted and never eligible.
- `status == "Suppressed"` makes a `FAIL` non-eligible (user suppression is respected).
- `resources` must be a non-empty list and every entry needs a non-empty `name`. An eligible finding with more
  than one resource is refused on its own (`INVALID_OCSF_PROFILE`); the rest of the batch continues.
- Required strings (check ids, resource names) must be non-empty and free of control characters (C0, DEL, C1,
  bidi controls and every other Unicode format character, `safe_io.has_control`). An optional string that is empty
  or holds such a character (`status`, `severity`, `cloud.region`, `resources[].region`/`uid`, `finding_info.uid`,
  `cloud.account.uid`) is treated as absent; a non-string optional value is still `INVALID_OCSF_PROFILE`. Fields
  Nimbus never reads (`finding_info.title`, `metadata.product`, …) are not validated.

**Deliberate limitation:** the parser is a **profile/adapter for Prowler's Detection Finding output**, not a
universal OCSF validator. `status_code` is used because that is how Prowler represents the check result.

## 2b. Other findings formats and multi-file input
`nimbus fix` and `nimbus analyze` accept `--findings` more than once. Each value is a file or a directory
(`inputs.py::load_findings_any`). Everything stays inside the workspace, regular files only, no symlinks.

- **Missing input.** A findings, state, config, var-file path or Terraform root that does not exist is
  `INPUT_NOT_FOUND`; any other unreadable or unsafe path stays `UNSAFE_PATH`.
- **Directory.** Its direct children ending `.ocsf.json`, `.csv` or `.asff.json` are grouped by the name without that
  suffix (Prowler writes `prowler-output-<account>-<timestamp>.*`); one file per group is kept, preferring OCSF over
  CSV over ASFF; groups are processed in name order.
- **File.** The format follows the suffix, then a sniff: a JSON list or object whose first element has `class_uid`
  is OCSF; one with `SchemaVersion` and `GeneratorId` is ASFF; anything else is read as OCSF and refused as
  `UNSUPPORTED_CLASS` (a JSON event that is not class 2004) or `INVALID_JSON` (text that is not JSON or CSV).
- **Limits.** 25 MiB per file and 20 000 events in total (`INPUT_TOO_LARGE`).
- **De-duplication.** Events with the same non-null `finding_uid` across files: the event from the later file in
  processing order wins. Within one file nothing is touched. A file reached twice (the same path given again, or a
  file also reached through its directory) is read once, at its first position.
- **Python API.** `engine.analyze`/`prepare` also accept raw bytes, which are always parsed as OCSF JSON, and an
  already parsed list; an empty list of paths is refused `INVALID_OCSF_PROFILE` like an empty `--findings`.
- **Prowler CSV** (Prowler 5.51.0 AWS findings CSV: 44 columns, `;` delimiter, UTF-8, CRLF). Required headers:
  `CHECK_ID`, `STATUS`, `MUTED`, `RESOURCE_UID`, `RESOURCE_NAME`, `REGION`, `ACCOUNT_UID`, `SEVERITY`,
  `FINDING_UID`, `CHECK_TITLE`; otherwise `INVALID_OCSF_PROFILE` ("not a Prowler findings CSV"). Mapping:

  | Normalized field | CSV column |
  |---|---|
  | `check_id` | `CHECK_ID` |
  | `check_result` | `STATUS` (`PASS`, `FAIL`, `MANUAL`; else `MISSING_RESULT`) |
  | `workflow_status` | `"Suppressed"` when `MUTED` is `true` (compared case-insensitively), else none; any other value is `INVALID_OCSF_PROFILE` |
  | `resource_name` | `RESOURCE_NAME` |
  | `resource_uid` | `RESOURCE_UID`, or none when empty |
  | `region`, `account_id`, `severity` | `REGION`, `ACCOUNT_UID`, `SEVERITY` |
  | `finding_uid` | `FINDING_UID` |
  | `resource_count` | `1` |

  Exactly one leading `'` is stripped from a cell when the next character is one of `=`, `+`, `-`, `@` (Prowler's
  spreadsheet-formula escape). Control characters are checked in the required cells (`CHECK_ID`, `RESOURCE_NAME`) only and refuse the input
  (`INVALID_OCSF_PROFILE`); an empty or control-character optional cell is absent. `CHECK_TITLE` and the other columns are not read.
- **ASFF** (a top-level JSON array, as written by `prowler --output-formats json-asff`). `check_id` is `GeneratorId`
  without a leading `prowler-`; `Compliance.Status` `PASSED` → `PASS`, `FAILED` → `FAIL`, `WARNING` → `MANUAL` with
  workflow status `Suppressed` (muted findings lose their result in ASFF, so they are never eligible), anything else
  `MISSING_RESULT`. `resource_uid = resource_name = Resources[0].Id`, `region = Resources[0].Region`,
  `account_id = AwsAccountId`, `severity = Severity.Label` lowercased, `finding_uid = Id`; `Title` is not read. A finding whose `Workflow.Status` is `SUPPRESSED` is
  suppressed as well (workflow status `Suppressed`), independent of `Compliance.Status`.
- **Identity boundary of ASFF (D48).** ASFF carries no resource *name*, only the resource id (an ARN for most
  services). Literal-name matching therefore cannot match an ASFF finding: such findings need `--state` and rules
  that match a state id or ARN, and otherwise refuse (`NO_MATCHING_RESOURCE` / `STATE_REQUIRED`). The ASFF `Id` is
  not the OCSF or CSV `finding_uid`, so `confirm` only matches findings within the same format.
- `confirm --rescan` accepts a file or a directory through the same loader.

## 3. Internal normalized model

```python
@dataclass(frozen=True)
class NormalizedFinding:
    check_id: str                # event_code, else analytic.uid
    check_result: str            # PASS / FAIL / MANUAL, from status_code
    workflow_status: str | None  # e.g. New or Suppressed; never the check-result gate
    resource_name: str           # resources[0].name (exact match key)
    resource_uid: str | None = None   # resources[0].uid (ARN)
    severity: str | None = None
    finding_uid: str | None = None    # finding_info.uid
    region: str | None = None         # resources[0].region, else cloud.region
    account_id: str | None = None     # cloud.account.uid
    resource_count: int = 1
```

Terraform addresses in reports are built from parsed HCL structure (validated identifiers), never from finding
text.

## 4. Eligibility and rule selection

A finding is **eligible** when `status_code == "FAIL"`, `status != "Suppressed"` and its check id is in the
catalog (`rules/registry.py::SUPPORTED_CHECKS`, 67 Prowler checks, 55 rules). Eligible findings are grouped
by rule; each rule returns one outcome per finding, or one merged outcome for a group (IAM-PWD). Outcomes are
validated, merged and patched together ([architecture](architecture.md)).

| Event | Decision |
|---|---|
| Supported check, `status_code=FAIL`, not suppressed | Eligible → one result |
| Supported check, `status_code=PASS` or `MANUAL` | Not eligible, not in `results` |
| Unsupported check, `status_code=FAIL`, not suppressed | Counted in `summary.skipped_unsupported` |
| `status=New` but `status_code=PASS` | Not eligible |
| `status=Suppressed` and `status_code=FAIL` | Not eligible; suppression respected |
| Missing/invalid `status_code`, wrong class, malformed `resources`, conflicting check ids | Whole input `REFUSED` |
| Several eligible findings | Batch: one result each (identical edits deduplicated; conflicting edits refuse every party with `CONFLICTING_EDITS`) |
| No eligible finding | `NO_CHANGE` / `NO_ELIGIBLE_FINDINGS`, exit 0 |

## 5. Report JSON contract
File: `report.json`. Example success (golden; `tests/test_rule.py::test_report_schema` compares it byte-for-byte after parsing):

```json
{
  "schema_version": "1.0.0",
  "status": "PROPOSED",
  "reason_code": "S3_PUBLIC_ACCESS_BLOCK_MISSING",
  "message": "Generated reviewable Terraform proposals; no cloud change was applied.",
  "summary": {
    "findings_total": 1,
    "eligible": 1,
    "proposed": 1,
    "migration": 0,
    "no_change": 0,
    "refused": 0,
    "skipped_unsupported": 0
  },
  "results": [
    {
      "finding": {
        "check_id": "s3_bucket_level_public_access_block",
        "check_result": "FAIL",
        "resource_name": "demo-nimbus-insecure-bucket",
        "resource_uid": "arn:aws:s3:::demo-nimbus-insecure-bucket",
        "finding_uid": "prowler-aws-s3_bucket_level_public_access_block-123456789012-ap-south-1-demo-nimbus-insecure-bucket",
        "severity": "High",
        "region": "ap-south-1"
      },
      "rule_id": "S3-PAB",
      "status": "PROPOSED",
      "reason_code": "S3_PUBLIC_ACCESS_BLOCK_MISSING",
      "message": "Adds a bucket-level public access block as a new resource; no cloud change was applied.",
      "target": {
        "terraform_address": "aws_s3_bucket.demo",
        "source_file": "main.tf",
        "module_path": null,
        "match_basis": "LITERAL_NAME"
      },
      "remediation": {
        "impact": "ADDITIVE",
        "redeploy_required": false,
        "disruption": "CLIENT_IMPACT",
        "remote_overwrite": true,
        "notes": [
          "PutPublicAccessBlock replaces any bucket-level block configured outside Terraform.",
          "Public bucket policies and ACLs stop granting access immediately; check intentionally public content."
        ],
        "expected_plan": [
          {
            "address": "aws_s3_bucket_public_access_block.nimbus_demo",
            "actions": [
              "create"
            ]
          }
        ]
      },
      "artifacts": [
        "nimbus.patch",
        "nimbus_public_access.tf"
      ]
    }
  ],
  "artifacts": [
    "nimbus.patch",
    "nimbus_public_access.tf",
    "summary.md"
  ],
  "validation": {
    "syntax": "NOT_RUN",
    "details": "Terraform CLI not invoked; patched sources were re-parsed and compared structurally."
  },
  "caveats": [
    "Patch not applied to AWS.",
    "Real-world resource-state and configuration drift are not checked."
  ]
}
```

For a `NO_CHANGE` or `REFUSED` result, `target` may be null (it is set when a target was resolved, e.g.
`CONFIG_ALREADY_COMPLIANT`), `remediation` is null and `artifacts` is `[]`; `reason_code` and `message` explain
why. No field claims a deployed or verified remediation.

### 5.1 Field semantics

| Field | Meaning |
|---|---|
| `schema_version` | `"1.0.0"`. Reports with any other schema version are refused by `verify-plan`, `confirm` and `report` (`INVALID_REPORT`). |
| `status` | Aggregate lifecycle: `PROPOSED` if any result is PROPOSED (drop-in or migration); else `REFUSED` if any result is refused or the input was refused; else `NO_CHANGE`. |
| `reason_code` | Aggregate (`engine._report`): with proposals, the single PROPOSED reason if all proposals share it, else `REMEDIATIONS_PROPOSED`; `PARTIALLY_REFUSED` if any finding was refused. Without proposals: the single refusal code if uniform, else `MULTIPLE_REFUSALS`. Otherwise the single NO_CHANGE reason if uniform, else `NO_CHANGE_REQUIRED`. No eligible finding: `NO_CHANGE` / `NO_ELIGIBLE_FINDINGS`. Input-level refusal: that error code, `results = []`. |
| `summary` | `findings_total` (all events), `eligible` (FAIL, not suppressed, supported check), `proposed` (drop-in results), `migration` (MIGRATION results), `no_change`, `refused`, `skipped_unsupported` (FAIL, not suppressed, unsupported check). Counts are per finding: four merged IAM-PWD findings count four. |
| `results[]` | One per eligible finding, in input order. |
| `results[].finding` | `check_id`, `check_result`, `resource_name`, `resource_uid`, `finding_uid`, `severity`, `region` (from `resources[0].region`, else `cloud.region`). |
| `results[].rule_id` | Catalog id ([rules](rules.md)); `null` for the policy results `EXCLUDED_BY_FILTER` and `ACCEPTED_BY_EXCEPTION` (no rule ran). |
| `results[].target` | `terraform_address` (full, with `module.` prefixes), `source_file` (root-relative), `module_path` (`module.a.module.b` or null), `match_basis` `LITERAL_NAME` \| `STATE_ID` \| `SINGLETON`. |
| `remediation.impact` | `ADDITIVE` (plan: only `create` of new siblings), `IN_PLACE` (only `update` of existing addresses), `MIGRATION` (no patch; guide only). |
| `remediation.redeploy_required` | `true` exactly for `MIGRATION`. |
| `remediation.disruption` | Runtime effect of applying, independent of the plan shape: `NONE`, `MAINTENANCE_WINDOW` (downtime deferred to the maintenance window or a planned window), `CLIENT_IMPACT` (clients or users may notice: denied requests, key access, IMDSv1 breakage, password reset). |
| `remediation.remote_overwrite` | `true` when creating the new resource replaces a setting that may exist outside Terraform (S3 Put* APIs, IAM password policy, EBS default encryption). Import first if one exists. |
| `remediation.notes` | Fixed, rule-authored caveats; never input text beyond identifiers. |
| `remediation.expected_plan` | `[{address, actions}]`: `["create"]` per new resource, `["update"]` per edited address. Empty for MIGRATION. Input to `verify-plan`. |
| `results[].artifacts` | Drop-in: `nimbus.patch` plus its generated files. Migration: `migrations/<name>.md`. |
| `artifacts` | All written artifacts except `report.json`: `nimbus.patch` first, then sorted generated `.tf` copies and guides, then `summary.md` (only when something was proposed). |
| `validation` | `syntax`: `NOT_RUN` \| `PASS` \| `FAIL` \| `UNAVAILABLE` (only `--format-check` changes it). `details` states that patched sources were re-parsed and compared structurally, or that no HCL was generated. |
| `caveats` | Fixed: patch not applied to AWS; resource state and drift not checked. |

A MIGRATION result is `status = PROPOSED`, `impact = MIGRATION`, `redeploy_required = true`, with a guide and
**no** patch content. Lifecycle states remain `PROPOSED`, `NO_CHANGE`, `REFUSED` only.

### 5.2 Artifacts (paths relative to `--output-dir`)

| File | Content |
|---|---|
| `nimbus.patch` | One unified diff, `git apply`-able from the Terraform root: in-place hunks first (`a/<path>` → `b/<path>`), then new files (`/dev/null` → `b/<path>`), each group sorted. Paths are root-relative (module files included). Lines are split on LF only (a CR, U+2028 or U+0085 inside a line stays part of that line), so line endings and unusual characters of edited files are kept. |
| `nimbus_<rule>.tf` | Copy of each generated file at its root-relative path (e.g. `nimbus_public_access.tf`, `modules/storage/nimbus_public_access.tf`). Fixed two-line header, LF, newline at EOF, no timestamps. The 11 names: `nimbus_public_access.tf`, `nimbus_s3_encryption.tf`, `nimbus_s3_versioning.tf`, `nimbus_s3_tls.tf`, `nimbus_s3_ownership.tf`, `nimbus_s3_account_pab.tf`, `nimbus_iam_password_policy.tf`, `nimbus_ebs_default_encryption.tf`, `nimbus_ebs_snapshot_block.tf`, `nimbus_ec2_ami_bpa.tf`, `nimbus_ec2_imds_defaults.tf`. |
| `migrations/<name>.md` | One guide per MIGRATION result; `<name>` = `<rule id lowercased>-<address>` with characters outside `[A-Za-z0-9_.-]` replaced by `_` (differing guides with the same name get `-2`, `-3`, … in result order). Ordered steps, HCL snippets with the real addresses, `import`/`moved`/`removed { lifecycle { destroy = false } }` blocks as needed. |
| `summary.md` | PR-ready Markdown: counts, a table (check, resource, status, impact, address, disruption), notes per rule, guide list, expected plan actions. Written only when something is proposed. |
| `report.json` | This contract. Written for every outcome, last. |
| `tiers/safe.patch`, `tiers/maintenance.patch`, `tiers/all.patch` | `nimbus fix` only: the same kind of unified diff, restricted to results whose `remediation.disruption` is `NONE` / up to `MAINTENANCE_WINDOW` / any. Cumulative and each independently applicable to the original sources (apply one). Written only when at least two distinct non-empty tiers exist and a tier only when it differs from the next smaller one. `nimbus.patch` equals the tier chosen by `--max-disruption` (default `all`). |
| `pr.md` | `nimbus fix` only, when something is proposed: pull request title (`Nimbus: N drop-in Terraform fixes (+M migration guides)`), risk table by disruption, test plan with the same workspace-relative `<output-dir>/report.json` and `<output-dir>/plan.json` paths as `NEXT_STEPS.md`, and the `summary.md` details. Untrusted cells are escaped as in `summary.md`. |
| `NEXT_STEPS.md` | `nimbus fix` only, when something is proposed: the generated files, the tier choice and three recipes (A apply and check the plan, with a commented `terraform init` hint; B the same on a local branch, committed; C branch, commit, push, `gh pr create`) as shell text, then the `confirm` step (a `RESCAN_JSON=path/to/rescan.json` line, then `--rescan "$RESCAN_JSON"`). Recipes contain only `shlex`-quoted workspace-relative paths, the `shlex`-quoted commit/PR title, validated branch/base names and integers. Recipe A writes `tfplan` and `plan.json` into the output directory and warns that both can hold secrets. Nimbus never runs the recipes. |
| `.gitignore` | Every run that writes an output directory: the single line `*`, so git ignores the directory with its report, patches, `tfplan` and `plan.json`. Not listed in `report.artifacts`. |

Every artifact is deterministic: identical inputs give identical bytes.

## 6. Optional state input (`--state`)

- Output of `terraform show -json` on state (not a plan), `format_version` `1.x`, ≤ 50 MiB, strict JSON
  (`INVALID_JSON` on duplicate keys, NaN/Infinity, invalid UTF-8). A plan given as state, another major
  version or a malformed shape is `INVALID_STATE`; more than 100 000 resources is `INPUT_TOO_LARGE`; module
  nesting deeper than 16 levels is `INVALID_STATE`.
- `values.root_module` and nested `child_modules` are walked. Per resource only `address`, `mode`, `type`,
  `index`, `values.id` and `values.arn` are kept; every other value is dropped at parse time and is never
  logged, echoed or written. Address, mode, type, module and index must agree (`INVALID_STATE` otherwise).
- Use: a finding matches a managed state resource of the rule's type whose `id` or `arn` equals the finding's
  `resources[0].uid` or `name` exactly (`match_basis = STATE_ID`). State is consulted before literal names.
  KMS-ROT, EC2-IMDS and EBS-ENC require it (`STATE_REQUIRED` without it).

## 7. CLI contract

```text
nimbus fix --findings PATH [--findings PATH …] --terraform-dir DIR [--state PATH] [--output-dir DIR]
             [--max-disruption none|maintenance|client] [--branch NAME] [--base NAME] [--json] [--quiet] [--format-check]
             [--html] [--config PATH] [--min-severity LEVEL] [--include-check ID …] [--exclude-check ID …]
             [--region R …] [--account A …] [--var-file PATH …]
nimbus confirm --report PATH --rescan PATH [--json]
nimbus analyze --findings PATH [--findings PATH …] --terraform-dir DIR --output-dir DIR [--state PATH]
                 [--format-check] [--html] [--json] [--config PATH] [--min-severity LEVEL] [--include-check ID …]
                 [--exclude-check ID …] [--region R …] [--account A …] [--var-file PATH …]
nimbus verify-plan --report PATH --plan PATH [--json]
nimbus rules [--format json|markdown]
nimbus hints [--json]
nimbus schema [--name report|plan-verdict|confirm]
nimbus report --report PATH --output FILE.html
nimbus --version | --help
```

- All paths must lie inside the current working directory (the workspace boundary); `--output-dir` must not be
  the Terraform root or inside it, and must be missing, empty, or hold only names Nimbus writes (`report.json`,
  `.gitignore`, `nimbus.patch`, `summary.md`, `pr.md`, `NEXT_STEPS.md`, `report.html`, `migrations/`, `tiers/`,
  `nimbus_*.tf`); any other entry (e.g. `--output-dir .`) is `OUTPUT_CONFLICT` before anything is read or written.
- **Output format (D59).** `analyze`, `verify-plan` and `confirm` print their JSON document (report or
  verdict) on stdout by default; it is the machine contract that the TUI, the Action and scripts parse. `--json`
  is accepted as an explicit no-op. The JSON is plain (no colour or markup), indented by 2, and ASCII-escaped
  (`\uXXXX`), so no control, bidi or other format character from the inputs reaches the terminal raw. `fix` prints
  a human summary (always naming the output directory once one was written) and the same JSON with `--json`.
  `hints` prints `CODE  advice` lines by default and one JSON object with `--json`. `rules` and `schema` print JSON
  or Markdown as described below. Errors of every command are one line `CODE: message` on stderr, with control and
  format characters replaced by `?`: for `analyze` and `fix` a whole-run refusal (no per-finding results), for
  `verify-plan` and `confirm` a `REFUSED` verdict, for `report` any refusal. The JSON on stdout is
  unchanged by this line.
- `--format-check`: also runs `terraform fmt -check -recursive` once (fixed argv, `shell=False`, 10 s timeout,
  minimal env) over all generated new files, written under their real root-relative names in one temporary directory;
  it is the only Terraform command Nimbus runs.
  `terraform` is looked up only in absolute `PATH` entries. Exit code 3 (not formatted) turns the whole report
  into `REFUSED` / `VALIDATION_FAILED` (exit 2) with the diagnostic report only; a missing CLI, any other exit code,
  a timeout or an OS error is `UNAVAILABLE` with the reason in `validation.details`. In-place hunks are not
  fmt-checked (they keep the user's layout), and the patcher's alignment of an edited attribute can differ from
  what `terraform fmt` would write, so `terraform fmt -check` on your own file may report a difference after you apply
  the patch. Nimbus never runs `terraform init`, `validate`, `plan`, `apply`
  or `destroy`.
- `nimbus rules` prints, sorted by rule id, `rule_id`, `title`, `check_ids`, `match_basis`, `impacts`, `disruptions`,
  `parameter`, `parameter_required` and `state_only` as JSON; `--format markdown` prints the catalog table of the README.
- `nimbus hints` prints one line per reason code of § 9 (`hints.py`), sorted: the code, padded, then its one-sentence
  advice. `nimbus hints --json` prints one JSON object `{reason_code: one-sentence advice}` (sorted keys).
  `nimbus schema` prints one of the published JSON Schemas (`schema/report-1.0.0.schema.json`,
  `plan-verdict.schema.json`, `confirm-verdict.schema.json`; default `report`).
- `nimbus report` renders `report.html` from a `report.json` and the artifacts next to it (§ 13). `--output` must
  end in `.html` and must not lie in any directory, from its parent up to the workspace, that holds a `.tf` file
  (`UNSAFE_PATH`); the file is created with mode `0600`, and an existing different file is `OUTPUT_CONFLICT`.
  `analyze --html` and `fix --html` add `report.html` to the bundle and to `report.artifacts` when something was
  analyzed; neither writes it by default.
- **`analyze` flags (D60).** `--var-file`, `--min-severity`, `--include-check`, `--exclude-check`,
  `--region`, `--account` and `--html` have the same semantics as on `fix`. `--min-severity` (both commands) takes
  `informational`, `low`, `medium`, `high` or `critical`; another value is a usage error (exit 2).
- **Config precedence.** For `--max-disruption`, `--branch` and `--base` (typer defaults are unset
  sentinels) and the filter and `--var-file` flags: an explicit flag wins over `nimbus.toml`, which wins over the
  built-in default. A repeated-list flag replaces the config list rather than extending it. `--config PATH`
  selects the file; without it `./nimbus.toml` in the workspace is used when it is a regular file, and a symlinked
  `nimbus.toml` is refused (`UNSAFE_PATH`). A `--config` path that does not exist is `INPUT_NOT_FOUND`; a config
  that cannot be read safely (hard-linked, not a regular file, over 256 KiB) or is invalid is a refused report
  `INVALID_CONFIG` (exit 2, no artifacts). `analyze` reads the filters, parameters, exceptions and var files of
  `nimbus.toml` but not `[defaults]`: it always analyzes every disruption tier (`max_disruption` is honoured by `fix`
  only; `branch`/`base` only matter to `fix`).
- `fix` runs the same analysis as `analyze` once per disruption tier (`engine.analyze(max_disruption=…)`), verifies
  its own output (`deliver.apply_patch` re-applies every patch to the original sources in memory and compares with
  the engine's files; the full patch is re-analyzed and every drop-in finding must be `NO_CHANGE`), then writes the
  artifacts through the same non-overwriting installer. A failed self-check is `INTERNAL_ERROR` (exit 3) with
  `report.json` only. `--output-dir` defaults to a fresh `.nimbus-<UTC yyyymmddThhmmssZ>` in the workspace, with
  `-2`, `-3`, … appended when that name already exists (two runs in the same second); when it would be inside the
  Terraform root (the root is the workspace) the run is refused `UNSAFE_PATH` with the advice to run Nimbus from a
  parent directory of the Terraform root.
  `--branch` (default `nimbus/fixes`) and `--base` (default `main`) must match `[A-Za-z0-9][A-Za-z0-9._/-]{0,63}`
  without `..`, `//`, a trailing `/` or `.`, or a component that starts with `.` or ends with `.lock`; otherwise a
  usage error (exit 2) before anything runs. `--json` prints exactly the `analyze` report (its `artifacts` also list
  `tiers/*.patch`, `pr.md`, `NEXT_STEPS.md`); without it a short summary and the recipe A commands are printed
  (`--quiet` omits the commands). With `--max-disruption none|maintenance`, drop-in results above the limit become
  `REFUSED` / `DISRUPTION_ABOVE_LIMIT` so patch, report and expected plan describe the same set; the fix is in the
  next tier patch.
- `confirm` (§ 8b) compares the report with a rescan the user produced; exit 0 `PASS`/`WARN`, 2 `FAIL`/`REFUSED`,
  3 internal error. It is a comparison of two files, not a cloud verification.
- Filters and exceptions only change which findings reach a rule: the others stay in the report as `NO_CHANGE`
  results (§ 11); `fix` passes the same `Policy` to all tier runs and to the convergence check.

Exit codes (`analyze`):

| Code | Meaning |
|---|---|
| 0 | No refusal: every eligible finding PROPOSED or NO_CHANGE (or none eligible) |
| 2 | Input refused (`report.json` and `.gitignore` only, when the output directory was usable), or ≥ 1 finding refused; artifacts for the other findings are still written |
| 3 | Internal error or failed artifact write |

Exit codes of the other commands: `fix` as `analyze`; `verify-plan` and `confirm` 0 `PASS`/`WARN`, 2
`FAIL`/`REFUSED`, 3 internal error; `report` 0 written, 2 refused (`INVALID_REPORT`, `INVALID_JSON`,
`OUTPUT_CONFLICT`, `UNSAFE_PATH`, `INPUT_NOT_FOUND`, `INPUT_TOO_LARGE`), 3 internal error; `hints`, `schema`, `rules`
0; usage errors (unknown option, bad choice such as `--min-severity` or `--max-disruption`, invalid `--branch`) 2.

## 8. verify-plan contract

`nimbus verify-plan --report report.json --plan plan.json` checks a plan the **user** produced against a
Nimbus report. Nimbus never runs `terraform plan`/`apply` and needs no credentials:

```bash
git apply nimbus.patch            # in a working copy of the Terraform root
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
nimbus verify-plan --report .nimbus-output/report.json --plan plan.json
```

**Inputs.** `report.json` with `schema_version` `1.0.0`; expected changes are the `remediation.expected_plan`
entries of `PROPOSED` results whose impact is not `MIGRATION` (`["create"]` or `["update"]` per address);
anything else is `INVALID_REPORT`. The plan is `terraform show -json <planfile>` output with `format_version`
`1.x` (Terraform 1.1+ emits `1.0`–`1.2`; minor bumps are backward compatible). Other majors, state JSON,
non-objects and the streaming `terraform plan -json` format are `UNSUPPORTED_PLAN_FORMAT`; malformed
`resource_changes` entries are `INVALID_PLAN`. Both files: ≤ 50 MiB, strict JSON (`INVALID_JSON`), regular
files inside the workspace, no symlinks (`UNSAFE_PATH`). Unknown keys are ignored.

**Read fields.** Only `address`, `previous_address`, `mode`, `type`, `deposed`, `action_reason`,
`change.actions`, `change.replace_paths` and the presence of `change.importing`. Planned values (`before`,
`after`, `*_sensitive`, `after_unknown`) can hold secrets and are never inspected, stored or echoed.

**Verdict** (FAIL reasons in this order):

| Check | Verdict |
|---|---|
| any `change.actions` contains `delete` or `forget` (replace `["delete","create"]`/`["create","delete"]`, destroy, `removed` blocks), or an unrecognized action | FAIL `DESTRUCTIVE_ACTION`; the check lists `replace_paths` and `action_reason` (e.g. `replace_because_cannot_update`) |
| an expected Nimbus address is absent | FAIL `EXPECTED_CHANGE_MISSING` (was the patch applied?) |
| an expected address shows other actions than expected | FAIL `UNEXPECTED_ACTION`. Exception: an address expected as `["create"]` that the plan imports (`change.importing` set) with `["update"]` or `["no-op"]` PASSes, with the note "imported, then updated in place" / "imported unchanged" (the user adopted an existing object with an `import` block, as `remote_overwrite` notes and guides suggest) |
| `create`/`update` on an address Nimbus did not touch, or an import/move Nimbus did not make | WARN `UNRELATED_CHANGES` (drift or other edits) |
| otherwise | PASS `DROP_IN_CONFIRMED` |

`no-op` and `read` changes are ignored. Output (`PlanVerdict`): `status` (`PASS`/`WARN`/`FAIL`/`REFUSED`),
`reason_code`, `message`, `checks[]` with `address`, `actions`, `expected`, `verdict`, `note`,
`previous_address`, `replace_paths`, `action_reason`, `importing`. Exit codes: 0 PASS/WARN, 2 FAIL/REFUSED,
3 internal error.

## 8b. confirm contract

`nimbus confirm --report report.json --rescan PATH`. The rescan is Prowler output in any format `--findings`
accepts (OCSF JSON, CSV, ASFF, or a Prowler output directory; same limits, inside the workspace) that the **user**
produced after applying the patch.
For every `PROPOSED` (non-guide) and `NO_CHANGE` result the event with the **same `finding_info.uid`** decides:

| Rescan | Item verdict |
|---|---|
| exactly one event, `status_code` `PASS` | `RESCAN_PASS` |
| exactly one event, `FAIL` | `RESCAN_FAIL` (notes: may be pending until the maintenance window for `MAINTENANCE_WINDOW` results; "was the patch applied" otherwise; for `NO_CHANGE` results the source already looked compliant) |
| no event with that uid, or the report has no `finding_uid` | `NOT_IN_RESCAN` |
| several events with that uid, `MANUAL`, or a suppressed `FAIL` | `RESCAN_OTHER` (never guessed) |
| result is a migration guide | `MIGRATION_GUIDE` (not evaluated) |
| result is `NO_CHANGE` with `ACCEPTED_BY_EXCEPTION` or `EXCLUDED_BY_FILTER` (policy) | `NOT_EVALUATED` (greyed in the UIs; not counted as evaluated) |

Matching is exact string equality; there is no fuzzy, prefix or ARN-fragment matching. `NOT_EVALUATED` items do not
influence the overall status. Overall `status`: `FAIL` /
`RESCAN_STILL_FAILING` when any item is `RESCAN_FAIL`; else `WARN` / `RESCAN_INCOMPLETE` when any is
`NOT_IN_RESCAN` or `RESCAN_OTHER`, or `WARN` / `NOTHING_TO_CONFIRM` when there is nothing to compare; else `PASS` /
`RESCAN_CONFIRMED`. Output: `status`, `reason_code`, `message`, `scope` (fixed text: a comparison of two files, not a
cloud verification), `items[]` (`check_id`, `resource_name`, `finding_uid`, `rule_id`, `report_status`,
`disruption`, `verdict`, `note`). Refusals: `INVALID_REPORT`, `INVALID_JSON`, `INVALID_OCSF_PROFILE`,
`INPUT_TOO_LARGE`, `INPUT_NOT_FOUND`, `UNSAFE_PATH`, the CSV/ASFF/directory input codes of § 2b, `INTERNAL_ERROR`.

## 9. Stable reason codes

| Group | Codes |
|---|---|
| Input (whole run refused) | `INVALID_JSON`, `INVALID_OCSF_PROFILE`, `UNSUPPORTED_CLASS`, `MISSING_RESULT`, `CHECK_ID_CONFLICT`, `INPUT_TOO_LARGE`, `INVALID_STATE`, `INPUT_NOT_FOUND` (a named file or directory does not exist), `UNSAFE_PATH`, `UNSUPPORTED_TERRAFORM_STRUCTURE` (root/module unreadable as the supported profile), `OUTPUT_CONFLICT`, `VALIDATION_FAILED`, `INTERNAL_ERROR` |
| Per finding: refusal | `INVALID_OCSF_PROFILE` (more than one resource), `NO_MATCHING_RESOURCE`, `AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`, `NON_LITERAL_ATTRIBUTE`, `IGNORED_BY_LIFECYCLE`, `STATE_REQUIRED`, `REMOTE_MODULE`, `MODULE_NOT_FOLLOWED`, `SHARED_MODULE_MIGRATION`, `CONFLICTING_EDITS`, `ADDRESS_COLLISION`, `GENERATED_FILE_EXISTS`, `EXISTING_PUBLIC_ACCESS_BLOCK`, `EXISTING_ENCRYPTION_CONFIGURATION`, `EXISTING_VERSIONING_CONFIGURATION`, `EXISTING_BUCKET_POLICY`, `UNRESOLVED_CLUSTER`, `MULTIPLE_ACCOUNTS`, `REGION_UNRESOLVED`, `UNSUPPORTED_KEY_SPEC`, `INLINE_BLOCK_DEVICE`, `DRIFT_DETECTED`, `INTERNAL_ERROR` (exit 3) |
| Per finding: NO_CHANGE | `CONFIG_ALREADY_COMPLIANT` |
| Per finding: NO_CHANGE (policy) | `EXCLUDED_BY_FILTER`, `ACCEPTED_BY_EXCEPTION` (`rule_id` is `null`; § 11) |
| Per finding: parameters | `PARAMETER_REQUIRED` (refusal: a rule needs a `nimbus.toml` parameter that is not set) |
| Input (config) | `INVALID_CONFIG` (whole run refused: unreadable, oversized or invalid `nimbus.toml`); a missing `--config` file is `INPUT_NOT_FOUND` |
| Per finding: PROPOSED | rule reasons listed in [rules](rules.md) §1, plus `SHARED_MODULE` |
| Aggregate | `REMEDIATIONS_PROPOSED`, `PARTIALLY_REFUSED`, `MULTIPLE_REFUSALS`, `NO_CHANGE_REQUIRED`, `NO_ELIGIBLE_FINDINGS` |
| fix only | `DISRUPTION_ABOVE_LIMIT` (per finding, refusal) |
| verify-plan | `DROP_IN_CONFIRMED`, `UNRELATED_CHANGES`, `DESTRUCTIVE_ACTION`, `EXPECTED_CHANGE_MISSING`, `UNEXPECTED_ACTION`, `INVALID_REPORT`, `INVALID_PLAN`, `UNSUPPORTED_PLAN_FORMAT`, plus `INVALID_JSON`, `INPUT_TOO_LARGE`, `UNSAFE_PATH`, `INTERNAL_ERROR` |
| confirm | `RESCAN_CONFIRMED`, `RESCAN_INCOMPLETE`, `NOTHING_TO_CONFIRM`, `RESCAN_STILL_FAILING`, plus the refusals listed in § 8b |
| report | `INVALID_REPORT`, `INVALID_JSON`, `INPUT_TOO_LARGE`, `UNSAFE_PATH`, `OUTPUT_CONFLICT`, `INTERNAL_ERROR` |


## 10. Limits and bounded input semantics

| Input | Limit | Code |
|---|---|---|
| Findings JSON | ≤ 25 MiB, ≤ 20 000 events | `INPUT_TOO_LARGE` |
| State JSON, plan JSON, report JSON (`verify-plan`) | ≤ 50 MiB each | `INPUT_TOO_LARGE` |
| Each `.tf` file | ≤ 1 MiB | `INPUT_TOO_LARGE` |
| All `.tf` in the root plus followed module directories | ≤ 5 MiB total (each directory counted once) | `INPUT_TOO_LARGE` |
| Module instances evaluated | ≤ 100 | `UNSUPPORTED_TERRAFORM_STRUCTURE` |

Decode UTF-8 strictly; reject embedded NUL, control characters in identifiers and paths, symlinks, hard-linked
and non-regular files. Never pass finding text to a shell interpreter.

## 11. `nimbus.toml`
Read with the standard library `tomllib` through `safe_io.read_bytes(path, 256 * 1024, workspace)` (UTF-8, ≤ 256 KiB,
regular non-symlink file inside the workspace) and validated by hand-written checks (`config.py`, no pydantic model): an unknown
table or key, a wrong type or any parse error is `INVALID_CONFIG`. Error messages never contain file content, not
even the name of an unknown key or section ("Unknown key in [defaults].").

```toml
[defaults]            # max_disruption = "none"|"maintenance"|"client"; branch; base  (branch/base validated like --branch/--base)
[filters]             # min_severity; include_checks = []; exclude_checks = []; regions = []; accounts = []
[terraform]           # var_files = ["env/prod.tfvars"]  (workspace-relative, regular files)
[parameters]          # log_retention_days = 365  (one of 365,400,545,731,1096,1827,2192,2557,2922,3288,3653)
[parameters.kms_key_arn]   # default = "arn:aws:kms:..."; "CWL-KMS" = "..."; rule-id keys override default
[[exceptions]]        # check = "ec2_instance_imdsv2_enabled"; resource = "i-0abc" or "*"; reason = "..."; expires = 2027-03-01
```

| Key | Rule |
|---|---|
| `defaults.max_disruption` | `none`, `maintenance` or `client` (default `client`); `branch` default `nimbus/fixes`, `base` default `main` |
| `filters.min_severity` | `informational`, `low`, `medium`, `high` or `critical`; a finding whose severity is none of these (OCSF `Unknown`, `Other`, or absent) is never excluded by it |
| `filters.include_checks` / `exclude_checks` / `regions` / `accounts` | lists of strings |
| `terraform.var_files` | workspace-relative regular files read as variable definitions (§ 12); anything else is `UNSAFE_PATH` |
| `parameters.log_retention_days` | integer from the CloudWatch Logs retention set listed above; raises the `CWL-RET` threshold |
| `parameters.kms_key_arn` | table: `default` and/or an exact rule id (`CWL-KMS`, `CT-KMS`, `DDB-KMS`, `SNS-ENC`, `S3-KMS`, `KIN-ENC`; unknown rule ids are `INVALID_CONFIG`); each value matches `^arn:aws(?:-[a-z]+)*:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)/[A-Za-z0-9/_+=,.@-]+$`; a rule-id key overrides `default` |
| `exceptions[]` | `check`, `resource`, `reason` and `expires` (a TOML date) are all required |
| every string | 1 to 500 characters, no control characters |

**Application.** After eligibility is decided and before rule planning, for each eligible finding in input order:

1. An exception whose `check` equals the finding's check, whose `resource` is `"*"` or equals the finding's
   `resource_name` or `resource_uid`, and whose `expires` is not before today turns it into `NO_CHANGE` /
   `ACCEPTED_BY_EXCEPTION` with the message `Accepted until <expires>: <reason>`. Only the validated `reason` is
   echoed; the exception's `resource` never appears in the report, messages or caveats.
2. Otherwise a filter excludes it (severity below `min_severity` when the finding has one of the five severities;
   check not in a non-empty `include_checks`; check in `exclude_checks`; Region or account outside a non-empty list)
   as `NO_CHANGE` / `EXCLUDED_BY_FILTER` with the message `Excluded by the policy filters (nimbus.toml or command line).`
3. Only the remaining findings go to rules. An expired exception is not applied; the report gets the caveat
   `Exception for <check> expired on <date>; the finding was processed.`

Both policy results have `rule_id = null`, count as `no_change` in the summary and are `NOT_EVALUATED` in `confirm`.
"Today" is injected by the caller (the CLI passes the current UTC date; a `Policy` built without a date uses the
current UTC date when it is applied), so a run with fixed inputs and date
produces identical bytes. A missing parameter makes the affected rule refuse with `PARAMETER_REQUIRED`
("Set [parameters.kms_key_arn] <rule> (or default) in nimbus.toml"); Nimbus never picks a key. Configuration
and tfvars values are never echoed in reports, messages or logs.

## 12. Variable, local and tfvars evaluation
Matching and compliance reads see through `var.x`, `local.x` and string templates such as `"${var.env}-${local.name}"`
(`tf_eval.py`). Supported exactly: literals, `var.NAME`, `local.NAME`, and templates whose every `${…}` is a single
`var.`/`local.` reference resolving to a string, integer or boolean (booleans render `true`/`false`; floats and
anything else stay unresolved). Variable values come from `variable "x" { default = <literal> }`, overridden for the
root directory by `terraform.tfvars`, `terraform.tfvars.json`, `*.auto.tfvars` and `*.auto.tfvars.json` (in that
order, root directory only), then by `--var-file` / `terraform.var_files` entries in order (later wins). For a local
module instance the values are the resolvable `module` call arguments, resolved in the parent scope. Locals resolve
iteratively (at most 20 passes; cycles stay unresolved; a template whose resolved string exceeds 4096 characters stays
unresolved). In a `.tfvars` file a value that is not a literal (an expression, list or object) leaves that variable unresolved;
a file that is not plain assignments is refused `UNSUPPORTED_TERRAFORM_STRUCTURE`. In a `.tfvars.json` object a
non-scalar value is unresolved too; a document that is not an object is refused. tfvars bytes count toward the 5 MiB budget and are never logged or echoed.

**Contract (D46).** Resolved expressions are read-only: they are used to match a finding to a resource and to read
an attribute's current value, and are never rewritten. An in-place edit of an attribute written as `var.x` or a
template is refused `NON_LITERAL_ATTRIBUTE`. A value resolved from a variable default or tfvars is **not proof of
the live value**: when a rule returns `NO_CHANGE` because the compliant value came through a resolved expression, the
message ends "(resolved from a variable or local; confirm the deployed value)". Names that stay unresolved still
refuse as before (`UNSUPPORTED_TERRAFORM_STRUCTURE`; pass `--state`).

## 13. Machine contracts, hints and the HTML report
- **JSON Schemas.** `schema/report-1.0.0.schema.json`, `schema/plan-verdict.schema.json` and
  `schema/confirm-verdict.schema.json` are generated from the pydantic models (sorted keys, indent 2) and tested for
  equality with the models; every golden `report.json` validates against the report schema. The policy results use existing fields, and `rule_id` may be `null`.
- **Hints.** `hints.HINTS` has one actionable sentence (at most 200 characters) per reason code, for example
  `NO_MATCHING_RESOURCE`: "Terraform does not declare this resource. Manage it in Terraform, or pass --state if its
  name is built from variables." A test fails when a reason code in the source has no hint.
- **`report.html`.** `render_html` reads the report and its artifacts (names from `report.artifacts` and each
  result's `artifacts`: one to three plain components of `[A-Za-z0-9._-]`, ≤ 4 MiB, regular file, never through a
  symlink). Output is one file with inline CSS and JS, the data in `<script type="application/json"
  id="nimbus-data">` with `<`, `>`, `&`, U+2028 and U+2029 escaped as `\uXXXX`, and
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-…'; style-src
  'sha256-…'; img-src data:; base-uri 'none'; form-action 'none'">` with hashes computed at render time. The bytes
  are deterministic. The embedded data (report plus artifact texts) and the rendered page are each capped at
  50 MiB (`INPUT_TOO_LARGE`). It is created exclusively inside the workspace. The page is a read-only viewer
  (there is no server, D62): it reads only the embedded data block and makes no network request.

## Compatibility

Report schema 1.x changes are additive only. A field or value is removed only in a major release, and the removal is announced in the CHANGELOG at least one minor release ahead.
