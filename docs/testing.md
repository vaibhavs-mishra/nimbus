# Testing

This document describes how Nimbus is tested: the test pyramid, what each test file covers, the acceptance matrix, the
golden data and the quality bar. Nothing in the test suite uses AWS credentials or the network.
## 1. Test pyramid

- **Unit:** adapter, state reader, Terraform reader and modules, patcher, impact allowlist, each rule,
  plan verifier.
- **Integration:** engine batch/merge, artifacts on a temp filesystem, source immutability, idempotency, golden
  outputs, `git apply` + convergence on the estate, CLI, the static HTML report, the Rust TUI.
- **Manual / opt-in:** a browser walkthrough of `report.html` (screenshots in `docs/screenshots/`); a terminal
  walkthrough of `nimbus-tui` in tmux; Terraform evidence run in isolated copies.
- No cloud integration tests; no AWS credentials.

## 2. Test files

Tests live in five groups under `tests/`; `conftest.py` (the `workspace` and `use_rules` fixtures) applies to all of
them and every file name is unique, so no `__init__.py` is needed.

### `tests/core/` — readers, evaluator, patcher, engine, configuration, inputs

| File | Covers |
|---|---|
| `test_ocsf_adapter.py` | class/profile/status gate, `MANUAL`, suppression, check-id conflict, limits (25 MiB, 20 000), strict JSON, multi-resource findings |
| `test_inputs.py` | CSV and ASFF adapters (generated from `real_v06.json`), directory selection (OCSF > CSV > ASFF), de-duplication (later file wins), limits (events, `MAX_DIRECTORY_ENTRIES`), garbage, duplicate headers, extra and missing CSV cells, muted rows, formula-escape stripping, symlink/hard-link/directory/FIFO members refused `UNSAFE_PATH` |
| `test_terraform_reader.py` | literal parsing, `.tf.json`/override refusal, symlinks, hard links (root, module and tfvars files) and size limits pinned to `UNSAFE_PATH` / `INPUT_TOO_LARGE`, duplicates |
| `test_modules.py` | single-instance follow, module-dir additive files, in-place module patch, shared dir → `SHARED_MODULE`, nested multiplicity, remote/skipped refusals (literal and state), `../` escape, hidden `.terraform/`, missing dir, symlinked dir/component/file, depth > 3, shared budget, read-once accounting, instance cap, module-dir `.tf.json`/override/empty, duplicate calls, self-reference bounded by depth |
| `test_tf_eval.py` | variable defaults, locals, templates, tfvars/auto.tfvars precedence, `--var-file` last wins, module inputs, unresolved variables, `var.x` attributes refused `NON_LITERAL_ATTRIBUTE` and never overwritten, the resolved-value sentence on `NO_CHANGE`, tfvars values never echoed, goldens unchanged |
| `test_state_reader.py` | format 1.x, plan-as-state, identifier allowlist, secret non-echo, address/index consistency, limits |
| `test_hcl_patch.py` | literal replace keeping layout and comments, insert after trailing comment, CRLF and tabs, nested insert/update, aligned multi-insert, empty body, after heredoc, equal value no-op, refusals (`count`, `ignore_changes`, non-literal), closing brace on attribute line, nested shapes, conflicting values, non-literal generated value, proof rejects any other change, unrelated blocks untouched, a canary for the python-hcl2 shapes `prove` relies on |
| `test_engine.py` | merge of two findings into one hunk, conflicts refuse every party, allowlist violation is internal, already compliant → NO_CHANGE, partial refusal keeps the good patch, migration writes a guide and no patch, collision/type guard, shared module → migration, input order, multi-resource refusal, rule coverage, catalog invariants |
| `test_config.py` | `nimbus.toml`: a full valid file, every invalid shape (unknown key, bad ARN, bad date, bad severity, control characters, > 256 KiB, symlink) → `INVALID_CONFIG`, flag/file/default precedence, exact/`"*"`/expired exceptions (expired adds the caveat), filter combinations on the estate, `confirm` → `NOT_EVALUATED`, deterministic bytes |
| `test_hints.py` | a hint exists for every reason code and none is stale; short plain sentences; `INVALID_CONFIG`/`PARAMETER_REQUIRED` cite the published configuration page, no hint cites a repository `docs/` path; `UNEXPECTED_ACTION` and `DESTRUCTIVE_ACTION` wording |
| `test_estate.py` | estate golden artifacts (`fixtures/expected/estate/`), summary counts, `git apply --check`/apply on a copy, convergence to `CONFIG_ALREADY_COMPLIANT` |
| `test_properties.py` | hypothesis (200 examples, no deadline): patch round trip, `valid_ref`, adapters and `load_policy` raise only `NimbusError`, `hcl_patch.patch_text` refuses or proves |

### `tests/rules/` — one file per rule family

| File | Covers |
|---|---|
| `test_s3_public_access_block.py` | S3-PAB golden flow, `report.json` vs the [data contract](data-contract.md) § 5 JSON block, existing-block cases |
| `test_s3.py` | S3-KMS, S3-VER, S3-TLS: FAIL→fix, existing in-place, compliant, inline legacy guides, binding, non-literal, `ignore_changes`, `count`, state |
| `test_rds.py` | RDS-DEL/BAK/ENC incl. Aurora cluster resolution, `apply_immediately`, guides |
| `test_rds_extras.py` | RDS-PUB, RDS-MINOR, RDS-TAGS, RDS-CDEL and the RDS-ENC cluster check |
| `test_cloudtrail_dynamodb.py` | CT-VAL, DDB-PITR |
| `test_dynamodb_cloudtrail_logs.py` | DDB-DEL, CT-MULTI, CWL-RET: patches, no-ops, refusals, state matching |
| `test_account.py` | IAM-PWD merging/stricter values/accounts, EBS-DEF region resolution |
| `test_account_defaults.py` | EC2-IMDSD, EBS-SNAP, S3-ACCT (account/region singletons) and RDS-IAM |
| `test_state_only.py` | KMS-ROT, EC2-IMDS, EBS-ENC: `STATE_REQUIRED`, key spec, launch template note, inline block device, drift |
| `test_edge_services.py` | S3-OWN, SQS-SSE, ECR-SCAN, ECR-IMM, ELB-DEL, ELB-HDR |
| `test_datastores.py` | RS-PUB, RS-UPG, EC-BAK, EC-MINOR, DOC-BAK, DOC-DEL, NEP-BAK, NEP-DEL |
| `test_load_balancers.py` | ELB-CZ, ELB-DRAIN, ELB-DESYNC, ELBV2-DESYNC, KIN-ENC |
| `test_ami_subnet.py` | AMI-BPA, SUB-PUB, EC2-IMDS confidential-workload alias |
| `test_cognito.py` | COG-DEL, COG-PWD (password-policy block rules) |
| `test_sns_codebuild.py` | SNS-ENC, CB-S3ENC: modules and convergence |
| `test_cluster_tags.py` | NEP-TAG, RDS-CTAG: state-only vs literal-name matching, module once vs twice |
| `test_kms_parameters.py` | CWL-KMS, CT-KMS, DDB-KMS (exact patches and notes, `PARAMETER_REQUIRED`, compliant, non-literal, `ignore_changes`, `count`, state, module once/twice, convergence, DDB replica refusal, missing/existing SSE block) and the CWL-RET, SNS-ENC, S3-KMS, KIN-ENC extensions with and without the parameter |
| `test_rule_hardening.py` | singleton scope, region arguments, module refusals, `apply_immediately` timing, SNS service publishers, retention literals, S3-PAB binding, the parameterized KMS fixtures, `impact.py` citations |

### `tests/cli/` — commands, delivery, reports

| File | Covers |
|---|---|
| `test_cli.py` | exit codes, `--state`, `verify-plan`, `rules`, `--help` |
| `test_cli_surface.py` | `hints`, `schema`, `report.html` (`fix --html`, `report`), parameters, variable files and directory input |
| `test_hostile_input.py` | hostile files and values degrade to visible, bounded results, never crashes or raw text |
| `test_e2e.py` | golden run + idempotency, report-only paths, duplicate findings share one patch, output conflicts, unsafe/symlinked/hard-linked outputs, rollback, `--format-check` (allowlisted, unavailable, timeout), no network/command execution |
| `test_deliver.py` | `nimbus fix`: strict patch applier (context mismatch, CRLF, renames, repeated or missing files), tiers (cumulative, each applies to the original sources; estate counts 8 / 9 / 18 fixes), `--max-disruption` consistency, default output directory, ref-name validation, hostile text and path quoting in `pr.md`/`NEXT_STEPS.md`/printed commands, self-check failure injection, the recipes run in a real temporary git repository with the Terraform root in a subdirectory |
| `test_plan_verify.py` | verdicts on synthetic plans; secret never echoed; report/plan validation |
| `test_rescan.py` | `nimbus confirm`: every item verdict, exact-uid matching, duplicate/MANUAL/suppressed events never PASS, invalid reports and rescans refused, CLI exit codes |
| `test_report_html.py` | hostile strings stay escaped in `report.html`, CSP hashes match, no forbidden DOM sinks in `app.js`, deterministic bytes |

### `tests/real/` — sanitized real Prowler scans and Terraform plans

| File | Covers |
|---|---|
| `test_real_scan_baseline.py` | the first real scan (`real_v03`): golden artifacts, derived events labelled, SQS needs state, root volume refused, real plan confirms drop-in, convergence |
| `test_real_scan_account_settings.py` | the second real scan (`real_v04`, `--scan-unused-services`): account settings become new resources or in-place edits, RDS-IAM waits for the maintenance window, real plan, convergence |
| `test_real_scan_fast_path.py` | the third real scan (`real_v06`) and the full cycle: tiers, safe-tier plan and rescan, second round from the rescan, final rescan |

### `tests/repo/` — repository contracts

| File | Covers |
|---|---|
| `test_schema.py` | published schemas equal the models, are closed draft 2020-12 documents with the site `$id`, require `schema_version`, omit `bundle`/`exit_code`, and validate the goldens and real `verify-plan`/`confirm` verdicts |
| `test_catalog_docs.py` | README catalog generated from the registry, one `docs/rules.md` section and summary row per rule, documented rule/check counts |
| `test_packaging.py` | one version source: installed distribution, package and TUI manifest agree |
| `test_license_headers.py` | every `.py` file in `src/`, `tests/`, `scripts/` and every `.rs` file under `tui/` starts with the SPDX identifier; `NOTICE` exists |

## 3. Core acceptance matrix

| ID | Input/setup | Expected |
|---|---|---|
| T01 | S3-PAB FAIL + `insecure` | `PROPOSED`/ADDITIVE, golden `nimbus_public_access.tf`, report equals the [data contract](data-contract.md) § 5 block |
| T02 | S3-PAB PASS + `insecure` | `NO_CHANGE` / `NO_ELIGIBLE_FINDINGS`, exit 0, no patch |
| T03 | `status=New`, `status_code=PASS` | not eligible |
| T04 | wrong/missing `class_uid` | `REFUSED` / `UNSUPPORTED_CLASS` |
| T04b | FAIL + `status=Suppressed` | not eligible, no patch, exit 0 |
| T05 | missing `status_code` | `REFUSED` / `MISSING_RESULT` |
| T05b | `status_code=MANUAL` | accepted, not eligible |
| T06 | unsupported check | counted in `skipped_unsupported` |
| T07 | check ids disagree | `REFUSED` / `CHECK_ID_CONFLICT` |
| T08 | `ambiguous` root | `REFUSED` / `AMBIGUOUS_RESOURCE`, exit 2 |
| T09 | no matching literal resource | `REFUSED` / `NO_MATCHING_RESOURCE` |
| T10 | `secure` root (owned, compliant PAB) | `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`, exit 0 |
| T11 | dynamic name / `count` / `for_each` / provider alias | refusal |
| T12 | identical run twice to one output dir | identical bytes, reuse |
| T13 | differing or stale existing output | `OUTPUT_CONFLICT`, nothing overwritten |
| T14 | malformed JSON / invalid UTF-8 / duplicate keys | `INVALID_JSON`, no writes |
| T15 | symlink/traversal in inputs, modules, output | `UNSAFE_PATH` or module not followed |
| T16 | source files before/after | byte-identical |
| T17 | two identical eligible findings | one shared patch (no `MULTIPLE_ELIGIBLE_FINDINGS`) |
| T18 | conflicting edits for one attribute | every party `CONFLICTING_EDITS` |
| T19 | findings > 25 MiB or > 20 000 events | `INPUT_TOO_LARGE` |
| T20 | exit codes | 0 no refusal; 2 any refusal; 3 internal |
| T21 | output inside the Terraform root | `UNSAFE_PATH` |
| T22 | every rule edit vs `impact.IN_PLACE` | no edit outside the allowlist; ForceNew never written |
| T23 | re-parse proof failure injection | `INTERNAL_ERROR`, no patch |
| T24 | state-only rule without `--state` | `STATE_REQUIRED` |
| T25 | estate patch on a copy | `git apply --check` passes; re-analysis: every former drop-in → `CONFIG_ALREADY_COMPLIANT` |
| T26 | `verify-plan` | `create_and_update` PASS (WARN against a PAB-only report), `create_only` PASS for a PAB-only report and FAIL `EXPECTED_CHANGE_MISSING` against a report expecting an update, `replace_forced` FAIL with `replace_paths`, `forget` FAIL, `unrelated_update` WARN, `format_v2` REFUSED; fake secret never echoed |
| T27 | `.tf.json` in a scanned dir | `UNSUPPORTED_TERRAFORM_STRUCTURE` |
| T28 | module dir reached through a `count`/`for_each`/too-deep local call | never patched: drop-in edits → `SHARED_MODULE` guide; rule migration → `SHARED_MODULE_MIGRATION` |
| T29 | symlinked module directory; `../root/m` from inside `root` | `UNSAFE_PATH` for the whole run; `m` resolved inside the root |
| T30 | `verify-plan`: expected `create` imported with `update`/`no-op` | PASS with an "imported…" note |
| T31 | CR / U+2028 / U+0085 inside an edited `.tf` | patch still applies (`git apply --check`) |

## 4. Per-rule matrix

For every rule: FAIL → fix (or guide), PASS → not eligible, existing compliant config → `NO_CHANGE`, existing
non-compliant config → in-place update or refusal, non-literal value → `NON_LITERAL_ATTRIBUTE`,
`ignore_changes` → `IGNORED_BY_LIFECYCLE`, `count`/`for_each` → `MULTI_INSTANCE_RESOURCE`, match via state,
missing state for state-only rules, legacy inline blocks (S3) → MIGRATION. Rule-specific cases are listed in
each rule section's refusal table in [rules](rules.md).

## 5. Golden data

- `fixtures/expected/nimbus_public_access.tf` for `s3_public_access_fail.json` +
  `terraform/insecure`.
- `fixtures/expected/estate/`: patch, generated files, guides, summary and report for the estate run.
- `report.json` for the golden run equals the first ```` ```json ```` block of [data-contract.md](data-contract.md).

## 6. Synthetic plan fixtures

`fixtures/plans/*.json` are **synthetic**, shaped from the HashiCorp JSON output format documentation and
`internal/command/jsonplan/plan.go`; each carries a `nimbus_fixture_note`. Those with updates or replacements
embed a fake secret in `before`/`after` (tests also build plans with one) that must never be echoed. They are
not produced by Terraform.

## 7. Optional Terraform evidence (opt-in, manual)

In trusted fixture copies only, with `env -i` and `TF_CLI_CONFIG_FILE=/dev/null`: `git apply` the estate patch,
then `terraform fmt -check`, `init`, `validate` with AWS provider 6.x; optionally an offline
`terraform plan -refresh=false` against a hand-built state with fake credentials to capture a real plan JSON.
Never on untrusted input, never described as cloud verification.

## 8. Quality bar

- `pytest -q` passes on Python 3.11+ (target 3.11–3.14, plus a core-only 3.11 install without the dev extra); `cargo fmt --check`, `cargo clippy -- -D warnings` and `cargo test` pass for `tui/`.
- Every unsupported input has a clear refusal reason; no network in tests or demo.
- Record exact commands and results; never claim unexecuted checks.
