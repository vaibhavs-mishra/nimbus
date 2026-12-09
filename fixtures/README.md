# Fixtures: synthetic, plus three sanitized real scans

Every file in this folder is **synthetic**, except the files named `real_v03*`, `real_v04*` and `real_v06*` (see below). Synthetic OCSF files
are small **Prowler-shaped** examples (real Prowler export shape: severity `High`/`4` etc., `prowler-aws-…`
finding uids, region, `cloud`, partition), *not* genuine scanner exports or proof of OCSF conformance. State and
plan files are hand-built, not produced by Terraform. Terraform roots intentionally omit security controls for
demonstration **only**: do not apply them to any AWS account. Some state and plan files embed obviously fake
secrets (`SYNTHETIC-SECRET…`, `nimbus-fake-secret-…`) so tests can assert they are never echoed.

Contracts: `docs/data-contract.md`; rules: `docs/rules.md`.

## `ocsf/` — findings

| File | Content | Expected (with the root noted) |
|---|---|---|
| `s3_public_access_fail.json` | one S3-PAB FAIL | `insecure`: PROPOSED, golden `nimbus_public_access.tf`, exit 0; `ambiguous`: REFUSED `AMBIGUOUS_RESOURCE`, exit 2; `secure`: NO_CHANGE `CONFIG_ALREADY_COMPLIANT`, exit 0 |
| `s3_public_access_pass.json` | `status_code=PASS` despite `status=New` | NO_CHANGE `NO_ELIGIBLE_FINDINGS`, exit 0 |
| `s3_public_access_suppressed.json` | `status_code=FAIL`, `status=Suppressed` | not eligible; no patch, exit 0 |
| `two_failures.json` | two identical S3-PAB FAIL findings | batch: both PROPOSED, sharing one patch (identical edits deduplicated) |
| `unsupported_check.json` | FAIL for a check outside the catalog | counted in `skipped_unsupported`; NO_CHANGE |
| `missing_status_code.json` | no `status_code` | input REFUSED `MISSING_RESULT` |
| `conflicting_check_ids.json` | `event_code` ≠ `analytic.uid` | input REFUSED `CHECK_ID_CONFLICT` |
| `wrong_class.json` | `class_uid` 2002 | input REFUSED `UNSUPPORTED_CLASS` |
| `s3_kms_fail.json`, `s3_versioning_fail.json`, `s3_tls_fail.json` | one FAIL each for S3-KMS, S3-VER, S3-TLS | rule tests |
| `rds_instance_fail.json` | RDS-DEL, RDS-BAK, RDS-ENC FAILs for one instance | rule tests |
| `cloudtrail_log_validation_fail.json`, `dynamodb_pitr_fail.json` | CT-VAL, DDB-PITR | rule tests |
| `iam_password_policy_fail.json` | the seven IAM password policy checks | merged into one IAM-PWD outcome |
| `ebs_default_encryption_fail.json` | EBS-DEF (region singleton) | rule tests |
| `kms_cmk_rotation_fail.json`, `ec2_imdsv2_fail.json`, `ebs_volume_encryption_fail.json` | KMS-ROT, EC2-IMDS, EBS-ENC | need `--state` (`STATE_REQUIRED` without it) |
| `v03_rds_fail.json`, `v03_data_fail.json`, `v03_edge_fail.json` | one synthetic FAIL per v0.3 check (RDS-PUB/MINOR/TAGS/CDEL + RDS-ENC cluster; DDB-DEL, CT-MULTI, CWL-RET; S3-OWN, SQS-SSE, ECR-SCAN/IMM, ELB-DEL/HDR) | rule tests (`tests/rules/test_rds_extras.py`, `test_dynamodb_cloudtrail_logs.py`, `test_edge_services.py`) |
| `real_v03.json` | **real** Prowler 5.51.0 OCSF output (44 events, account id replaced by `123456789012`) of a small AWS estate; two PASS events (`s3_bucket_acl_prohibited` for `plain`, `rds_instance_no_public_access`) were turned into FAIL and say so in `message`/`status_detail`; the event of an unrelated log group of the account was dropped | with `terraform/real_v03` + `state/real_v03.json`: PROPOSED `PARTIALLY_REFUSED`, 34 drop-in, 3 migration, 1 refused (`INLINE_BLOCK_DEVICE`: the instance root volume), exit 2 (`tests/real/test_real_scan_baseline.py`) |
| `v04_account_fail.json`, `v04_net_fail.json`, `v04_data_fail.json` | one synthetic FAIL per v0.4 check (EC2-IMDSD, EBS-SNAP, S3-ACCT, RDS-IAM; ELB-CZ/DRAIN/DESYNC, ELBV2-DESYNC, KIN-ENC; RS-PUB/UPG, EC-BAK/MINOR, DOC-BAK/DEL, NEP-BAK/DEL) | rule tests (`tests/rules/test_account_defaults.py`, `test_load_balancers.py`, `test_datastores.py`) |
| `real_v04.json` | **real** Prowler 5.51.0 OCSF output (10 events, run with `--scan-unused-services`; account id, VPC/subnet/security-group ids and generated resource identifiers replaced) of a second small AWS estate; every event is an unmodified real FAIL | with `terraform/real_v04` + `state/real_v04.json`: PROPOSED `REMEDIATIONS_PROPOSED`, 10 drop-in, exit 0 (`tests/real/test_real_scan_account_settings.py`) |
| `estate.json` | 29 findings over the estate: one or more FAILs for each of the 14 v0.2 rules (S3-PAB, S3-KMS, S3-VER, S3-TLS, RDS-DEL, RDS-BAK, RDS-ENC, CT-VAL, DDB-PITR, IAM-PWD, EBS-DEF, KMS-ROT, EC2-IMDS, EBS-ENC), plus PASS, suppressed, MANUAL, an unsupported check and an unmanaged bucket; later rules have their own fixtures | with `terraform/estate` + `state/estate.json`: PROPOSED `PARTIALLY_REFUSED`, 18 drop-in, 3 migration, 1 refused (`NO_MATCHING_RESOURCE`), 1 unsupported, exit 2 |
| `v06_ami_subnet_fail.json`, `v06_cognito_fail.json`, `v06_sns_codebuild_fail.json`, `v06_neptune_fail.json`, `v06_rdscluster_fail.json` | one synthetic FAIL per v0.6 check (AMI-BPA, SUB-PUB, EC2-IMDS alias; COG-DEL and the five COG-PWD checks; SNS-ENC, CB-S3ENC; NEP-TAG; RDS-CTAG) with the Prowler 5.51.0 resource naming read from its source | rule tests (`tests/rules/test_ami_subnet.py`, `test_cognito.py`, `test_sns_codebuild.py`, `test_cluster_tags.py`) |
| `real_v06.json` | **real** Prowler 5.51.0 OCSF output (27 events: 24 FAIL, 3 PASS; `--scan-unused-services`) of a third small AWS estate (`terraform/real_v06`: S3, SQS, log group, DynamoDB, KMS, ECR, SNS, Cognito, VPC subnet, CodeBuild, plus the account's AMI block setting set to `unblocked` for the run); account id, the default-VPC subnet/VPC ids and one unrelated log group name replaced. Six events are the account's default-VPC subnets, which Terraform does not manage | with `terraform/real_v06` + `state/real_v06.json`: PROPOSED `PARTIALLY_REFUSED`, 18 drop-in (12 `NONE`, 6 `CLIENT_IMPACT`), 6 refused (`NO_MATCHING_RESOURCE`), exit 2; golden `expected/real_v06/` from `nimbus fix` (`tests/real/test_real_scan_fast_path.py`) |
| `real_v06_rescan1.json`, `real_v06_rescan2.json` | **real** Prowler rescans of the same estate after applying the safe tier (`fix --max-disruption none`) and after applying the rest (a second `fix` on the first rescan) | `nimbus confirm`: the safe-tier report is PASS against `rescan1`; the second report is PASS against `rescan2`; the six default subnets stay FAIL, as they are not in the report |
| `v07_csv_header.txt` | the exact 44-column header line of Prowler 5.51.0's AWS findings CSV (`;` delimiter): the one committed input of `tests/core/test_inputs.py` | the test converts `real_v06.json` to Prowler CSV and ASFF in a temporary directory and checks that the CSV run equals the OCSF run (no CSV or ASFF fixture file is committed) |
| `v07_kms_fail.json` | one synthetic FAIL each for the parameterized KMS rules CWL-KMS, CT-KMS and DDB-KMS (severity Medium as in the Prowler check metadata; names and ARNs as Prowler reports them, account `123456789012`) | with `terraform/v07_kms`: `PARAMETER_REQUIRED` ×3 without `[parameters.kms_key_arn]`; with a key, three in-place proposals that converge after the patch (`tests/rules/test_rule_hardening.py`) |

## `terraform/` — roots (read only)

| Root | Content |
|---|---|
| `insecure/` | one literal-named S3 bucket without a public access block (golden case) |
| `ambiguous/` | two buckets with the same literal name (refuse) |
| `secure/` | bucket with an owned, fully enabled public access block (NO_CHANGE `CONFIG_ALREADY_COMPLIANT`, exit 0) |
| `estate/` | multi-file root (`s3.tf`, `rds.tf`, `data.tf`, `compute.tf`, `iam.tf`, `providers.tf`) and local module `modules/trail/` covering the 14 v0.2 rules |
| `modules_local/` | root calling `./modules/storage` once (patched in the module dir) and a registry module (never read) |
| `modules_shared/` | root calling `./modules/db` twice (shared directory → `SHARED_MODULE` migration guide) |
| `real_v03/` | the root that was applied in the real validation run (account id replaced): S3, DynamoDB, log group, SQS, ECR, CloudTrail, ALB, EC2, EBS, RDS |
| `real_v04/` | the root that was applied in the second real validation run (identifiers replaced): S3 account public access block + bucket, classic ELB, ALB, RDS instance, ElastiCache replication group; the IMDS defaults and EBS snapshot block are intentionally not declared |
| `real_v06/` | the root that was applied in the third real validation run: S3 bucket, SQS queue, log group, DynamoDB table, KMS key, ECR repository, SNS topic, Cognito user pool, VPC + public subnet + network interface, IAM role and CodeBuild project; the AMI block public access resource is intentionally not declared. `v06_*/` roots are synthetic inputs of the v0.6 rule tests |
| `v07_vars/` | synthetic root for `tests/core/test_tf_eval.py`: variables with defaults, locals, template names such as `"${var.env}-assets"`, a `terraform.tfvars` and an `*.auto.tfvars` override, a local module whose child name comes from a module input, and one unresolvable variable. The tests write any `nimbus.toml` and `--var-file` they need into temporary copies; tfvars values here are fake |
| `v07_kms/` | synthetic root for the parameterized KMS rules: a log group, a trail and a DynamoDB table with `server_side_encryption { enabled = false }`, none with a KMS key |

## `state/` — `terraform show -json` state (format 1.x)

| File | Resources |
|---|---|
| `estate.json` | the estate's managed resources (buckets, DB instance, Aurora cluster/member, table, KMS key, instance, volume + attachment, password policy, module trail) |
| `kms_key.json` | one `aws_kms_key` |
| `ec2_instance.json` | one `aws_instance` |
| `ebs_volume.json` | `aws_ebs_volume`, `aws_instance`, `aws_volume_attachment` |
| `real_v03.json` | identity-only (address, type, id, ARN) copy of the real `terraform show -json` state of that run |
| `real_v04.json` | identity-only (address, type, id, ARN) copy of the real `terraform show -json` state of the second run |
| `real_v06.json`, `real_v06_after_safe.json` | identity-only copies of the real state of the third run before and after applying the safe tier (the latter adds `aws_s3_bucket_versioning.nimbus_assets`) |

Only address, mode, type, index, id and ARN are ever read.

`nimbus.toml` files, tfvars files and the CSV/ASFF inputs used by the tests are created in temporary
directories by the tests themselves (they would otherwise look like cloud configuration); the four parameter
extensions are exercised on synthetic roots written by their tests, the three KMS rules also on the committed
`ocsf/v07_kms_fail.json` + `terraform/v07_kms/`. Offline only: none of it was run against a real
account.

## `plans/` — `terraform show -json <planfile>` output for `verify-plan`

Shaped from the HashiCorp JSON output format docs and `internal/command/jsonplan/plan.go`; each file carries a
`nimbus_fixture_note`.

| File | Changes | Verdict vs the golden S3-PAB report (`analyze` on `s3_public_access_fail.json` + `insecure`) |
|---|---|---|
| `create_only.json` | PAB `create` | PASS `DROP_IN_CONFIRMED` |
| `create_and_update.json` | PAB `create`, DB `update`, no-op, read | WARN `UNRELATED_CHANGES` (PASS against a report that also expects the DB update) |
| `unrelated_update.json` | adds an `update` Nimbus did not make | WARN `UNRELATED_CHANGES` |
| `replace_forced.json` | DB `["delete","create"]`, `replace_paths` `[["storage_encrypted"]]` | FAIL `DESTRUCTIVE_ACTION` |
| `forget.json` | `forget` of an EBS volume | FAIL `DESTRUCTIVE_ACTION` |
| `format_v2.json` | `format_version` 2.0 | REFUSED `UNSUPPORTED_PLAN_FORMAT` |

`real_estate_offline.json` is a **real** (not hand-shaped) plan: Terraform 1.15.9 with
`hashicorp/aws` 6.74.0, `plan -refresh=false` of the *patched* estate over a synthesized prior
state (fake ids and credentials; no AWS contact). 5 `create`, 8 `update`, 7 `no-op`, no
delete/replace/forget. Verified against `expected/estate/report.json`: FAIL
`EXPECTED_CHANGE_MISSING` for `aws_dynamodb_table.orders` only (excluded with `-target` because the
provider calls AWS to plan it).

`real_v03_plan.json` is the reduced **real** plan (before/after values, configuration and prior state removed) of
the Nimbus patch against the real account: 11 `create`, 9 `update`, no delete/replace/forget. Verified against
`expected/real_v03/report.json`: PASS `DROP_IN_CONFIRMED` (`tests/real/test_real_scan_baseline.py`).

`real_v04_plan.json` is the reduced **real** plan of the Nimbus patch against the second estate (same reduction):
2 `create`, 5 `update`, 1 `no-op`, no delete/replace/forget. Verified against `expected/real_v04/report.json`:
PASS `DROP_IN_CONFIRMED` (`tests/real/test_real_scan_account_settings.py`).

`real_v06_plan_safe.json` and `real_v06_plan_rest.json` are the reduced **real** plans of the two applies of the third run
(only addresses and actions kept): the safe tier is 1 `create` and 5 `update`, the rest 2 `create` and 4 `update`; no
delete/replace/forget. Each verifies PASS `DROP_IN_CONFIRMED` against the report of the `fix` run it belongs to
(`tests/real/test_real_scan_fast_path.py`).

## `expected/` — golden outputs

- `nimbus_public_access.tf`: exact generated HCL for `s3_public_access_fail.json` + `insecure`.
- `estate/`: golden artifacts of the estate run (`nimbus.patch`, generated `nimbus_*.tf`, `migrations/*.md`,
  `summary.md`, `report.json`), compared byte-for-byte by `tests/core/test_estate.py`.
- `real_v03/`: golden artifacts of the real-scan run, compared byte-for-byte by `tests/real/test_real_scan_baseline.py`.
- `real_v04/`: golden artifacts of the second real-scan run, compared byte-for-byte by `tests/real/test_real_scan_account_settings.py`.
- `real_v06/`: golden artifacts of `nimbus fix` on the third real scan (patch, tier patches, `pr.md`,
  `NEXT_STEPS.md`, generated files, `summary.md`, `report.json`), generated with `--output-dir out` and compared
  byte-for-byte by `tests/real/test_real_scan_fast_path.py`.

### Regenerating the goldens

Run from the repository root with the runtime install; exit code 2 is the documented result of runs that contain refusals.
Review every diff before committing: a golden changes only when the output contract or a fixture changes.

```bash
nimbus analyze --findings fixtures/ocsf/estate.json --terraform-dir fixtures/terraform/estate \
  --state fixtures/state/estate.json --output-dir .nimbus-gold || [ $? -eq 2 ]
rm -rf fixtures/expected/estate && cp -r .nimbus-gold fixtures/expected/estate && rm fixtures/expected/estate/.gitignore
for v in real_v03 real_v04; do   # goldens named after the scans
  nimbus analyze --findings fixtures/ocsf/$v.json --terraform-dir fixtures/terraform/$v \
    --state fixtures/state/$v.json --output-dir .nimbus-gold-$v || [ $? -eq 2 ]
  rm -rf fixtures/expected/$v && cp -r .nimbus-gold-$v fixtures/expected/$v && rm fixtures/expected/$v/.gitignore
done
nimbus fix --findings fixtures/ocsf/real_v06.json --terraform-dir fixtures/terraform/real_v06 \
  --state fixtures/state/real_v06.json --output-dir out --quiet || [ $? -eq 2 ]
rm -rf fixtures/expected/real_v06 && cp -r out fixtures/expected/real_v06 && rm fixtures/expected/real_v06/.gitignore
```

`expected/nimbus_public_access.tf` is the file `nimbus analyze --findings fixtures/ocsf/s3_public_access_fail.json
--terraform-dir fixtures/terraform/insecure --output-dir .nimbus-gold-pab` writes. CI (`core` job) diffs the estate and
`real_v06` goldens with `diff -r -x .gitignore`.
