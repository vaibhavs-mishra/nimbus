# Nimbus

Security findings, forecast into fixes.

[![CI](https://github.com/vaibhavs-mishra/nimbus/actions/workflows/ci.yml/badge.svg)](https://github.com/vaibhavs-mishra/nimbus/actions/workflows/ci.yml)

Nimbus turns supported Prowler findings and your Terraform source into reviewable changes for AWS: a patch when the
fix adds a sibling resource or updates an address in place, or a migration guide when the change needs more than a
patch. It refuses when it cannot identify a unique target or a supported edit, and it never applies anything.
It supports 55 rules and 67 Prowler checks.

## Install

```bash
pipx install nimbus-iac
```

Requires Python 3.11+ on Linux or macOS; Windows through WSL. The terminal UI (`nimbus-tui`) is a separate binary:
download `nimbus-tui-v<version>-<target>.tar.gz` and `SHA256SUMS` from
[GitHub Releases](https://github.com/vaibhavs-mishra/nimbus/releases).

## Quick start

From a checkout of this repository, run the synthetic sample (no AWS credentials or Terraform needed):

```bash
nimbus fix --findings fixtures/ocsf/s3_public_access_fail.json --terraform-dir fixtures/terraform/insecure --output-dir review
```

Open `review/nimbus.patch` and `review/report.json`. The patch proposes adding
`aws_s3_bucket_public_access_block.nimbus_demo`; the Terraform input is unchanged. Nimbus writes separate output;
it never applies a patch, contacts AWS or runs the printed delivery recipes. Add `--html` for a `report.html`.

## How it works

- **Drop-in:** the change only adds a sibling resource or updates an existing address in place, so the proposed
  patch cannot replace or destroy anything.
- **Migration:** the change would replace or recreate a resource (for example, encrypting an existing RDS
  database), so Nimbus writes an ordered migration guide instead of a patch.
- **Refusal:** Nimbus cannot establish the target or a supported edit, so it reports why (a reason code) and
  proposes nothing.

## Safety guarantees

- Analysis reads only the files you give it. It never calls AWS, runs Terraform or executes anything from input text.
- Nimbus never applies a patch and never edits your Terraform source; it writes a separate output directory.
- Every proposal is `PROPOSED`, never `FIXED`; `verify-plan` and `confirm` compare files you supply and do not query AWS.
- Inputs are untrusted: paths are confined to the workspace, links are refused, and secrets in state or plan files are never read or echoed.
- `report.html` is one static file with a strict content security policy; it needs no server and no network.

See the [security model](docs/security-model.md) for the full list and its limits.

## Interfaces

- **CLI:** `nimbus fix`, `analyze`, `verify-plan`, `confirm`, `report`, `rules`. Exit codes: `fix` and `analyze`
  return `0` (proposals or no change), `2` (a refusal, including a partial one) or `3` (internal error);
  `verify-plan` and `confirm` return `0` for PASS or WARN, `2` for FAIL or a refused input and `3` for an internal error.
- **TUI:** `nimbus-tui` browses a finished output directory. It renders only and applies nothing.
- **`report.html`:** `--html` (or `nimbus report`) writes one self-contained file to open from disk.
- **GitHub Action:** `uses: vaibhavs-mishra/nimbus@v1.0.0`. The analysis does not call AWS; installing
  dependencies and optionally uploading artifacts use the network.

Output directory files: `report.json` (schema 1.0.0, written for every outcome), `nimbus.patch` and `tiers/*.patch`,
`nimbus_*.tf` and `migrations/*.md`, `summary.md`, `pr.md`, `NEXT_STEPS.md`. Use a fresh output directory if existing
artifacts differ.

## Rule catalog

<!-- rules:start -->
| Rule | Title | Prowler check(s) | Match | Impact | Disruption | Parameter |
|---|---|---|---|---|---|---|
| AMI-BPA | AMI public sharing blocked | `ec2_ami_account_block_public_access` | SINGLETON | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| CB-S3ENC | CodeBuild S3 log encryption | `codebuild_project_s3_logs_encrypted` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE, CLIENT_IMPACT | — |
| COG-DEL | Cognito user pool deletion protection | `cognito_user_pool_deletion_protection_enabled` | state only | IN_PLACE | NONE | — |
| COG-PWD | Cognito user pool password policy | `cognito_user_pool_password_policy_lowercase`, `cognito_user_pool_password_policy_minimum_length_14`, `cognito_user_pool_password_policy_number`, `cognito_user_pool_password_policy_symbol`, `cognito_user_pool_password_policy_uppercase` | state only | IN_PLACE | NONE | — |
| CT-KMS | CloudTrail log encryption with a KMS key | `cloudtrail_kms_encryption_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | `kms_key_arn` (required) |
| CT-MULTI | CloudTrail multi-Region trail | `cloudtrail_multi_region_enabled` | SINGLETON | IN_PLACE | NONE | — |
| CT-VAL | CloudTrail log file validation | `cloudtrail_log_file_validation_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| CWL-KMS | CloudWatch log group KMS encryption | `cloudwatch_log_group_kms_encryption_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | `kms_key_arn` (required) |
| CWL-RET | CloudWatch log group retention | `cloudwatch_log_group_retention_policy_specific_days_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | `log_retention_days` |
| DDB-DEL | DynamoDB deletion protection | `dynamodb_table_deletion_protection_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| DDB-KMS | DynamoDB table encrypted with a customer-managed KMS key | `dynamodb_tables_kms_cmk_encryption_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | `kms_key_arn` (required) |
| DDB-PITR | DynamoDB point-in-time recovery | `dynamodb_tables_pitr_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| DOC-BAK | DocumentDB cluster backup retention | `documentdb_cluster_backup_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| DOC-DEL | DocumentDB cluster deletion protection | `documentdb_cluster_deletion_protection` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| EBS-DEF | EBS encryption by default | `ec2_ebs_default_encryption` | SINGLETON | ADDITIVE, IN_PLACE | NONE | — |
| EBS-ENC | EBS volume encryption (migration) | `ec2_ebs_volume_encryption` | state only | MIGRATION | MAINTENANCE_WINDOW | — |
| EBS-SNAP | EBS snapshot public sharing blocked | `ec2_ebs_snapshot_account_block_public_access` | SINGLETON | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| EC-BAK | ElastiCache snapshot retention | `elasticache_redis_cluster_backup_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| EC-MINOR | ElastiCache automatic minor version upgrades | `elasticache_redis_cluster_auto_minor_version_upgrades` | LITERAL_NAME, STATE_ID | IN_PLACE | MAINTENANCE_WINDOW | — |
| EC2-IMDS | EC2 instance requires IMDSv2 | `ec2_confidential_workload_host_imdsv2_not_enforced`, `ec2_instance_imdsv2_enabled` | state only | IN_PLACE | CLIENT_IMPACT | — |
| EC2-IMDSD | EC2 account default requires IMDSv2 | `ec2_instance_account_imdsv2_enabled` | SINGLETON | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| ECR-IMM | ECR image tag immutability | `ecr_repositories_tag_immutability` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | — |
| ECR-SCAN | ECR image scan on push | `ecr_repositories_scan_images_on_push_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| ELB-CZ | Classic load balancer cross-zone load balancing | `elb_cross_zone_load_balancing_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| ELB-DEL | Load balancer deletion protection | `elbv2_deletion_protection` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| ELB-DESYNC | Classic load balancer desync mitigation mode | `elb_desync_mitigation_mode` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| ELB-DRAIN | Classic load balancer connection draining | `elb_connection_draining_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| ELB-HDR | ALB drops invalid header fields | `elbv2_alb_drop_invalid_header_fields_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | — |
| ELBV2-DESYNC | ALB desync mitigation mode | `elbv2_desync_mitigation_mode` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| IAM-PWD | IAM account password policy | `iam_password_policy_expires_passwords_within_90_days_or_less`, `iam_password_policy_lowercase`, `iam_password_policy_minimum_length_14`, `iam_password_policy_number`, `iam_password_policy_reuse_24`, `iam_password_policy_symbol`, `iam_password_policy_uppercase` | SINGLETON | ADDITIVE, IN_PLACE | NONE, CLIENT_IMPACT | — |
| KIN-ENC | Kinesis stream encrypted at rest | `kinesis_stream_encrypted_at_rest` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | `kms_key_arn` |
| KMS-ROT | KMS customer managed key rotation | `kms_cmk_rotation_enabled` | state only | IN_PLACE | NONE | — |
| NEP-BAK | Neptune cluster backup retention | `neptune_cluster_backup_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| NEP-DEL | Neptune cluster deletion protection | `neptune_cluster_deletion_protection` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| NEP-TAG | Neptune copy tags to snapshots | `neptune_cluster_copy_tags_to_snapshots` | state only | IN_PLACE | NONE | — |
| RDS-BAK | RDS automated backups | `rds_instance_backup_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | MAINTENANCE_WINDOW, CLIENT_IMPACT | — |
| RDS-CDEL | RDS cluster deletion protection | `rds_cluster_deletion_protection` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| RDS-CTAG | RDS cluster copy tags to snapshots | `rds_cluster_copy_tags_to_snapshots` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE, MAINTENANCE_WINDOW | — |
| RDS-DEL | RDS deletion protection | `rds_instance_deletion_protection` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| RDS-ENC | RDS storage encryption (migration guide) | `rds_cluster_storage_encrypted`, `rds_instance_storage_encrypted` | LITERAL_NAME, STATE_ID | MIGRATION | CLIENT_IMPACT | — |
| RDS-IAM | RDS IAM database authentication | `rds_instance_iam_authentication_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE, MAINTENANCE_WINDOW | — |
| RDS-MINOR | RDS automatic minor version upgrade | `rds_instance_minor_version_upgrade_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | MAINTENANCE_WINDOW | — |
| RDS-PUB | RDS no public access | `rds_instance_no_public_access` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | — |
| RDS-TAGS | RDS copy tags to snapshots | `rds_instance_copy_tags_to_snapshots` | LITERAL_NAME, STATE_ID | IN_PLACE | NONE | — |
| RS-PUB | Redshift cluster not publicly accessible | `redshift_cluster_public_access` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | — |
| RS-UPG | Redshift automatic version upgrades | `redshift_cluster_automatic_upgrades` | LITERAL_NAME, STATE_ID | IN_PLACE | MAINTENANCE_WINDOW | — |
| S3-ACCT | S3 account-level public access block | `s3_account_level_public_access_blocks` | SINGLETON | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| S3-KMS | S3 default encryption with SSE-KMS | `s3_bucket_kms_encryption` | LITERAL_NAME, STATE_ID | ADDITIVE, IN_PLACE, MIGRATION | CLIENT_IMPACT | `kms_key_arn` |
| S3-OWN | S3 bucket ACLs disabled (BucketOwnerEnforced) | `s3_bucket_acl_prohibited` | LITERAL_NAME, STATE_ID | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| S3-PAB | S3 bucket-level public access block | `s3_bucket_level_public_access_block` | LITERAL_NAME, STATE_ID | ADDITIVE, IN_PLACE | CLIENT_IMPACT | — |
| S3-TLS | S3 bucket policy denying insecure transport | `s3_bucket_secure_transport_policy` | LITERAL_NAME, STATE_ID | ADDITIVE, MIGRATION | CLIENT_IMPACT | — |
| S3-VER | S3 bucket versioning | `s3_bucket_object_versioning` | LITERAL_NAME, STATE_ID | ADDITIVE, IN_PLACE, MIGRATION | NONE | — |
| SNS-ENC | SNS topic encryption at rest | `sns_topics_kms_encryption_at_rest_enabled` | LITERAL_NAME, STATE_ID | IN_PLACE | CLIENT_IMPACT | `kms_key_arn` |
| SQS-SSE | SQS queue server-side encryption | `sqs_queues_server_side_encryption_enabled` | state only | IN_PLACE | CLIENT_IMPACT | — |
| SUB-PUB | Subnet does not auto-assign public IPs | `vpc_subnet_no_public_ip_by_default` | state only | IN_PLACE | CLIENT_IMPACT | — |
<!-- rules:end -->

Use the [filterable catalog](https://vaibhavs-mishra.github.io/nimbus/rules/) to look up a Prowler check ID.
A drop-in proposal is not a guarantee about other changes in your provider plan or the impact on your clients.

## Documentation

- [Documentation site](https://vaibhavs-mishra.github.io/nimbus/): [operator manual](https://vaibhavs-mishra.github.io/nimbus/docs/),
  [command reference](https://vaibhavs-mishra.github.io/nimbus/docs/commands/),
  [configuration](https://vaibhavs-mishra.github.io/nimbus/docs/configuration/) and
  [troubleshooting](https://vaibhavs-mishra.github.io/nimbus/docs/troubleshooting/)
- In this repository: [architecture](docs/architecture.md), [data contract](docs/data-contract.md),
  [rules](docs/rules.md), [testing](docs/testing.md), [security model](docs/security-model.md) and
  [decisions](docs/decisions.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md): `nimbus-iac@voidey.world` or GitHub private
vulnerability reporting. Do not open a public issue.

## License

Apache-2.0. See [LICENSE](LICENSE).
