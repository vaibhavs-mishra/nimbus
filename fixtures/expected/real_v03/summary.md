# Nimbus remediation proposal

Nothing was applied. Review each change, run `terraform plan`, and check it with
`nimbus verify-plan` before any apply.

Findings: 44 · eligible: 38 · drop-in: 34 · migration: 3 · no change: 0 · refused: 1 · unsupported: 0

| Check | Resource | Status | Impact | Terraform address | Disruption |
|---|---|---|---|---|---|
| `cloudtrail_log_file_validation_enabled` | cfxv3 | PROPOSED | IN_PLACE | `aws_cloudtrail.main` | NONE |
| `cloudtrail_multi_region_enabled` | 123456789012 | PROPOSED | IN_PLACE | `aws_cloudtrail.main` | NONE |
| `cloudwatch_log_group_retention_policy_specific_days_enabled` | /cfxv3/app | PROPOSED | IN_PLACE | `aws_cloudwatch_log_group.app` | NONE |
| `dynamodb_table_deletion_protection_enabled` | cfxv3-orders | PROPOSED | IN_PLACE | `aws_dynamodb_table.orders` | NONE |
| `dynamodb_tables_pitr_enabled` | cfxv3-orders | PROPOSED | IN_PLACE | `aws_dynamodb_table.orders` | NONE |
| `ec2_ebs_default_encryption` | 123456789012 | PROPOSED | ADDITIVE | `aws_ebs_encryption_by_default.nimbus` | NONE |
| `ec2_ebs_volume_encryption` | vol-0fb5364af0a3ff7d2 | REFUSED (INLINE_BLOCK_DEVICE) | - | - | - |
| `ec2_ebs_volume_encryption` | vol-0e2c399b5d40877c0 | PROPOSED | MIGRATION | `aws_ebs_volume.data` | MAINTENANCE_WINDOW |
| `ec2_instance_imdsv2_enabled` | i-0e071ecc65cf3343a | PROPOSED | IN_PLACE | `aws_instance.web` | CLIENT_IMPACT |
| `ecr_repositories_scan_images_on_push_enabled` | cfxv3-app | PROPOSED | IN_PLACE | `aws_ecr_repository.app` | NONE |
| `ecr_repositories_tag_immutability` | cfxv3-app | PROPOSED | IN_PLACE | `aws_ecr_repository.app` | CLIENT_IMPACT |
| `elbv2_alb_drop_invalid_header_fields_enabled` | cfxv3-alb | PROPOSED | IN_PLACE | `aws_lb.app` | CLIENT_IMPACT |
| `elbv2_deletion_protection` | cfxv3-alb | PROPOSED | IN_PLACE | `aws_lb.app` | NONE |
| `iam_password_policy_expires_passwords_within_90_days_or_less` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_lowercase` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_minimum_length_14` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_number` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_reuse_24` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_symbol` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `iam_password_policy_uppercase` | 123456789012 | PROPOSED | ADDITIVE | `aws_iam_account_password_policy.nimbus` | CLIENT_IMPACT |
| `rds_instance_backup_enabled` | cfxv3-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | MAINTENANCE_WINDOW |
| `rds_instance_copy_tags_to_snapshots` | cfxv3-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | NONE |
| `rds_instance_deletion_protection` | cfxv3-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | NONE |
| `rds_instance_minor_version_upgrade_enabled` | cfxv3-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | MAINTENANCE_WINDOW |
| `rds_instance_storage_encrypted` | cfxv3-app | PROPOSED | MIGRATION | `aws_db_instance.app` | CLIENT_IMPACT |
| `s3_bucket_acl_prohibited` | cfxv3-123456789012-data | PROPOSED | IN_PLACE | `aws_s3_bucket.data` | CLIENT_IMPACT |
| `s3_bucket_kms_encryption` | cfxv3-123456789012-data | PROPOSED | ADDITIVE | `aws_s3_bucket.data` | CLIENT_IMPACT |
| `s3_bucket_kms_encryption` | cfxv3-123456789012-plain | PROPOSED | ADDITIVE | `aws_s3_bucket.plain` | CLIENT_IMPACT |
| `s3_bucket_kms_encryption` | cfxv3-123456789012-trail | PROPOSED | ADDITIVE | `aws_s3_bucket.trail` | CLIENT_IMPACT |
| `s3_bucket_object_versioning` | cfxv3-123456789012-data | PROPOSED | ADDITIVE | `aws_s3_bucket.data` | NONE |
| `s3_bucket_object_versioning` | cfxv3-123456789012-plain | PROPOSED | ADDITIVE | `aws_s3_bucket.plain` | NONE |
| `s3_bucket_object_versioning` | cfxv3-123456789012-trail | PROPOSED | ADDITIVE | `aws_s3_bucket.trail` | NONE |
| `s3_bucket_secure_transport_policy` | cfxv3-123456789012-data | PROPOSED | ADDITIVE | `aws_s3_bucket.data` | CLIENT_IMPACT |
| `s3_bucket_secure_transport_policy` | cfxv3-123456789012-plain | PROPOSED | ADDITIVE | `aws_s3_bucket.plain` | CLIENT_IMPACT |
| `s3_bucket_secure_transport_policy` | cfxv3-123456789012-trail | PROPOSED | MIGRATION | `aws_s3_bucket.trail` | CLIENT_IMPACT |
| `sqs_queues_server_side_encryption_enabled` | https://sqs.us-east-1.amazonaws.com/123456789012/cfxv3-jobs | PROPOSED | IN_PLACE | `aws_sqs_queue.jobs` | CLIENT_IMPACT |
| `s3_bucket_acl_prohibited` | cfxv3-123456789012-plain | PROPOSED | ADDITIVE | `aws_s3_bucket.plain` | CLIENT_IMPACT |
| `rds_instance_no_public_access` | cfxv3-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | CLIENT_IMPACT |

## Notes

- **CT-MULTI**: A multi-Region trail records management events from every Region into the same S3 bucket, which increases log volume.
- **CT-MULTI**: Several FAIL findings (one per Region) produce the same edit; it appears once in the patch.
- **CT-VAL**: CloudTrail writes hourly signed digest files to the same S3 bucket under a separate prefix; bucket policies, lifecycle rules and consumers must tolerate them.
- **CT-VAL**: Validation is not retroactive: log files delivered before the change have no digest.
- **CWL-RET**: Retention is only lengthened, to the default threshold of 365 days; events that have already expired are not recovered.
- **CWL-RET**: Storage cost rises with the longer retention.
- **DDB-DEL**: DeleteTable, and therefore `terraform destroy`, is refused until the flag is set back to false.
- **DDB-PITR**: PITR is billed on the size of the table plus its local secondary indexes.
- **DDB-PITR**: Point-in-time recovery does not affect table performance or API latency.
- **EBS-DEF**: Destroying this resource later disables encryption by default for the region.
- **EBS-DEF**: Only new EBS volumes and snapshot copies are encrypted; existing volumes stay unencrypted (see EBS-ENC).
- **EBS-ENC**: Repointing an aws_volume_attachment replaces the attachment (association only).
- **EBS-ENC**: `encrypted` and `kms_key_id` force replacement of aws_ebs_volume; no drop-in patch exists.
- **EC2-IMDS**: Applied with ModifyInstanceMetadataOptions: no stop or reboot.
- **EC2-IMDS**: Software that still calls IMDSv1 (no session token) breaks; check the `MetadataNoToken` CloudWatch metric of the instance before applying.
- **ECR-IMM**: Re-pushing an existing tag (including `latest`) fails with ImageTagAlreadyExistsException; pipelines that retag break.
- **ECR-SCAN**: Prowler marks this check deprecated in favour of registry-level scanning.
- **ELB-DEL**: Deletion protection blocks `terraform destroy` and console deletion until it is set back to false.
- **ELB-HDR**: Requests with non-RFC-compliant header fields are dropped; backends relying on them break.
- **IAM-PWD**: If the account already has a password policy set outside Terraform, first add `import { to = aws_iam_account_password_policy.nimbus id = "iam-account-password-policy" }` (one argument per line) and keep any stricter current values in the generated resource.
- **IAM-PWD**: UpdateAccountPasswordPolicy replaces the whole account password policy; every field Terraform does not declare resets to its AWS default.
- **IAM-PWD**: With `max_password_age = 90`, IAM users whose console password is older than 90 days must choose a new one at their next sign-in.
- **RDS-BAK**: Changing backup_retention_period from 0 to a nonzero value causes downtime (Single-AZ and Multi-AZ).
- **RDS-BAK**: Consider a backup_window in a quiet period.
- **RDS-BAK**: Nimbus never sets apply_immediately, so the change waits for the next maintenance window; until then terraform plan may keep reporting the difference.
- **RDS-DEL**: Any later Terraform destroy or replacement of this database fails until deletion_protection is set back to false.
- **RDS-DEL**: The change takes effect immediately without downtime (AWS ignores apply_immediately for it).
- **RDS-ENC**: No drop-in fix exists: storage_encrypted and kms_key_id force a new database.
- **RDS-MINOR**: AWS may apply minor engine upgrades during the maintenance window, which can restart the instance.
- **RDS-PUB**: A Multi-AZ aws_rds_cluster is out of scope (the setting forces a new cluster).
- **RDS-PUB**: AWS applies the change immediately without downtime.
- **RDS-PUB**: Clients outside the VPC lose connectivity to this database.
- **RDS-PUB**: Prowler fails this check only when the public flag, an open security group and a public subnet all apply; false makes Prowler pass because it returns before checking them.
- **RDS-TAGS**: Only snapshots created after the change inherit the instance tags.
- **RDS-TAGS**: Prowler does not evaluate Aurora engines for this check; an Aurora cluster's copy_tags_to_snapshot is configured on the aws_rds_cluster.
- **S3-KMS**: A server access logging destination bucket must stay on SSE-S3 (AES256); do not apply this to a log bucket.
- **S3-KMS**: Default encryption applies to new objects only; existing objects keep their encryption until rewritten.
- **S3-KMS**: PutBucketEncryption replaces any default encryption configured outside Terraform; if one exists, import it first (import ID = bucket name).
- **S3-KMS**: Without `kms_master_key_id` S3 uses the AWS managed key `aws/s3`, which cannot be shared across accounts; cross-account readers need a customer managed key whose key policy grants them access.
- **S3-KMS**: Writers need `kms:GenerateDataKey` and readers `kms:Decrypt` on the key; review IAM and key policies first.
- **S3-KMS**: `bucket_key_enabled = true` reduces KMS request volume and cost.
- **S3-OWN**: Destroying `aws_s3_bucket_acl` is a no-op in AWS, so destroying it does not reset ACLs.
- **S3-OWN**: PutBucketOwnershipControls replaces ownership controls configured outside Terraform; if one exists, import it first (import ID = bucket name).
- **S3-OWN**: Re-enabling ACLs later restores the grants that were stored before the change.
- **S3-OWN**: Server access log delivery and other writers that rely on ACL grants fail under this setting; Nimbus does not check for them.
- **S3-OWN**: Under BucketOwnerEnforced, object ACL grants stop affecting access; access is decided by policies only.
- **S3-TLS**: Clients that call S3 over plain HTTP (`aws:SecureTransport = false`) get AccessDenied.
- **S3-TLS**: PutBucketPolicy replaces the whole bucket policy, including one set outside Terraform. If the bucket already has a policy, do not apply this file: import it (import ID = bucket name) and merge the statement.
- **S3-TLS**: `source_policy_documents` statements need unique `Sid`s; keep the existing statements unchanged.
- **S3-VER**: After versioning is first enabled, AWS recommends waiting about 15 minutes before writing objects.
- **S3-VER**: Enabling versioning is irreversible: the bucket can afterwards only be Suspended, never unversioned again.
- **S3-VER**: Noncurrent object versions add storage cost; add noncurrent-version expiration to lifecycle rules.
- **S3-VER**: PutBucketVersioning replaces the versioning state configured outside Terraform (including MFA delete); if one exists, import it first (import ID = bucket name).
- **SQS-SSE**: Anonymous SendMessage/ReceiveMessage requests are rejected once encryption is enabled.
- **SQS-SSE**: Messages sent before the change are not encrypted retroactively.
- **SQS-SSE**: `sqs_managed_sse_enabled` conflicts with `kms_master_key_id` (provider ConflictsWith); use a KMS key instead if you need your own key.

## Migration guides (no patch)

- `migrations/ebs-enc-aws_ebs_volume.data.md`
- `migrations/rds-enc-aws_db_instance.app.md`
- `migrations/s3-tls-aws_s3_bucket_policy.trail.md`

## Expected `terraform plan` actions

- `aws_cloudtrail.main`: update
- `aws_cloudwatch_log_group.app`: update
- `aws_db_instance.app`: update
- `aws_dynamodb_table.orders`: update
- `aws_ebs_encryption_by_default.nimbus`: create
- `aws_ecr_repository.app`: update
- `aws_iam_account_password_policy.nimbus`: create
- `aws_instance.web`: update
- `aws_lb.app`: update
- `aws_s3_bucket_ownership_controls.data`: update
- `aws_s3_bucket_ownership_controls.nimbus_plain`: create
- `aws_s3_bucket_policy.nimbus_data`: create
- `aws_s3_bucket_policy.nimbus_plain`: create
- `aws_s3_bucket_server_side_encryption_configuration.nimbus_data`: create
- `aws_s3_bucket_server_side_encryption_configuration.nimbus_plain`: create
- `aws_s3_bucket_server_side_encryption_configuration.nimbus_trail`: create
- `aws_s3_bucket_versioning.nimbus_data`: create
- `aws_s3_bucket_versioning.nimbus_plain`: create
- `aws_s3_bucket_versioning.nimbus_trail`: create
- `aws_sqs_queue.jobs`: update
