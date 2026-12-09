# Nimbus remediation proposal

Nothing was applied. Review each change, run `terraform plan`, and check it with
`nimbus verify-plan` before any apply.

Findings: 29 · eligible: 22 · drop-in: 18 · migration: 3 · no change: 0 · refused: 1 · unsupported: 1

| Check | Resource | Status | Impact | Terraform address | Disruption |
|---|---|---|---|---|---|
| `s3_bucket_level_public_access_block` | nimbus-estate-assets | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | CLIENT_IMPACT |
| `s3_bucket_kms_encryption` | nimbus-estate-assets | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | CLIENT_IMPACT |
| `s3_bucket_kms_encryption` | nimbus-estate-reports | PROPOSED | IN_PLACE | `aws_s3_bucket.reports` | CLIENT_IMPACT |
| `s3_bucket_object_versioning` | nimbus-estate-assets | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | NONE |
| `s3_bucket_object_versioning` | nimbus-estate-reports | PROPOSED | IN_PLACE | `aws_s3_bucket.reports` | NONE |
| `s3_bucket_secure_transport_policy` | nimbus-estate-assets | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | CLIENT_IMPACT |
| `s3_bucket_secure_transport_policy` | nimbus-estate-reports | PROPOSED | MIGRATION | `aws_s3_bucket.reports` | CLIENT_IMPACT |
| `rds_instance_deletion_protection` | nimbus-estate-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | NONE |
| `rds_instance_backup_enabled` | nimbus-estate-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | MAINTENANCE_WINDOW |
| `rds_instance_storage_encrypted` | nimbus-estate-app | PROPOSED | MIGRATION | `aws_db_instance.app` | CLIENT_IMPACT |
| `rds_instance_deletion_protection` | nimbus-estate-analytics-1 | PROPOSED | IN_PLACE | `aws_rds_cluster.analytics` | NONE |
| `cloudtrail_log_file_validation_enabled` | nimbus-estate-trail | PROPOSED | IN_PLACE | `module.trail.aws_cloudtrail.this` | NONE |
| `dynamodb_tables_pitr_enabled` | nimbus-estate-orders | PROPOSED | IN_PLACE | `aws_dynamodb_table.orders` | NONE |
| `iam_password_policy_minimum_length_14` | 123456789012 | PROPOSED | IN_PLACE | `aws_iam_account_password_policy.main` | CLIENT_IMPACT |
| `iam_password_policy_symbol` | 123456789012 | PROPOSED | IN_PLACE | `aws_iam_account_password_policy.main` | CLIENT_IMPACT |
| `iam_password_policy_reuse_24` | 123456789012 | PROPOSED | IN_PLACE | `aws_iam_account_password_policy.main` | CLIENT_IMPACT |
| `iam_password_policy_expires_passwords_within_90_days_or_less` | 123456789012 | PROPOSED | IN_PLACE | `aws_iam_account_password_policy.main` | CLIENT_IMPACT |
| `ec2_ebs_default_encryption` | 123456789012 | PROPOSED | ADDITIVE | `aws_ebs_encryption_by_default.nimbus` | NONE |
| `kms_cmk_rotation_enabled` | 1234abcd-12ab-34cd-56ef-1234567890ab | PROPOSED | IN_PLACE | `aws_kms_key.data` | NONE |
| `ec2_instance_imdsv2_enabled` | i-0abc1234def567890 | PROPOSED | IN_PLACE | `aws_instance.web` | CLIENT_IMPACT |
| `ec2_ebs_volume_encryption` | vol-0abc1234def567890 | PROPOSED | MIGRATION | `aws_ebs_volume.data` | MAINTENANCE_WINDOW |
| `s3_bucket_level_public_access_block` | nimbus-estate-clickops | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |

## Notes

- **CT-VAL**: CloudTrail writes hourly signed digest files to the same S3 bucket under a separate prefix; bucket policies, lifecycle rules and consumers must tolerate them.
- **CT-VAL**: Validation is not retroactive: log files delivered before the change have no digest.
- **DDB-PITR**: PITR is billed on the size of the table plus its local secondary indexes.
- **DDB-PITR**: Point-in-time recovery does not affect table performance or API latency.
- **EBS-DEF**: Destroying this resource later disables encryption by default for the region.
- **EBS-DEF**: Only new EBS volumes and snapshot copies are encrypted; existing volumes stay unencrypted (see EBS-ENC).
- **EBS-ENC**: Repointing an aws_volume_attachment replaces the attachment (association only).
- **EBS-ENC**: `encrypted` and `kms_key_id` force replacement of aws_ebs_volume; no drop-in patch exists.
- **EC2-IMDS**: Applied with ModifyInstanceMetadataOptions: no stop or reboot.
- **EC2-IMDS**: Software that still calls IMDSv1 (no session token) breaks; check the `MetadataNoToken` CloudWatch metric of the instance before applying.
- **IAM-PWD**: UpdateAccountPasswordPolicy replaces the whole account password policy; every field Terraform does not declare resets to its AWS default.
- **IAM-PWD**: With `max_password_age = 90`, IAM users whose console password is older than 90 days must choose a new one at their next sign-in.
- **KMS-ROT**: Cost: the first and the second rotation each add the monthly key storage price again (USD 1 per month at the AWS KMS list price); later rotations are not billed.
- **KMS-ROT**: Existing data is not re-encrypted; only new encryption operations use the new material.
- **KMS-ROT**: Previous key material is retained, so existing ciphertext still decrypts.
- **KMS-ROT**: Rotation happens every 365 days unless `rotation_period_in_days` (90-2560) is set.
- **RDS-BAK**: Changing backup_retention_period from 0 to a nonzero value causes downtime (Single-AZ and Multi-AZ).
- **RDS-BAK**: Consider a backup_window in a quiet period.
- **RDS-BAK**: Nimbus never sets apply_immediately, so the change waits for the next maintenance window; until then terraform plan may keep reporting the difference.
- **RDS-DEL**: Any later Terraform destroy or replacement of this database fails until deletion_protection is set back to false.
- **RDS-DEL**: Aurora member aws_rds_cluster_instance.analytics_1 resolves to aws_rds_cluster.analytics; the setting is managed on the cluster.
- **RDS-DEL**: The change takes effect immediately without downtime (AWS ignores apply_immediately for it).
- **RDS-ENC**: No drop-in fix exists: storage_encrypted and kms_key_id force a new database.
- **S3-KMS**: A server access logging destination bucket must stay on SSE-S3 (AES256); do not apply this to a log bucket.
- **S3-KMS**: Default encryption applies to new objects only; existing objects keep their encryption until rewritten.
- **S3-KMS**: PutBucketEncryption replaces any default encryption configured outside Terraform; if one exists, import it first (import ID = bucket name).
- **S3-KMS**: Without `kms_master_key_id` S3 uses the AWS managed key `aws/s3`, which cannot be shared across accounts; cross-account readers need a customer managed key whose key policy grants them access.
- **S3-KMS**: Writers need `kms:GenerateDataKey` and readers `kms:Decrypt` on the key; review IAM and key policies first.
- **S3-KMS**: `bucket_key_enabled = true` reduces KMS request volume and cost.
- **S3-PAB**: Public bucket policies and ACLs stop granting access immediately; check intentionally public content.
- **S3-PAB**: PutPublicAccessBlock replaces any bucket-level block configured outside Terraform.
- **S3-TLS**: Clients that call S3 over plain HTTP (`aws:SecureTransport = false`) get AccessDenied.
- **S3-TLS**: PutBucketPolicy replaces the whole bucket policy, including one set outside Terraform. If the bucket already has a policy, do not apply this file: import it (import ID = bucket name) and merge the statement.
- **S3-TLS**: `source_policy_documents` statements need unique `Sid`s; keep the existing statements unchanged.
- **S3-VER**: After versioning is first enabled, AWS recommends waiting about 15 minutes before writing objects.
- **S3-VER**: Enabling versioning is irreversible: the bucket can afterwards only be Suspended, never unversioned again.
- **S3-VER**: Noncurrent object versions add storage cost; add noncurrent-version expiration to lifecycle rules.
- **S3-VER**: PutBucketVersioning replaces the versioning state configured outside Terraform (including MFA delete); if one exists, import it first (import ID = bucket name).

## Migration guides (no patch)

- `migrations/ebs-enc-aws_ebs_volume.data.md`
- `migrations/rds-enc-aws_db_instance.app.md`
- `migrations/s3-tls-aws_s3_bucket_policy.reports.md`

## Expected `terraform plan` actions

- `aws_db_instance.app`: update
- `aws_dynamodb_table.orders`: update
- `aws_ebs_encryption_by_default.nimbus`: create
- `aws_iam_account_password_policy.main`: update
- `aws_instance.web`: update
- `aws_kms_key.data`: update
- `aws_rds_cluster.analytics`: update
- `aws_s3_bucket_policy.nimbus_assets`: create
- `aws_s3_bucket_public_access_block.nimbus_assets`: create
- `aws_s3_bucket_server_side_encryption_configuration.nimbus_assets`: create
- `aws_s3_bucket_server_side_encryption_configuration.reports`: update
- `aws_s3_bucket_versioning.nimbus_assets`: create
- `aws_s3_bucket_versioning.reports`: update
- `module.trail.aws_cloudtrail.this`: update
