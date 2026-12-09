# Nimbus: 18 drop-in Terraform fixes

Terraform fixes for Prowler findings, generated offline by Nimbus.
**Nothing has been applied to AWS**; this is a proposal for human review.

## Risk and rollout

| Disruption | Fixes | First in patch | Expected effect |
|---|---|---|---|
| NONE | 12 | `tiers/safe.patch` | no runtime effect expected |
| CLIENT_IMPACT | 6 | `tiers/all.patch` | clients or users may notice (denied requests, key access, IMDSv1 breakage, resets) |

## Test plan

- [ ] `git apply --check` the patch, then apply it
- [ ] `terraform plan`: only `create` of new resources or in-place `update`
- [ ] `nimbus verify-plan --report out/report.json --plan out/plan.json` is PASS
- [ ] apply with your normal workflow, then rescan with Prowler
- [ ] `nimbus confirm --report out/report.json --rescan path/to/rescan.json`

## Details

Nothing was applied. Review each change, run `terraform plan`, and check it with
`nimbus verify-plan` before any apply.

Findings: 27 · eligible: 24 · drop-in: 18 · migration: 0 · no change: 0 · refused: 6 · unsupported: 0

| Check | Resource | Status | Impact | Terraform address | Disruption |
|---|---|---|---|---|---|
| `codebuild_project_s3_logs_encrypted` | cfxv6-build | PROPOSED | IN_PLACE | `aws_codebuild_project.build` | NONE |
| `cognito_user_pool_deletion_protection_enabled` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `cognito_user_pool_password_policy_lowercase` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `cognito_user_pool_password_policy_minimum_length_14` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `cognito_user_pool_password_policy_number` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `cognito_user_pool_password_policy_symbol` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `cognito_user_pool_password_policy_uppercase` | us-east-1_9xDvcCpTm | PROPOSED | IN_PLACE | `aws_cognito_user_pool.users` | NONE |
| `dynamodb_table_deletion_protection_enabled` | cfxv6-orders | PROPOSED | IN_PLACE | `aws_dynamodb_table.orders` | NONE |
| `dynamodb_tables_pitr_enabled` | cfxv6-orders | PROPOSED | IN_PLACE | `aws_dynamodb_table.orders` | NONE |
| `ec2_ami_account_block_public_access` | 123456789012 | PROPOSED | ADDITIVE | `aws_ec2_image_block_public_access.nimbus` | CLIENT_IMPACT |
| `ecr_repositories_scan_images_on_push_enabled` | cfxv6-app | PROPOSED | IN_PLACE | `aws_ecr_repository.app` | NONE |
| `ecr_repositories_tag_immutability` | cfxv6-app | PROPOSED | IN_PLACE | `aws_ecr_repository.app` | CLIENT_IMPACT |
| `kms_cmk_rotation_enabled` | d5750f0a-ae17-4f61-a943-e093edc0e065 | PROPOSED | IN_PLACE | `aws_kms_key.data` | NONE |
| `s3_bucket_object_versioning` | cfxv6-assets-7k2q9 | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | NONE |
| `s3_bucket_secure_transport_policy` | cfxv6-assets-7k2q9 | PROPOSED | ADDITIVE | `aws_s3_bucket.assets` | CLIENT_IMPACT |
| `sns_topics_kms_encryption_at_rest_enabled` | cfxv6-alerts | PROPOSED | IN_PLACE | `aws_sns_topic.alerts` | CLIENT_IMPACT |
| `sqs_queues_server_side_encryption_enabled` | https://sqs.us-east-1.amazonaws.com/123456789012/cfxv6-jobs | PROPOSED | IN_PLACE | `aws_sqs_queue.jobs` | CLIENT_IMPACT |
| `vpc_subnet_no_public_ip_by_default` | subnet-0a8b43c9362da836d | PROPOSED | IN_PLACE | `aws_subnet.public` | CLIENT_IMPACT |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa4 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa3 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa1 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa2 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa6 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |
| `vpc_subnet_no_public_ip_by_default` | subnet-0aaaaaaaaaaaaaaa5 | REFUSED (NO_MATCHING_RESOURCE) | - | - | - |

### Notes

- **AMI-BPA**: AWS can take up to 10 minutes to apply the setting.
- **AMI-BPA**: Destroying this resource does not unblock sharing: the provider's delete is a no-op.
- **AMI-BPA**: Only new public sharing of AMIs is blocked; AMIs that are already public stay public.
- **AMI-BPA**: Pipelines that publish AMIs publicly fail afterwards.
- **CB-S3ENC**: Without `encryption_key` the logs are encrypted with the AWS-managed S3 key; no key access is needed.
- **COG-DEL**: While ACTIVE, a later `terraform destroy` or a replacement of this user pool fails until `deletion_protection` is set back to INACTIVE and applied.
- **COG-PWD**: The policy applies only when a password is set or changed later; existing passwords stay valid.
- **DDB-DEL**: DeleteTable, and therefore `terraform destroy`, is refused until the flag is set back to false.
- **DDB-PITR**: PITR is billed on the size of the table plus its local secondary indexes.
- **DDB-PITR**: Point-in-time recovery does not affect table performance or API latency.
- **ECR-IMM**: Re-pushing an existing tag (including `latest`) fails with ImageTagAlreadyExistsException; pipelines that retag break.
- **ECR-SCAN**: Prowler marks this check deprecated in favour of registry-level scanning.
- **KMS-ROT**: Cost: the first and the second rotation each add the monthly key storage price again (USD 1 per month at the AWS KMS list price); later rotations are not billed.
- **KMS-ROT**: Existing data is not re-encrypted; only new encryption operations use the new material.
- **KMS-ROT**: Previous key material is retained, so existing ciphertext still decrypts.
- **KMS-ROT**: Rotation happens every 365 days unless `rotation_period_in_days` (90-2560) is set.
- **S3-TLS**: Clients that call S3 over plain HTTP (`aws:SecureTransport = false`) get AccessDenied.
- **S3-TLS**: PutBucketPolicy replaces the whole bucket policy, including one set outside Terraform. If the bucket already has a policy, do not apply this file: import it (import ID = bucket name) and merge the statement.
- **S3-VER**: After versioning is first enabled, AWS recommends waiting about 15 minutes before writing objects.
- **S3-VER**: Enabling versioning is irreversible: the bucket can afterwards only be Suspended, never unversioned again.
- **S3-VER**: Noncurrent object versions add storage cost; add noncurrent-version expiration to lifecycle rules.
- **S3-VER**: PutBucketVersioning replaces the versioning state configured outside Terraform (including MFA delete); if one exists, import it first (import ID = bucket name).
- **SNS-ENC**: AWS service publishers (CloudWatch alarms, EventBridge, S3 event notifications, RDS, ...) cannot publish to a topic encrypted with the AWS-managed key alias/aws/sns, because its key policy cannot be edited; such alerts can stop silently. Use a customer-managed key for those topics.
- **SNS-ENC**: Messages published before the change are not re-encrypted.
- **SNS-ENC**: Publishers need kms:GenerateDataKey* and kms:Decrypt on the key; subscribers need no change.
- **SQS-SSE**: Anonymous SendMessage/ReceiveMessage requests are rejected once encryption is enabled.
- **SQS-SSE**: Messages sent before the change are not encrypted retroactively.
- **SQS-SSE**: `sqs_managed_sse_enabled` conflicts with `kms_master_key_id` (provider ConflictsWith); use a KMS key instead if you need your own key.
- **SUB-PUB**: A subnet that assigns public IPs is usually an intentional public subnet; confirm it is a mistake.
- **SUB-PUB**: Instances launched afterwards (Auto Scaling replacements, new instances) get no public IPv4 address unless the launch sets `associate_public_ip_address = true`; workloads relying on that lose internet reachability.
- **SUB-PUB**: Running instances keep their addresses.

### Expected `terraform plan` actions

- `aws_codebuild_project.build`: update
- `aws_cognito_user_pool.users`: update
- `aws_dynamodb_table.orders`: update
- `aws_ec2_image_block_public_access.nimbus`: create
- `aws_ecr_repository.app`: update
- `aws_kms_key.data`: update
- `aws_s3_bucket_policy.nimbus_assets`: create
- `aws_s3_bucket_versioning.nimbus_assets`: create
- `aws_sns_topic.alerts`: update
- `aws_sqs_queue.jobs`: update
- `aws_subnet.public`: update
