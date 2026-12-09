# Nimbus remediation proposal

Nothing was applied. Review each change, run `terraform plan`, and check it with
`nimbus verify-plan` before any apply.

Findings: 10 · eligible: 10 · drop-in: 10 · migration: 0 · no change: 0 · refused: 0 · unsupported: 0

| Check | Resource | Status | Impact | Terraform address | Disruption |
|---|---|---|---|---|---|
| `ec2_ebs_snapshot_account_block_public_access` | 123456789012 | PROPOSED | ADDITIVE | `aws_ebs_snapshot_block_public_access.nimbus` | CLIENT_IMPACT |
| `ec2_instance_account_imdsv2_enabled` | 123456789012 | PROPOSED | ADDITIVE | `aws_ec2_instance_metadata_defaults.nimbus` | CLIENT_IMPACT |
| `elasticache_redis_cluster_auto_minor_version_upgrades` | cfxv4-rg | PROPOSED | IN_PLACE | `aws_elasticache_replication_group.rg` | MAINTENANCE_WINDOW |
| `elasticache_redis_cluster_backup_enabled` | cfxv4-rg | PROPOSED | IN_PLACE | `aws_elasticache_replication_group.rg` | NONE |
| `elb_connection_draining_enabled` | cfxv4-elb | PROPOSED | IN_PLACE | `aws_elb.classic` | NONE |
| `elb_cross_zone_load_balancing_enabled` | cfxv4-elb | PROPOSED | IN_PLACE | `aws_elb.classic` | NONE |
| `elb_desync_mitigation_mode` | cfxv4-elb | PROPOSED | IN_PLACE | `aws_elb.classic` | NONE |
| `elbv2_desync_mitigation_mode` | cfxv4-alb | PROPOSED | IN_PLACE | `aws_lb.app` | NONE |
| `rds_instance_iam_authentication_enabled` | cfxv4-app | PROPOSED | IN_PLACE | `aws_db_instance.app` | MAINTENANCE_WINDOW |
| `s3_account_level_public_access_blocks` | 123456789012 | PROPOSED | IN_PLACE | `aws_s3_account_public_access_block.main` | CLIENT_IMPACT |

## Notes

- **EBS-SNAP**: Destroying this resource later disables the block; Prowler fails block-new-sharing and unblocked, only block-all-sharing passes.
- **EBS-SNAP**: Public sharing of EBS snapshots stops working and existing public snapshots become private.
- **EC-BAK**: A standalone aws_elasticache_cluster is not reported by this check.
- **EC-BAK**: Snapshot storage beyond the free allowance is billed.
- **EC-MINOR**: AWS applies minor engine upgrades in the maintenance window.
- **EC2-IMDSD**: Clients that use IMDSv1 on newly launched instances stop working.
- **EC2-IMDSD**: Destroying this resource later resets the regional default to no-preference.
- **EC2-IMDSD**: Only instances launched afterwards use the new default; existing instances keep their setting (see EC2-IMDS).
- **ELB-CZ**: Traffic is distributed across the registered instances of all enabled Availability Zones.
- **ELB-DESYNC**: `defensive` is AWS's default; non-compliant requests are blocked per the mode.
- **ELB-DRAIN**: Deregistration waits up to `connection_draining_timeout` (default 300 s) for in-flight requests.
- **ELBV2-DESYNC**: Prowler fails this check only when the mode is not `defensive`/`strictest` and `drop_invalid_header_fields` is false; this fix does not touch `drop_invalid_header_fields`.
- **RDS-IAM**: IAM tokens are accepted in addition to passwords; existing password logins keep working.
- **RDS-IAM**: Nimbus never sets apply_immediately, so the change waits for the next maintenance window; until then terraform plan keeps reporting the difference and the live setting stays disabled.
- **S3-ACCT**: Account-wide: public ACLs are ignored and buckets with public policies become restricted for every bucket in the account.
- **S3-ACCT**: Destroying this resource later removes the account-level block.

## Expected `terraform plan` actions

- `aws_db_instance.app`: update
- `aws_ebs_snapshot_block_public_access.nimbus`: create
- `aws_ec2_instance_metadata_defaults.nimbus`: create
- `aws_elasticache_replication_group.rg`: update
- `aws_elb.classic`: update
- `aws_lb.app`: update
- `aws_s3_account_public_access_block.main`: update
