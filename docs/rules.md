# Rule catalog

This document specifies every rule in the Nimbus catalog: the Prowler checks it handles, how it matches a Terraform
resource, the edit it makes, its impact and disruption class, and when it refuses.
Nimbus maps each supported Prowler check to exactly one rule (`src/nimbus/rules/registry.py`; a check
claimed twice is an import-time error). `nimbus rules` prints the catalog as JSON, `nimbus rules --format markdown`
as the README table; both carry each rule's match basis, impacts, disruption levels and `nimbus.toml` parameter
(class attributes of the rule; `tests/test_catalog_docs.py` checks the §1 summary table against them). Every rule
returns only edit operations (`NewResource`, `SetAttribute`) or a `MigrationGuide`; the engine validates them against
`nimbus/impact.py`, patches sources in memory, proves the result by re-parsing and renders artifacts
(see [architecture](architecture.md)).

The catalog has 55 rules covering 67 Prowler checks. Checks that were considered
and left out on purpose are listed at the end (§ "Checks excluded on purpose", in three tables), the candidates for after 1.0 in § "Candidates after 1.0".

**Parameterized rules (D44).** D33 excluded every fix that needs a choice Nimbus cannot make. D44
admits such a rule when the choice is an explicit `nimbus.toml` parameter ([data-contract](data-contract.md) § 11), the fix stays one scalar
literal, and recurring cost or key-access effects are disclosed in the notes and classed `CLIENT_IMPACT`. A missing
parameter is the refusal `PARAMETER_REQUIRED` ("Set [parameters.kms_key_arn] `<rule id>` (or default) in
nimbus.toml"); Nimbus never supplies a default key. The key ARN is resolved per rule id first, then `default`.
The three new rules, and the parameter extensions of four existing ones, are **offline-validated only**: they were
not run against a real account.

**Recurring cost (D56 amends D33).** D33 means *no new billable resource*. A fix may add
usage-proportional storage or request cost (EC-BAK, DOC-BAK, NEP-BAK, DDB-PITR, S3-VER, CWL-RET, KMS-ROT, S3-KMS);
every such rule discloses that cost in its notes. **CWL-RET** reads the `log_retention_days` parameter but stays
`NONE` (D57): a longer retention changes no client-visible behaviour, so it is the stated exception to D44's
`CLIENT_IMPACT` class for parameterized rules.

## 0. Common contract

- **Gate:** only eligible findings reach a rule: `class_uid == 2004`, `status_code == "FAIL"`,
  `status != "Suppressed"`, check id in the catalog, exactly one entry in `resources`
  (otherwise that finding alone is refused `INVALID_OCSF_PROFILE`).
- **Drop-in invariant:** a proposal with a patch is `ADDITIVE` (plan: `create` of new sibling resources only) or
  `IN_PLACE` (plan: `update` of existing addresses only). Nothing Nimbus patches may produce `delete`,
  `forget` or a replace. Where no such fix exists the result is `PROPOSED` with `impact = MIGRATION`,
  `redeploy_required = true`, a guide `migrations/<rule>-<address>.md` and **no patch**.
- **Allowlist:** every `SetAttribute` path must be in `impact.IN_PLACE[resource_type]`; every `NewResource`
  type must be in `impact.CREATABLE`. Anything else is `INTERNAL_ERROR` (exit 3). ForceNew attributes
  (`impact.FORCE_NEW`) are never written.
- **Match basis:** `LITERAL_NAME` (exact literal attribute equals `resources[0].name`), `STATE_ID` (with
  `--state`: a managed state resource whose `values.id` or `values.arn` equals the finding's `uid` or `name`
  exactly; state is consulted first), or `SINGLETON` (per-account/per-region resource types). No fuzzy,
  prefix, substring or ARN-fragment matching.
- **Shared matching refusals** (`rules/base.py::match_resource`):

  | Code | When |
  |---|---|
  | `AMBIGUOUS_RESOURCE` | several declarations carry the literal name, or several state resources carry the id/ARN |
  | `UNSUPPORTED_TERRAFORM_STRUCTURE` | a resource of the type with a computed name, `count`/`for_each`, `provider` or (provider v6) its own `region` argument could also match (pass `--state`) |
  | `MULTI_INSTANCE_RESOURCE` | the state address is indexed |
  | `NO_MATCHING_RESOURCE` | no declaration matches; or the state address is not declared in the configuration |
  | `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | no local match while a remote / skipped local module call could own the resource (see [architecture](architecture.md) §5) |
  | `STATE_REQUIRED` | a state-only rule without `--state` |

- **Engine refusals for every edit** (`hcl_patch.py`, `engine.py`): `NON_LITERAL_ATTRIBUTE` (current value is
  an expression), `IGNORED_BY_LIFECYCLE` (`lifecycle.ignore_changes` covers the attribute, `all`, or an
  unreadable shape), `MULTI_INSTANCE_RESOURCE` (target uses `count`/`for_each`), `UNSUPPORTED_TERRAFORM_STRUCTURE`
  (dynamic/repeated/one-line block, attribute-vs-block clash, unsafe insertion layout), `ADDRESS_COLLISION` /
  `GENERATED_FILE_EXISTS` (generated address or `nimbus_*.tf` already present), `CONFLICTING_EDITS` (two
  results set different values for one path or generate different blocks for one address: all parties are
  refused). Drop-in edits in a module directory whose instance count is not exactly one (several calls, or a
  local call not followed for `count`/`for_each`/depth) become a MIGRATION guide with reason `SHARED_MODULE`; a
  rule's own MIGRATION targeting such a directory is refused `SHARED_MODULE_MIGRATION`. If every edit is already
  satisfied, the result is `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`.
- **Convergence:** after `git apply nimbus.patch`, re-running with the same findings turns every former
  drop-in result into `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (`tests/test_estate.py`).
- **Provider citations** point at `github.com/hashicorp/terraform-provider-aws` tag **v6.74.0**
  (`internal/service/…`, `blob/v6.74.0/…#Lnn` in `nimbus/impact.py`; every `IN_PLACE`, `FORCE_NEW` and `CREATABLE`
  entry carries one, checked by `tests/test_rule_v09.py`). Every cited attribute was compared with v5.100.0: the
  in-place paths are in place there too and the ForceNew attributes are ForceNew there too (or do not exist in v5);
  the one v5 difference in a default Nimbus relies on is `aws_redshift_cluster.publicly_accessible` (RS-PUB). Line
  numbers in the per-rule "Provider source" paragraphs below are those of v6.74.0. Provider behaviour may change;
  `nimbus verify-plan` on the user's own plan is the ground truth.
- **Support matrix.** Nimbus is checked against AWS provider v5.100.0 and v6.74.0; provider releases older than
  5.0 are not supported. Some generated types and Terraform blocks need more:

  | Generated resource, attribute or block | Needs | Rules |
  |---|---|---|
  | standalone S3 sub-resources (`aws_s3_bucket_public_access_block`, `_server_side_encryption_configuration`, `_versioning`, `_policy`, `_ownership_controls`) next to a bucket | AWS provider ≥ 4.0 (split S3 resources) | S3-PAB, S3-KMS, S3-VER, S3-TLS, S3-OWN |
  | `aws_ec2_image_block_public_access` | AWS provider ≥ 5.21.0 | AMI-BPA |
  | `aws_ec2_instance_metadata_defaults` | AWS provider ≥ 5.43.0 | EC2-IMDSD |
  | `aws_ebs_snapshot_block_public_access` | AWS provider ≥ 5.62.0 | EBS-SNAP |
  | `aws_kms_key.rotation_period_in_days` (named in the KMS-ROT note; Nimbus does not write it) | AWS provider ≥ 5.49.0 | KMS-ROT |
  | `aws_redshift_cluster.publicly_accessible` default `false` | AWS provider ≥ 6.0.0 (v5 default: `true`) | RS-PUB writes the value explicitly |
  | `import` blocks in migration guides | Terraform ≥ 1.5 | S3-KMS, S3-VER, S3-TLS guides; IAM-PWD note |
  | `removed { lifecycle { destroy = false } }` in migration guides | Terraform ≥ 1.7 | RDS-ENC, EBS-ENC guides |

- **Region-gated rules on provider v6 (D58).** Provider v6 accepts a per-resource `region` argument, so EBS-DEF,
  EC2-IMDSD, EBS-SNAP and AMI-BPA could emit `region = "<finding region>"` for a finding outside the provider's
  Region. Nimbus keeps refusing such findings `REGION_UNRESOLVED` (the generated block stays the same on v5 and v6);
  revisited after 1.0.
- **Real-scan evidence:** real Prowler 5.51.0 output from two small AWS validation estates was run through
  Nimbus: ten of the rules (those marked as observed below) were observed on real output (fixtures `real_v04*`; derived PASS→FAIL events are labelled as such). The
  per-rule `Prowler check` bullets record the observed `resources[0].name` / `uid` values (account ID replaced by
  `123456789012`, Region `us-east-1`); all of them equal the Terraform literal or state identifier, so no
  matching change was needed. The other seven new rules (KIN-ENC, RS-PUB, RS-UPG, DOC-BAK, DOC-DEL, NEP-BAK,
  NEP-DEL) were **not observed on a real account**: the validation account's plan rejected their services
  (Kinesis `SubscriptionRequiredException`, Redshift `OptInRequired`, DocumentDB and Neptune
  `FreeTierRestrictionError`: engine type not available with free plan accounts). Their `name` / `uid` are the
  documented mapping, not an observation; their behaviour is covered by synthetic fixtures only. The first
  account's plan also restricted RDS backup retention (a free-tier account rejects
  `backup_retention_period = 7` with `FreeTierRestrictionError`); the RDS-BAK proposal is unchanged, because
  that is a plan restriction of that account, not a provider issue.
- **Never shorten (CWL-RET, EC-BAK, DOC-BAK, NEP-BAK):** a rule that raises a retention only lengthens it. A
  declared literal that already meets the threshold (EC-BAK, DOC-BAK, NEP-BAK: a numeric literal `>= 7`, default
  of the Prowler `minimum_snapshot_retention_period` / `minimum_backup_retention_period` settings; Nimbus writes
  the constant 7 and does not read a custom Prowler config) is left alone and the result is `NO_CHANGE` /
  `CONFIG_ALREADY_COMPLIANT`, returned before any edit.
- **`DRIFT_DETECTED` for absent attributes whose provider default already passes** (ELB-CZ, ELB-DESYNC,
  ELBV2-DESYNC, RS-UPG, SUB-PUB, CB-S3ENC): when the attribute is not declared, Terraform would apply a value that
  satisfies the check, so a FAIL proves the live setting differs from Terraform. The rule refuses with
  `DRIFT_DETECTED` and no patch (`rules/base.py::refuse_drift`): "`<address>` does not declare `<attribute>`; the
  provider default (`<default>`) already satisfies the check, so the live setting differs from Terraform: apply
  the configuration or reconcile the drift." Defaults: `cross_zone_load_balancing` `true`,
  `desync_mitigation_mode` `defensive` (both load balancer kinds), `allow_version_upgrade` `true`,
  `map_public_ip_on_launch` `false`, `logs_config.s3_logs.encryption_disabled` `false`. Two more rules refuse
  `DRIFT_DETECTED` for a declared value: CWL-RET when no retention is declared (never expire: the live group has a
  shorter one, and Nimbus never shortens) and EBS-ENC when the volume already declares `encrypted = true`.
  RS-PUB does **not** use it since v0.9.0: `publicly_accessible` defaults to `false` only from provider v6.0.0 (`true`
  on v5), so an absent attribute proves nothing and the rule inserts `publicly_accessible = false`. EC-MINOR does
  not use it either: `auto_minor_version_upgrade` on `aws_elasticache_replication_group` is Optional and Computed
  without a provider default, so the rule inserts `auto_minor_version_upgrade = true`. Attributes whose provider
  default fails the check (ELB-DRAIN `connection_draining` default `false`, RDS-IAM, KIN-ENC, DOC-BAK/NEP-BAK
  default `1`) are inserted instead.
- **Account and region singletons** (EBS-DEF, EC2-IMDSD, EBS-SNAP, AMI-BPA, S3-ACCT, IAM-PWD, CT-MULTI): the
  resource types have one instance per account or Region (CT-MULTI: the account's one trail) and are matched as
  singletons, never by name (Prowler reports the account ID as `resources[0].name`). EBS-DEF, EC2-IMDSD, EBS-SNAP
  and AMI-BPA are per-Region and region-gated (`rules/base.py::region_gate`): Nimbus acts only when the root
  module's one default (un-aliased) `provider "aws"` declares a literal `region` equal to the finding's region, else
  `REGION_UNRESOLVED` (D58). S3-ACCT, IAM-PWD and CT-MULTI are account-level and have no region gate; findings from
  several Regions produce identical edits that the engine deduplicates. Shared refusals for all seven
  (`rules/base.py::account_singleton`): `AMBIGUOUS_RESOURCE` (an existing one in a module or with its own
  `provider`/`region`, which could target another account or Region, or more than one declared),
  `MULTI_INSTANCE_RESOURCE` (`count`/`for_each`) and, when none is declared locally and a module Nimbus did not read
  could declare one, `REMOTE_MODULE` (a remote module) or `MODULE_NOT_FOLLOWED` (a skipped local module).

## 1. Summary

| Rule | Prowler check(s) | Match | Fix | Impact | Disruption | `remote_overwrite` |
|---|---|---|---|---|---|---|
| S3-PAB | `s3_bucket_level_public_access_block` | bucket literal / state | new `aws_s3_bucket_public_access_block`; complete an owned block in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| S3-KMS | `s3_bucket_kms_encryption` | bucket literal / state | new `aws_s3_bucket_server_side_encryption_configuration`; AES256 → `aws:kms` in place (plus `kms_master_key_id` = the `kms_key_arn` parameter for `S3-KMS`/`default` when set); inline block → guide | ADDITIVE / IN_PLACE / MIGRATION | CLIENT_IMPACT | new resource only |
| S3-VER | `s3_bucket_object_versioning` | bucket literal / state | new `aws_s3_bucket_versioning`; Suspended/Disabled → Enabled in place; inline block → guide | ADDITIVE / IN_PLACE / MIGRATION | NONE | new resource only |
| S3-TLS | `s3_bucket_secure_transport_policy` | bucket literal / state | new `aws_s3_bucket_policy` if no policy manages the bucket; otherwise merge/import guide | ADDITIVE / MIGRATION | CLIENT_IMPACT | new resource only |
| RDS-DEL | `rds_instance_deletion_protection` | `identifier` literal / state; Aurora member → cluster | `deletion_protection = true` | IN_PLACE | NONE | no |
| RDS-BAK | `rds_instance_backup_enabled` | as RDS-DEL | `backup_retention_period = 7` | IN_PLACE | MAINTENANCE_WINDOW (CLIENT_IMPACT with `apply_immediately`) | no |
| RDS-ENC | `rds_instance_storage_encrypted`, `rds_cluster_storage_encrypted` | as RDS-DEL; cluster check: `aws_rds_cluster.cluster_identifier` literal / state | none: blue/green or snapshot-restore guide | MIGRATION | CLIENT_IMPACT | — |
| CT-VAL | `cloudtrail_log_file_validation_enabled` | trail `name` literal / state | `enable_log_file_validation = true` | IN_PLACE | NONE | no |
| DDB-PITR | `dynamodb_tables_pitr_enabled` | table `name` literal / state | `point_in_time_recovery { enabled = true }` | IN_PLACE | NONE | no |
| IAM-PWD | 7× `iam_password_policy_*` | account singleton | new policy with all compliant values, or in-place on failing attributes | ADDITIVE / IN_PLACE | NONE; CLIENT_IMPACT when `max_password_age` is written | new resource only |
| EBS-DEF | `ec2_ebs_default_encryption` | region singleton (literal default provider region) | new `aws_ebs_encryption_by_default`, or `enabled = true` in place | ADDITIVE / IN_PLACE | NONE | new resource only |
| KMS-ROT | `kms_cmk_rotation_enabled` | state only | `enable_key_rotation = true` | IN_PLACE | NONE | no |
| EC2-IMDS | `ec2_instance_imdsv2_enabled`, `ec2_confidential_workload_host_imdsv2_not_enforced` | state only | `metadata_options { http_tokens = "required" }` | IN_PLACE | CLIENT_IMPACT | no |
| EBS-ENC | `ec2_ebs_volume_encryption` | state only | none: snapshot → encrypted volume → swap guide | MIGRATION | MAINTENANCE_WINDOW | — |
| RDS-PUB | `rds_instance_no_public_access` | as RDS-DEL, but the matched instance or Aurora member is edited itself | `publicly_accessible = false` | IN_PLACE | CLIENT_IMPACT | no |
| RDS-MINOR | `rds_instance_minor_version_upgrade_enabled` | as RDS-PUB: `identifier` literal / state; the matched instance or Aurora member is edited itself | `auto_minor_version_upgrade = true` | IN_PLACE | MAINTENANCE_WINDOW | no |
| RDS-TAGS | `rds_instance_copy_tags_to_snapshots` | `aws_db_instance` `identifier` literal / state (Prowler never reports Aurora for it) | `copy_tags_to_snapshot = true` | IN_PLACE | NONE | no |
| RDS-CDEL | `rds_cluster_deletion_protection` | `aws_rds_cluster` `cluster_identifier` literal / state | `deletion_protection = true` | IN_PLACE | NONE | no |
| DDB-DEL | `dynamodb_table_deletion_protection_enabled` | table `name` literal / state | `deletion_protection_enabled = true` | IN_PLACE | NONE | no |
| CT-MULTI | `cloudtrail_multi_region_enabled` | account singleton `aws_cloudtrail` | `is_multi_region_trail = true` (plus `enable_logging = true` when declared `false`); `include_global_service_events = false` → refused | IN_PLACE | NONE | no |
| CWL-RET | `cloudwatch_log_group_retention_policy_specific_days_enabled` | log group `name` literal / state | `retention_in_days = 365`, or `log_retention_days` from `nimbus.toml` (lengthen only) | IN_PLACE | NONE | no |
| S3-OWN | `s3_bucket_acl_prohibited` | bucket literal / state | new `aws_s3_bucket_ownership_controls`; `object_ownership` → `BucketOwnerEnforced` in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| SQS-SSE | `sqs_queues_server_side_encryption_enabled` | state only (`--state`) | `sqs_managed_sse_enabled = true` | IN_PLACE | CLIENT_IMPACT | no |
| ECR-SCAN | `ecr_repositories_scan_images_on_push_enabled` | repository `name` literal / state | `image_scanning_configuration { scan_on_push = true }` | IN_PLACE | NONE | no |
| ECR-IMM | `ecr_repositories_tag_immutability` | repository `name` literal / state | `image_tag_mutability = "IMMUTABLE"` | IN_PLACE | CLIENT_IMPACT | no |
| ELB-DEL | `elbv2_deletion_protection` | `aws_lb` `name` literal / state | `enable_deletion_protection = true` | IN_PLACE | NONE | no |
| ELB-HDR | `elbv2_alb_drop_invalid_header_fields_enabled` | `aws_lb` `name` literal / state (Application type only) | `drop_invalid_header_fields = true` | IN_PLACE | CLIENT_IMPACT | no |
| EC2-IMDSD | `ec2_instance_account_imdsv2_enabled` | region singleton (literal default provider region) | new `aws_ec2_instance_metadata_defaults`, or `http_tokens = "required"` in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| EBS-SNAP | `ec2_ebs_snapshot_account_block_public_access` | region singleton (literal default provider region) | new `aws_ebs_snapshot_block_public_access`, or `state = "block-all-sharing"` in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| S3-ACCT | `s3_account_level_public_access_blocks` | account singleton (no region gate) | new `aws_s3_account_public_access_block` with all four flags `true`, or `ignore_public_acls` and `restrict_public_buckets` = `true` in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| ELB-CZ | `elb_cross_zone_load_balancing_enabled` | `aws_elb` `name` literal / state | `cross_zone_load_balancing = true`; absent → `DRIFT_DETECTED` | IN_PLACE | NONE | no |
| ELB-DRAIN | `elb_connection_draining_enabled` | as ELB-CZ | `connection_draining = true` | IN_PLACE | NONE | no |
| ELB-DESYNC | `elb_desync_mitigation_mode` | as ELB-CZ | `desync_mitigation_mode = "defensive"`; absent → `DRIFT_DETECTED` | IN_PLACE | NONE | no |
| ELBV2-DESYNC | `elbv2_desync_mitigation_mode` | `aws_lb` `name` literal / state (Application type only) | `desync_mitigation_mode = "defensive"`; absent → `DRIFT_DETECTED` | IN_PLACE | NONE | no |
| KIN-ENC | `kinesis_stream_encrypted_at_rest` | `aws_kinesis_stream` `name` literal / state | `encryption_type = "KMS"` (plus `kms_key_id` = the `kms_key_arn` parameter for `KIN-ENC`/`default`, else `"alias/aws/kinesis"`, when none is declared) | IN_PLACE | CLIENT_IMPACT | no |
| RDS-IAM | `rds_instance_iam_authentication_enabled` | as RDS-DEL: `identifier` literal / state; Aurora member → cluster | `iam_database_authentication_enabled = true` | IN_PLACE | MAINTENANCE_WINDOW (NONE with `apply_immediately`) | no |
| RS-PUB | `redshift_cluster_public_access` | `aws_redshift_cluster` `cluster_identifier` literal / state | `publicly_accessible = false` (inserted when absent) | IN_PLACE | CLIENT_IMPACT | no |
| RS-UPG | `redshift_cluster_automatic_upgrades` | as RS-PUB | `allow_version_upgrade = true`; absent → `DRIFT_DETECTED` | IN_PLACE | MAINTENANCE_WINDOW | no |
| EC-BAK | `elasticache_redis_cluster_backup_enabled` | `aws_elasticache_replication_group` `replication_group_id` literal / state | `snapshot_retention_limit = 7` (never shortened) | IN_PLACE | NONE | no |
| EC-MINOR | `elasticache_redis_cluster_auto_minor_version_upgrades` | as EC-BAK | `auto_minor_version_upgrade = true` (inserted when absent) | IN_PLACE | MAINTENANCE_WINDOW | no |
| DOC-BAK | `documentdb_cluster_backup_enabled` | `aws_docdb_cluster` `cluster_identifier` literal / state | `backup_retention_period = 7` (never shortened) | IN_PLACE | NONE | no |
| DOC-DEL | `documentdb_cluster_deletion_protection` | as DOC-BAK | `deletion_protection = true` | IN_PLACE | NONE | no |
| NEP-BAK | `neptune_cluster_backup_enabled` | `aws_neptune_cluster` `cluster_identifier` literal / state | `backup_retention_period = 7` (never shortened) | IN_PLACE | NONE | no |
| NEP-DEL | `neptune_cluster_deletion_protection` | as NEP-BAK | `deletion_protection = true` | IN_PLACE | NONE | no |
| AMI-BPA | `ec2_ami_account_block_public_access` | region singleton (literal default provider region) | new `aws_ec2_image_block_public_access`, or `state = "block-new-sharing"` in place | ADDITIVE / IN_PLACE | CLIENT_IMPACT | new resource only |
| SUB-PUB | `vpc_subnet_no_public_ip_by_default` | `aws_subnet` in `--state` by subnet id/ARN (state-only) | `map_public_ip_on_launch = false`; absent → `DRIFT_DETECTED` | IN_PLACE | CLIENT_IMPACT | no |
| COG-DEL | `cognito_user_pool_deletion_protection_enabled` | state only (`--state`): pool id / ARN | `deletion_protection = "ACTIVE"` | IN_PLACE | NONE | no |
| COG-PWD | `cognito_user_pool_password_policy_lowercase`, `_uppercase`, `_number`, `_symbol`, `_minimum_length_14` | state only (`--state`): pool id / ARN, through an existing `password_policy` block | `password_policy.require_lowercase / require_uppercase / require_numbers / require_symbols = true`, `minimum_length = 14` | IN_PLACE | NONE | no |
| SNS-ENC | `sns_topics_kms_encryption_at_rest_enabled` | `aws_sns_topic` `name` literal / state | `kms_master_key_id` = the `kms_key_arn` parameter for `SNS-ENC`/`default`, else `"alias/aws/sns"` (absent or `""`; any other literal → `NO_CHANGE`); without the parameter, a topic that an alarm, S3 notification or EventBridge target publishes to → `PARAMETER_REQUIRED` | IN_PLACE | CLIENT_IMPACT | no |
| CB-S3ENC | `codebuild_project_s3_logs_encrypted` | `aws_codebuild_project` `name` literal / state | `logs_config.s3_logs.encryption_disabled = false` (existing blocks only; absent → `DRIFT_DETECTED`) | IN_PLACE | NONE (CLIENT_IMPACT with `encryption_key`) | no |
| NEP-TAG | `neptune_cluster_copy_tags_to_snapshots` | `aws_neptune_cluster`, **state only** (`STATE_ID` by the cluster ARN; `STATE_REQUIRED` without `--state`) | `copy_tags_to_snapshot = true` | IN_PLACE | NONE | no |
| RDS-CTAG | `rds_cluster_copy_tags_to_snapshots` | `aws_rds_cluster` `cluster_identifier` literal / state | `copy_tags_to_snapshot = true` | IN_PLACE | MAINTENANCE_WINDOW (NONE with `apply_immediately`) | no |
| CWL-KMS | `cloudwatch_log_group_kms_encryption_enabled` | log group `name` literal / state | `kms_key_id` = the configured key ARN (absent or `""`); needs `[parameters.kms_key_arn]` | IN_PLACE | CLIENT_IMPACT | no |
| CT-KMS | `cloudtrail_kms_encryption_enabled` | trail `name` literal / state | `kms_key_id` = the configured key ARN (absent or `""`); needs `[parameters.kms_key_arn]` | IN_PLACE | CLIENT_IMPACT | no |
| DDB-KMS | `dynamodb_tables_kms_cmk_encryption_enabled` | table `name` literal / state | `server_side_encryption { enabled = true, kms_key_arn = <configured ARN> }`; needs `[parameters.kms_key_arn]` | IN_PLACE | CLIENT_IMPACT | no |

PROPOSED reason codes: `S3_PUBLIC_ACCESS_BLOCK_MISSING`, `S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE`,
`S3_KMS_ENCRYPTION_MISSING`, `S3_LEGACY_INLINE_ENCRYPTION`, `S3_VERSIONING_DISABLED`,
`S3_LEGACY_INLINE_VERSIONING`, `S3_SECURE_TRANSPORT_POLICY_MISSING`, `S3_BUCKET_POLICY_MERGE_REQUIRED`,
`S3_LEGACY_INLINE_POLICY`, `RDS_DELETION_PROTECTION_DISABLED`, `RDS_BACKUP_DISABLED`, `RDS_STORAGE_UNENCRYPTED`,
`CLOUDTRAIL_LOG_VALIDATION_DISABLED`, `DYNAMODB_PITR_DISABLED`, `PASSWORD_POLICY_MISSING`,
`PASSWORD_POLICY_WEAK`, `EBS_DEFAULT_ENCRYPTION_MISSING`, `EBS_DEFAULT_ENCRYPTION_DISABLED`,
`KMS_KEY_ROTATION_DISABLED`, `IMDSV2_NOT_REQUIRED`, `EBS_VOLUME_UNENCRYPTED`, `RDS_PUBLICLY_ACCESSIBLE`,
`RDS_MINOR_UPGRADE_DISABLED`, `RDS_COPY_TAGS_DISABLED`, `RDS_CLUSTER_DELETION_PROTECTION_DISABLED`,
`DYNAMODB_DELETION_PROTECTION_DISABLED`, `CLOUDTRAIL_NOT_MULTI_REGION`, `CLOUDWATCH_RETENTION_TOO_SHORT`,
`S3_ACLS_ENABLED`, `SQS_SSE_DISABLED`, `ECR_SCAN_ON_PUSH_DISABLED`, `ECR_TAGS_MUTABLE`,
`ELBV2_DELETION_PROTECTION_DISABLED`, `ELBV2_DROP_INVALID_HEADERS_DISABLED`,
`IMDS_ACCOUNT_DEFAULT_NOT_REQUIRED`, `EBS_SNAPSHOT_PUBLIC_SHARING_ALLOWED`,
`S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING`, `ELB_CROSS_ZONE_DISABLED`, `ELB_CONNECTION_DRAINING_DISABLED`,
`ELB_DESYNC_MODE_MONITOR`, `ELBV2_DESYNC_MODE_MONITOR`, `KINESIS_STREAM_UNENCRYPTED`, `RDS_IAM_AUTH_DISABLED`,
`REDSHIFT_PUBLICLY_ACCESSIBLE`, `REDSHIFT_VERSION_UPGRADE_DISABLED`, `ELASTICACHE_BACKUP_DISABLED`,
`ELASTICACHE_MINOR_UPGRADE_DISABLED`, `DOCDB_BACKUP_RETENTION_SHORT`, `DOCDB_DELETION_PROTECTION_DISABLED`,
`NEPTUNE_BACKUP_RETENTION_SHORT`, `NEPTUNE_DELETION_PROTECTION_DISABLED`, `AMI_PUBLIC_SHARING_ALLOWED`,
`SUBNET_AUTO_PUBLIC_IP`, `COGNITO_DELETION_PROTECTION_OFF`, `COGNITO_PASSWORD_LOWERCASE_OFF`,
`COGNITO_PASSWORD_UPPERCASE_OFF`, `COGNITO_PASSWORD_NUMBER_OFF`, `COGNITO_PASSWORD_SYMBOL_OFF`,
`COGNITO_PASSWORD_TOO_SHORT`, `SNS_TOPIC_UNENCRYPTED`, `CODEBUILD_S3_LOGS_UNENCRYPTED`,
`NEPTUNE_COPY_TAGS_DISABLED`, `RDS_CLUSTER_COPY_TAGS_DISABLED`, `CLOUDWATCH_LOG_GROUP_UNENCRYPTED`,
`CLOUDTRAIL_UNENCRYPTED`, `DYNAMODB_TABLE_NOT_CMK_ENCRYPTED`, and `SHARED_MODULE` (engine, any rule).
Deferred by `nimbus fix --max-disruption`: `DISRUPTION_ABOVE_LIMIT` (a refusal; the fix is in the next tier).

Prowler's checks are not reproduced: Nimbus trusts a supported `FAIL` event and requires exact IaC target
resolution. A FAIL against a configuration that already declares the compliant value is reported as
`CONFIG_ALREADY_COMPLIANT` (apply it or check drift).

---

## S3-PAB: S3 bucket-level public access block

- **Rule class:** `nimbus.rules.s3_public_access.S3PublicAccessBlock`
- **Prowler check:** `s3_bucket_level_public_access_block` (severity High). Prowler's PASS needs
  `ignore_public_acls` and `restrict_public_buckets` at bucket level and also considers account-level settings.
  `resources[0].name` is the bucket name, `resources[0].uid` the bucket ARN.
- **Match basis:** `LITERAL_NAME` on `aws_s3_bucket.bucket`, or `STATE_ID` (id or ARN) with `--state`.
- **Binding of existing `aws_s3_bucket_public_access_block`** (`rules/s3_common.py::bound`, shared with S3-KMS,
  S3-VER and S3-OWN): the bucket's name is its literal `bucket`, or the finding's name when the bucket
  was matched through state. A block *provably manages this bucket* when it has no `count`/`for_each`/`provider`
  and its `bucket` is that name or `aws_s3_bucket.<bucket label>.id|.bucket` in the bucket's own module. It
  *provably manages another bucket* when `bucket` is a different literal, or a reference (resolved in the block's
  own module) to another bucket with a different literal name. Anything else may target the bucket.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no block may target the bucket | new `aws_s3_bucket_public_access_block.nimbus_<label>` in `nimbus_public_access.tf` beside the bucket (the module dir for a module bucket), all four flags `true`, `bucket = aws_s3_bucket.<label>.id`; reason `S3_PUBLIC_ACCESS_BLOCK_MISSING` | ADDITIVE, `remote_overwrite = true` |
| exactly one block, provably bound to this bucket | `SetAttribute ignore_public_acls = true` and `restrict_public_buckets = true` (the two flags Prowler checks; the other two are left as declared); reason `S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE` | IN_PLACE |
| that block already declares both flags `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (the `secure` fixture) | — |

Generated resource for `aws_s3_bucket.demo` (golden: `fixtures/expected/nimbus_public_access.tf`, with the
two-line Nimbus header):

```hcl
resource "aws_s3_bucket_public_access_block" "nimbus_demo" {
  bucket = aws_s3_bucket.demo.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

`CLIENT_IMPACT`: public bucket policies and ACLs stop granting access immediately, so
intentionally public content stops being reachable; the fix is in the `client` tier like S3-ACCT. The flags do not
delete existing ACLs or policies, do not cover access points, and may be redundant with account-level Block Public
Access.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: create = PutPublicAccessBlock, which replaces any bucket-level
block configured outside Terraform. Import it first (import ID = bucket name) if one exists.

### Refusals

| Code | When |
|---|---|
| `EXISTING_PUBLIC_ACCESS_BLOCK` | a block may target the bucket without provable binding; several blocks provably manage it; the label `nimbus_<label>` is already used by a block in the module |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | the bucket name contains characters Nimbus will not place in generated text |
| `NON_LITERAL_ATTRIBUTE` | a flag to complete is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers a flag to complete (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` / `MULTI_INSTANCE_RESOURCE` | bucket matching (§0) |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3/bucket_public_access_block.go` L38-62 (v6.74.0): the four booleans update in place
(PutPublicAccessBlock); `bucket` is ForceNew. DOC
https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block.
Prowler: `prowler/providers/aws/services/s3/s3_bucket_level_public_access_block/`.

### Migration path

None: every case is drop-in or refused.

---

## S3-KMS: S3 default encryption with SSE-KMS

- **Rule class:** `nimbus.rules.s3_kms.S3KmsEncryption`
- **Prowler check:** `s3_bucket_kms_encryption` (severity Medium). PASS only when the default encryption is
  `aws:kms` or `aws:kms:dsse`. `resources[0].name` is the bucket name, `resources[0].uid` the bucket ARN.
- **Match basis:** `LITERAL_NAME` on `aws_s3_bucket.bucket`, or `STATE_ID` (id or ARN) with `--state`.
- **Binding of existing `aws_s3_bucket_server_side_encryption_configuration`** (same logic as S3-PAB,
  `rules/s3_common.py::binding`): it manages this bucket when `bucket` is the literal bucket name or
  `aws_s3_bucket.<label>.id|.bucket` resolving (in the sub-resource's own module) to this bucket or to a bucket
  with the same literal name. It manages a different bucket only when that is provable the same way. Anything
  else (variables, locals, `.arn`, index/splat, data sources, unknown labels, `count`/`for_each`, `provider`)
  *may* target the bucket.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no encryption resource for the bucket and no inline block | new `aws_s3_bucket_server_side_encryption_configuration.nimbus_<label>` in `nimbus_s3_encryption.tf` (`sse_algorithm = "aws:kms"`, `bucket_key_enabled = true`, `bucket = aws_s3_bucket.<label>.id`) | ADDITIVE |
| exactly one bound resource, one `rule`, one `apply_server_side_encryption_by_default`, literal `sse_algorithm = "AES256"` | `SetAttribute rule.apply_server_side_encryption_by_default.sse_algorithm = "aws:kms"` and `rule.bucket_key_enabled = true` | IN_PLACE |
| bound resource with literal `aws:kms` / `aws:kms:dsse` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| inline `server_side_encryption_configuration` on `aws_s3_bucket` (static or `dynamic`) | none: migration guide (`S3_LEGACY_INLINE_ENCRYPTION`) | MIGRATION |

### Disruption

`CLIENT_IMPACT`. Without `kms_master_key_id` S3 uses the AWS managed key `aws/s3`, which cannot be shared
across accounts, so cross-account readers of new objects lose access. Writers need `kms:GenerateDataKey`,
readers `kms:Decrypt`. Default encryption only affects new objects. A server access logging destination bucket
must stay on SSE-S3; do not apply this rule to a log bucket. `bucket_key_enabled` reduces KMS request cost.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: create = PutBucketEncryption, which replaces any default
encryption configured outside Terraform. Import it first (import ID = bucket name) if one exists. Destroying the
resource later calls DeleteBucketEncryption (back to the S3 default SSE-S3).

### Refusals

| Code | When |
|---|---|
| `EXISTING_ENCRYPTION_CONFIGURATION` | an encryption resource may target the bucket; several bound resources; inline and standalone together; repeated or `dynamic` `rule`/default blocks; missing or unexpected `sse_algorithm` |
| `NON_LITERAL_ATTRIBUTE` | `sse_algorithm` is an expression (also `bucket_key_enabled`, by the engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `rule` (engine) |
| `MULTI_INSTANCE_RESOURCE` | the bound resource or the state address uses `count`/`for_each` |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | bucket matching (§0); `UNSUPPORTED_TERRAFORM_STRUCTURE` also when the bucket name has characters outside `[A-Za-z0-9._-]` |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3/bucket_server_side_encryption_configuration.go` L51 (only `bucket` and
`expected_bucket_owner` are ForceNew; `rule` updates in place through PutBucketEncryption), L232-252 (delete =
DeleteBucketEncryption). DOC `s3_bucket_server_side_encryption_configuration`; the inline
`server_side_encryption_configuration` on `aws_s3_bucket` is deprecated and must not be mixed with the
standalone resource.

### Migration path (inline legacy block)

`migrations/s3-kms-aws_s3_bucket.<label>.md`: add the standalone `nimbus_<label>` resource (SSE-KMS) beside
the bucket, add `import { to = <full address>, id = "<bucket>" }` in the root module, delete the inline block
(optional and computed in the provider, so removing it does not change the bucket), then expect an import plus
an in-place `update` and verify with `nimbus verify-plan`.

---

## S3-VER: S3 bucket versioning

- **Rule class:** `nimbus.rules.s3_versioning.S3Versioning`
- **Prowler check:** `s3_bucket_object_versioning` (severity Medium). FAIL when versioning is not `Enabled`
  (`MANUAL` when GetBucketVersioning failed; not eligible). `resources[0].name` is the bucket name.
- **Match basis:** `LITERAL_NAME` on `aws_s3_bucket.bucket`, or `STATE_ID` (id or ARN) with `--state`.
- **Binding of existing `aws_s3_bucket_versioning`:** as for S3-KMS.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no versioning resource for the bucket and no inline block | new `aws_s3_bucket_versioning.nimbus_<label>` in `nimbus_s3_versioning.tf` with `versioning_configuration { status = "Enabled" }` | ADDITIVE |
| exactly one bound resource with one static `versioning_configuration` and literal `status = "Suspended"` or `"Disabled"` | `SetAttribute versioning_configuration.status = "Enabled"` | IN_PLACE |
| bound resource with literal `"Enabled"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| inline `versioning` block on `aws_s3_bucket` (static or `dynamic`) | none: migration guide (`S3_LEGACY_INLINE_VERSIONING`) | MIGRATION |

### Disruption

`NONE`. Notes: enabling versioning is irreversible (afterwards the bucket can only be Suspended); noncurrent
versions add storage cost, so add noncurrent-version expiration to lifecycle rules; AWS recommends waiting about
15 minutes after first enabling versioning before writing objects.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: create = PutBucketVersioning, which replaces the versioning
state set outside Terraform (including MFA delete). Import first (import ID = bucket name) if one exists.
Destroying the resource later suspends versioning.

### Refusals

| Code | When |
|---|---|
| `EXISTING_VERSIONING_CONFIGURATION` | a versioning resource may target the bucket; several bound resources; inline and standalone together; repeated, missing or `dynamic` `versioning_configuration`; unexpected `status` value |
| `NON_LITERAL_ATTRIBUTE` | `status` is an expression |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `versioning_configuration` (engine) |
| `MULTI_INSTANCE_RESOURCE` | the state address uses `count`/`for_each` |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | bucket matching (§0) |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3/bucket_versioning.go` L50 (only `bucket` and `expected_bucket_owner` are ForceNew),
L89-104 (`versioning_configuration.status` updates in place; CustomizeDiff rejects Enabled/Suspended →
Disabled), L254-277 (delete = PutBucketVersioning Suspended). DOC `s3_bucket_versioning`. AWS:
https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html.

### Migration path (inline legacy block)

`migrations/s3-ver-aws_s3_bucket.<label>.md`: add the standalone `nimbus_<label>` resource beside the bucket,
add `import { to = <full address>, id = "<bucket>" }` in the root module (omit it if the bucket was never
versioned), delete the inline `versioning` block, then expect an import plus an in-place `update` (or a create)
and verify with `nimbus verify-plan`.

---

## S3-TLS: S3 bucket policy denying insecure transport

- **Rule class:** `nimbus.rules.s3_tls.S3SecureTransport`
- **Prowler check:** `s3_bucket_secure_transport_policy` (severity Medium). PASS needs a `Deny` statement for a
  public principal, an action covering `s3:PutObject` and the single condition `Bool aws:SecureTransport=false`.
  No policy means FAIL.
- **Match basis:** `LITERAL_NAME` on `aws_s3_bucket.bucket`, or `STATE_ID` (id or ARN) with `--state`.
- **Binding of existing `aws_s3_bucket_policy`:** as for S3-KMS.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no bucket policy may target the bucket and no inline `policy` on the bucket | new `aws_s3_bucket_policy.nimbus_<label>` in `nimbus_s3_tls.tf`: `jsonencode` policy with one `Deny` statement, Sid `NimbusDenyInsecureTransport`, `Principal = "*"`, `Action = "s3:*"`, `Resource = [bucket ARN, "<bucket ARN>/*"]`, `Condition = { Bool = { "aws:SecureTransport" = "false" } }` | ADDITIVE |
| exactly one `aws_s3_bucket_policy` manages the bucket and its `policy` is a `jsonencode({...})` literal with a compliant statement (below) | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (how a re-run converges after Nimbus's own `nimbus_s3_tls.tf` was applied) | — |
| exactly one `aws_s3_bucket_policy` manages the bucket, any other `policy` | none: merge guide (`S3_BUCKET_POLICY_MERGE_REQUIRED`; in-place `policy` update by the user) | MIGRATION |
| inline `policy` argument on `aws_s3_bucket` | none: move-to-`aws_s3_bucket_policy` guide with `import` (`S3_LEGACY_INLINE_POLICY`) | MIGRATION |

**Compliant statement** (Prowler's PASS shape, read structurally from the lark tree, never by regex): only the
keys `Sid`, `Effect`, `Principal`, `Action`, `Resource`, `Condition`; `Effect = "Deny"`; `Principal` `"*"` or
`{ AWS = "*" }` (string or one-element list); an `Action` of `*`, `s3:*` or `s3:PutObject`; `Condition` exactly
`{ Bool = { "aws:SecureTransport" = "false" } }` (string, bool or one-element list); a `Resource` of `*`, the
literal `arn:<aws partition>:s3:::<bucket>/*` (or `.../*`-wildcard bucket), or `"${aws_s3_bucket.<label>.arn}/*"`
where `<label>` resolves in the policy's module to this bucket. `Statement` may be a list or a single object.
Anything not readable literally (`jsonencode(local.x)`, `merge(...)`, data-source JSON, heredocs, expression
statements) falls back to the merge guide.

### Disruption

`CLIENT_IMPACT`: clients that call S3 over plain HTTP get AccessDenied.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource, with a leading note: create = PutBucketPolicy, which replaces
the whole bucket policy including one set outside Terraform. If the bucket already has a policy, import it
(import ID = bucket name) and merge instead of applying the file. Only one `aws_s3_bucket_policy` per bucket is
supported by the provider; the last applied one silently wins.

### Refusals

| Code | When |
|---|---|
| `EXISTING_BUCKET_POLICY` | a bucket policy may target the bucket (unprovable binding); several policies manage it; an inline policy plus a standalone one; an inline `policy` declared as a block; a bound policy without `policy` |
| `MULTI_INSTANCE_RESOURCE` | the state address uses `count`/`for_each` |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | bucket matching (§0) |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3/bucket_policy.go` L43 (`bucket` ForceNew), L51-70 (`policy` updates in place through
PutBucketPolicy), L126-136 (delete = DeleteBucketPolicy). DOC `s3_bucket_policy` (one resource per bucket) and
`s3_bucket` (inline `policy` deprecated; drift is only detected when set). AWS:
https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html.

### Migration paths

- **Existing `aws_s3_bucket_policy`** (`migrations/s3-tls-<policy address>.md`): add
  `data "aws_iam_policy_document" "nimbus_<label>_tls"` beside the policy with
  `source_policy_documents = [<current policy expression>]` (copied when it fits on one line, otherwise a paste
  marker) plus the deny statement, then set `policy = data.aws_iam_policy_document.nimbus_<label>_tls.json`
  and leave `bucket` unchanged. Expect one in-place `update`. The ARNs reference the bucket resource when the
  policy is in the bucket's module, otherwise the literal `arn:<partition>:s3:::<bucket>`.
- **Inline legacy `policy`** (`migrations/s3-tls-aws_s3_bucket.<label>.md`): add the merged data source and
  `aws_s3_bucket_policy.nimbus_<label>` beside the bucket, add `import { to = <full address>, id = "<bucket>" }`
  in the root module, remove the inline `policy` (optional and computed, so the remote policy is not deleted;
  an [INFERENCE] from the provider docs), and apply removal and import in one run.

---

## RDS-DEL: RDS deletion protection

- **Rule class:** `nimbus.rules.rds.RdsDeletionProtection`
- **Prowler check:** `rds_instance_deletion_protection` (severity Medium). `resources[0].name` is the DB instance
  identifier, `resources[0].uid` is `arn:aws:rds:<region>:<account>:db:<identifier>`. For an Aurora member,
  Prowler evaluates deletion protection on the **cluster**.
- **Match basis:** `LITERAL_NAME` on `aws_db_instance.identifier`, or `STATE_ID` (id or ARN) with `--state`. When
  no `aws_db_instance` matches, the same lookup runs on `aws_rds_cluster_instance`; a member resolves to its
  `aws_rds_cluster` through `cluster_identifier = aws_rds_cluster.<label>.id` / `.cluster_identifier` (same
  module) or a literal equal to exactly one cluster's literal `cluster_identifier`. A finding never matches both
  types.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection` absent or literal `false` | `SetAttribute deletion_protection = true` on the instance, or on the resolved cluster for an Aurora member | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. AWS applies the change immediately and ignores `apply_immediately`; no downtime. Note in the report:
any later Terraform destroy or replacement of that database fails until `deletion_protection` is set back to
`false` (a desirable guard).

### Remote-overwrite hazard

None: an in-place `ModifyDBInstance`/`ModifyDBCluster` of one flag.

### Refusals

| Code | When |
|---|---|
| `AMBIGUOUS_RESOURCE` | several resources (of one or both types, or in state) carry the identifier |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | an instance/member with a computed identifier, `count`/`for_each` or a `provider` alias could also match (pass `--state`) |
| `UNRESOLVED_CLUSTER` | an Aurora member without `cluster_identifier`, with an expression, a reference to an undeclared/indexed cluster, or a literal that no unique literal cluster declares |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed, or the target uses `count`/`for_each` (engine) |
| `NON_LITERAL_ATTRIBUTE` | `deletion_protection` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `deletion_protection` (engine) |
| `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | no declaration carries the identifier (possibly inside a non-local module) |

### Provider source

`internal/service/rds/instance.go` L255-258 and `internal/service/rds/cluster.go` L220-223: `deletion_protection`
is Optional without ForceNew (updated by `ModifyDBInstance`/`ModifyDBCluster`). AWS:
https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.Settings.html.

### Migration path

None: every case is drop-in or refused.

---

## RDS-BAK: RDS automated backups

- **Rule class:** `nimbus.rules.rds.RdsBackupEnabled`
- **Prowler check:** `rds_instance_backup_enabled` (severity Medium). FAIL when `backup_retention_period` is 0
  (read replicas are skipped unless configured). `resources[0].name` is the DB instance identifier.
- **Match basis:** as RDS-DEL (`LITERAL_NAME` on `identifier` or `STATE_ID`; Aurora members resolve to their
  `aws_rds_cluster`).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `backup_retention_period` absent or literal `0` | `SetAttribute backup_retention_period = 7` (instance, or cluster for an Aurora member) | IN_PLACE |
| literal `>= 1` (number or numeric string) | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`; Nimbus neither lowers nor raises an existing retention (the finding is stale or drift) | — |

### Disruption

- `MAINTENANCE_WINDOW` by default: changing retention from 0 to a nonzero value causes downtime (Single-AZ and
  Multi-AZ). Nimbus never sets `apply_immediately`, so the change waits for the next maintenance window and
  `terraform plan` may keep showing the difference until then.
- `CLIENT_IMPACT` when the target declares literal `apply_immediately = true` (downtime during apply) or an
  `apply_immediately` expression (it may evaluate to true).
- Aurora: the cluster minimum is 1, so the same `>= 1` rule applies.

### Remote-overwrite hazard

None beyond the retention value itself.

### Refusals

Same as RDS-DEL, with `NON_LITERAL_ATTRIBUTE` for `backup_retention_period = var.x` and `IGNORED_BY_LIFECYCLE`
when `ignore_changes` covers `backup_retention_period`.

### Provider source

`internal/service/rds/instance.go` L137-141, L156-161, L2616-2618: `backup_retention_period` Optional/Computed,
no ForceNew; `apply_immediately` defaults to false. `rds/cluster.go`: `backup_retention_period` Optional (default
1), no ForceNew. AWS: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.Settings.html
(Backup retention row: "Downtime occurs if you change from 0 to a nonzero value").

### Migration path

None: every case is drop-in or refused.

---

## RDS-ENC: RDS storage encryption (migration guide only)

- **Rule class:** `nimbus.rules.rds.RdsStorageEncrypted`
- **Prowler check:** `rds_instance_storage_encrypted` (severity High). `resources[0].name` is the DB instance
  identifier, `resources[0].uid` its ARN.
- **Match basis:** as RDS-DEL (`LITERAL_NAME` on `identifier` or `STATE_ID`; Aurora members resolve to their
  `aws_rds_cluster`).
- **Cluster check:** `rds_cluster_storage_encrypted` is matched directly on `aws_rds_cluster`
  (`LITERAL_NAME` on `cluster_identifier`, or `STATE_ID` with `--state`) and produces the cluster guide below
  (guide only, no patch); no member resolution is involved.

### Edits

None, ever. `storage_encrypted` and `kms_key_id` are ForceNew on `aws_db_instance` and `aws_rds_cluster`; a
patch would make `terraform plan` replace (destroy) the database.

| Terraform declares | Result |
|---|---|
| `storage_encrypted` absent, `false` or an expression | `PROPOSED` (`RDS_STORAGE_UNENCRYPTED`), impact `MIGRATION`, `redeploy_required = true`, disruption `CLIENT_IMPACT`, guide `migrations/rds-enc-<address>.md`, no patch |
| literal `storage_encrypted = true` | `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`, with a warning that the next plan replaces the database if the live one is unencrypted |

### Migration guide (DB instance)

Filled with the real address, identifier and ARN; `<KMS key ARN>` is the placeholder to choose. Identifiers and
ARNs are pasted into HCL/Markdown only if they match `[A-Za-z][A-Za-z0-9-]{0,62}` (ARN: the RDS `…:db:<identifier>`
shape); otherwise the guide uses `<DB identifier>` / `<cluster identifier>` placeholders. Unchecked finding text is
never pasted.

- **Option A, blue/green (keeps the identifier):** create an RDS blue/green deployment outside Terraform with
  `TargetKmsKeyId` (exact CLI flag unverified), switch over, then add `storage_encrypted = true` + `kms_key_id`
  to the existing block so the plan is a no-op. That the provider re-adopts the green instance by identifier is
  an [INFERENCE] from `rds/instance.go` L2015-2045 that the guide asks the user to verify with `terraform plan`
  and `nimbus verify-plan`. Delete the leftover `<identifier>-old1` manually.
- **Option B, snapshot → encrypted copy → restore:** stop writes; add `aws_db_snapshot.<label>_pre_encryption`
  and `aws_db_snapshot_copy.<label>_encrypted` (with `kms_key_id`); add `aws_db_instance.<label>_encrypted`
  restored from the copy; cut clients over; keep `deletion_protection = true` and
  `lifecycle { prevent_destroy = true }` on the old one until then; finally delete its block and add
  `removed { from = <address> lifecycle { destroy = false } }` (Terraform >= 1.7), so the plan shows `forget`,
  never `delete`.

### Migration guide (Aurora member → cluster)

The guide targets the resolved `aws_rds_cluster`: Option A is a cluster blue/green with a different KMS key
(adoption [INFERENCE]); Option B restores `aws_db_cluster_snapshot.<label>_pre_encryption` into a new
encrypted `aws_rds_cluster.<label>_encrypted` plus an instance (an Aurora snapshot cannot be encrypted by
copying it), then retires the old cluster and every resolved member with `removed { … destroy = false }`.

### Disruption

`CLIENT_IMPACT`: Option A has a short switchover; Option B changes the endpoint and needs a write freeze.

### Remote-overwrite hazard

None (no patch).

### Refusals

Matching refusals as RDS-DEL (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `UNRESOLVED_CLUSTER`,
`MULTI_INSTANCE_RESOURCE` for indexed state addresses, `NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus
`SHARED_MODULE_MIGRATION` (engine) when the target is declared in a module directory whose instance count is not
exactly one. The same engine refusal applies to the S3 legacy-inline and policy-merge guides.

### Provider source

`internal/service/rds/instance.go` L375-380, L680-684 (`storage_encrypted`, `kms_key_id` ForceNew; v5 L663-667
identical); `rds/cluster.go` L344-350, L704- (same on clusters). AWS:
https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html,
https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/blue-green-deployments-considerations.html.

---

## CT-VAL: CloudTrail log file validation

- **Rule class:** `nimbus.rules.cloudtrail.CloudTrailLogValidation`
- **Prowler check:** `cloudtrail_log_file_validation_enabled` (severity Medium). One finding per named trail;
  `resources[0].name` is the trail name, `resources[0].uid` the trail ARN, the region is the trail's home region.
- **Match basis:** `LITERAL_NAME` on `aws_cloudtrail.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `enable_log_file_validation` absent or literal `false` | `SetAttribute enable_log_file_validation = true` | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE` (`UpdateTrail`). Notes: CloudTrail writes hourly signed digest files to the same S3 bucket under a
separate prefix (bucket policies, lifecycle rules and consumers must tolerate them); validation is not
retroactive.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `AMBIGUOUS_RESOURCE` | several trails declare the name, or several state resources carry the ARN |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | a trail with a computed name, `count`/`for_each` or a `provider` alias could also match (pass `--state`) |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed (or the target uses `count`/`for_each`) |
| `NON_LITERAL_ATTRIBUTE` | `enable_log_file_validation` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | no declaration matches (possibly inside a non-local module) |

### Provider source

`internal/service/cloudtrail/trail.go` L153-157 (v5 L149): `enable_log_file_validation` Optional, applied by
`UpdateTrail`; only `name` is ForceNew. AWS:
https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html.

### Migration path

None: every case is drop-in or refused.

---

## DDB-PITR: DynamoDB point-in-time recovery

- **Rule class:** `nimbus.rules.dynamodb.DynamoDbPitr`
- **Prowler check:** `dynamodb_tables_pitr_enabled` (severity Medium). `resources[0].name` is the table name,
  `resources[0].uid` the table ARN.
- **Match basis:** `LITERAL_NAME` on `aws_dynamodb_table.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `point_in_time_recovery` block | insert `point_in_time_recovery { enabled = true }` after the last item of the table body | IN_PLACE |
| a block without `enabled`, or with literal `enabled = false` | `SetAttribute point_in_time_recovery.enabled = true` inside the existing block (other arguments such as `recovery_period_in_days` are kept) | IN_PLACE |
| literal `enabled = true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE` (`UpdateContinuousBackups`; no effect on performance or latency). Notes: PITR is billed on table plus
local secondary index size. A global table (any `replica` block) gets an extra note: each replica needs
`replica { point_in_time_recovery = true }` separately; Nimbus only changes the table in this Region.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `AMBIGUOUS_RESOURCE` | several tables declare the name, or several state resources carry the ARN |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | a table with a computed name, `count`/`for_each` or `provider` alias could also match; a `dynamic "point_in_time_recovery"` block; repeated blocks (engine) |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed (or the target uses `count`/`for_each`) |
| `NON_LITERAL_ATTRIBUTE` | `enabled` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `point_in_time_recovery` (engine) |
| `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | no declaration matches (possibly inside a non-local module) |

### Provider source

`internal/service/dynamodb/table.go` L85-90, L378-399, L1515-1516 (v5 L253-276): `point_in_time_recovery`
Optional/Computed block, updated by `UpdateContinuousBackups`; only `name` is ForceNew. AWS:
https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Point-in-time-recovery.html.

### Migration path

None: every case is drop-in or refused.

---

## IAM-PWD: IAM account password policy

- **Rule class:** `nimbus.rules.iam_password.IamPasswordPolicy`
- **Prowler checks (7), each mapped to one attribute and its compliant value:**

  | Check | Attribute | Compliant value | Already compliant when the literal is |
  |---|---|---|---|
  | `iam_password_policy_minimum_length_14` | `minimum_password_length` | `14` | ≥ 14 |
  | `iam_password_policy_lowercase` | `require_lowercase_characters` | `true` | `true` |
  | `iam_password_policy_uppercase` | `require_uppercase_characters` | `true` | `true` |
  | `iam_password_policy_number` | `require_numbers` | `true` | `true` |
  | `iam_password_policy_symbol` | `require_symbols` | `true` | `true` |
  | `iam_password_policy_reuse_24` | `password_reuse_prevention` | `24` | ≥ 24 |
  | `iam_password_policy_expires_passwords_within_90_days_or_less` | `max_password_age` | `90` | 1–90 |

  Numbers and booleans are compared the way Terraform converts them (`"20"`, `24.0` and `"true"` count).
  Prowler reports these as account-level findings: `resources[0].name` is the account ID and
  `resources[0].uid` is `arn:<partition>:iam:<region>:<account>:password-policy`.
- **Match basis:** `SINGLETON`, the only `aws_iam_account_password_policy` declared in the root or a local module.
  Findings are never matched by ARN.
- **Merging:** all eligible FAIL findings of the seven checks become **one** outcome; every finding in the
  batch gets the same target, status and remediation.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no policy | new `aws_iam_account_password_policy.nimbus` in `nimbus_iam_password_policy.tf` (root), with all seven compliant values plus `allow_users_to_change_password = true` (`PASSWORD_POLICY_MISSING`) | ADDITIVE, `remote_overwrite = true` |
| one policy | `SetAttribute` for each **failing** check's attribute, unless the declared literal is already compliant (a stricter value is never weakened) (`PASSWORD_POLICY_WEAK`) | IN_PLACE |
| one policy, every failing attribute already compliant | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (apply it or check drift) | — |

Generated resource:

```hcl
resource "aws_iam_account_password_policy" "nimbus" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  password_reuse_prevention      = 24
  max_password_age               = 90
  allow_users_to_change_password = true
}
```

### Disruption

`CLIENT_IMPACT` whenever `max_password_age` is written (always for the new resource): IAM users whose console
password is older than 90 days must choose a new one at their next sign-in. Otherwise `NONE`.

### Remote-overwrite hazard

`UpdateAccountPasswordPolicy` does not support partial updates: every parameter not sent reverts to its
AWS default, and the provider's Create *is* Update. A new resource therefore replaces any policy configured
outside Terraform. When one exists, add an import block first and keep its stricter values:

```hcl
import {
  to = aws_iam_account_password_policy.nimbus
  id = "iam-account-password-policy"
}
```

Destroying the resource later calls `DeleteAccountPasswordPolicy` and leaves the account without a policy.

### Refusals

| Code | When |
|---|---|
| `MULTIPLE_ACCOUNTS` | the batch holds findings from more than one AWS account (account ID, else resource name) |
| `AMBIGUOUS_RESOURCE` | more than one `aws_iam_account_password_policy` is declared, or one lives in a module or sets `provider`/`region` itself (it could manage another account; since v0.9.0) |
| `MULTI_INSTANCE_RESOURCE` | the policy uses `count`/`for_each` |
| `NON_LITERAL_ATTRIBUTE` | a failing attribute is an expression |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | a failing attribute is a literal of an unusable type (e.g. `"long"`) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers an attribute to write (engine) |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | no policy is declared locally but a remote / skipped local module could declare one |

### Provider source

`internal/service/iam/account_password_policy.go` L25-31 (Create and Update both call
`UpdateAccountPasswordPolicy`, so every attribute updates in place), L92-126, L139 (`SetId("iam-account-password-policy")`),
L169-174 (Delete). AWS API: UpdateAccountPasswordPolicy, "does not support partial updates".

### Migration path

None needed: every case is drop-in or refused.

---

## EBS-DEF: EBS encryption by default

- **Rule class:** `nimbus.rules.ebs_default.EbsDefaultEncryption`
- **Prowler check:** `ec2_ebs_default_encryption` (severity High). One finding per audited region;
  `resources[0].name` is the account ID, `resources[0].uid` is `arn:<partition>:ec2:<region>:<account>:volume`,
  and the finding region is the audited region.
- **Match basis:** `SINGLETON` per region. The setting's region comes from the provider, so Nimbus only acts
  when the root module has exactly one default (un-aliased) `provider "aws"` whose `region` is a literal equal to
  the finding region. Provider blocks inside modules are not considered.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `aws_ebs_encryption_by_default` | new `aws_ebs_encryption_by_default.nimbus` in `nimbus_ebs_default_encryption.tf` (root) (`EBS_DEFAULT_ENCRYPTION_MISSING`) | ADDITIVE, `remote_overwrite = true` |
| one in the root with literal `enabled = false` | `SetAttribute enabled = true` (`EBS_DEFAULT_ENCRYPTION_DISABLED`) | IN_PLACE |
| one in the root with `enabled` absent, `null` or `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (provider default is `true`) | — |

Generated resource:

```hcl
resource "aws_ebs_encryption_by_default" "nimbus" {
  enabled = true
}
```

Several findings for the same region produce identical edits, which the engine deduplicates.

### Disruption

`NONE`. Only new EBS volumes and snapshot copies are encrypted (with the region's default EBS KMS key);
existing volumes stay unencrypted and need EBS-ENC's migration guide.

### Remote-overwrite hazard

Creating the resource calls `EnableEbsEncryptionByDefault` for the region, whatever was set out of band.
Destroying it later calls `DisableEbsEncryptionByDefault` and turns the setting off for the whole region.

### Refusals

| Code | When |
|---|---|
| `REGION_UNRESOLVED` | no default root `provider "aws"`, no `region`, a non-literal `region`, only aliased providers, or a region different from the finding's; add a provider/region-specific resource manually |
| `AMBIGUOUS_RESOURCE` | an existing resource lives in a module or sets `provider`/`region` itself, or more than one is declared |
| `MULTI_INSTANCE_RESOURCE` | the existing resource uses `count`/`for_each` |
| `NON_LITERAL_ATTRIBUTE` | `enabled` is an expression |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | `enabled` is a literal of an unusable type |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `enabled` (engine) |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | none is declared locally but a remote / skipped local module could declare one |

### Provider source

`internal/service/ec2/ebs_encryption_by_default.go` L19-112: `enabled` (Optional, default `true`) toggles
`EnableEbsEncryptionByDefault`/`DisableEbsEncryptionByDefault` in place; no attribute is ForceNew. AWS:
https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html ("no effect on existing EBS volumes
or snapshots").

### Migration path

None: every case is drop-in or refused. Encrypting existing volumes is EBS-ENC.

---

## KMS-ROT: KMS customer managed key rotation

- **Rule class:** `nimbus.rules.kms.KmsKeyRotation`
- **Prowler check:** `kms_cmk_rotation_enabled` (severity High). Prowler only evaluates enabled, customer managed,
  symmetric keys; `resources[0].name` is the key id, `resources[0].uid` the key ARN.
- **Match basis:** `STATE_ID` only: an `aws_kms_key` in `--state` whose `values.id` or `values.arn` equals the
  finding's resource uid or name exactly. Without `--state` the finding is refused `STATE_REQUIRED` (key ids are
  never written in configuration).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `enable_key_rotation` absent or literal `false` | `SetAttribute enable_key_rotation = true` | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE` (`EnableKeyRotation`). Notes: previous key material is retained, so existing ciphertext still decrypts;
existing data is not re-encrypted; rotation runs every 365 days unless `rotation_period_in_days` (90-2560) is set.
Cost (D56): the first and the second rotation each add the key's monthly storage price again (USD 1 per month at the
AWS KMS list price, https://aws.amazon.com/kms/pricing/); later rotations are not billed.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `STATE_REQUIRED` | no `--state` was given |
| `NO_MATCHING_RESOURCE` | no `aws_kms_key` in state carries the id/ARN, or its state address is not declared in the configuration |
| `REMOTE_MODULE` | the state address lives in a non-local module |
| `AMBIGUOUS_RESOURCE` | several state resources carry the identifier |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed (`count`/`for_each`), or the declaration uses them (engine) |
| `UNSUPPORTED_KEY_SPEC` | `customer_master_key_spec` is not absent/literal `SYMMETRIC_DEFAULT`, `key_usage` is not absent/literal `ENCRYPT_DECRYPT` (expressions included), or `custom_key_store_id`/`xks_key_id` is set |
| `NON_LITERAL_ATTRIBUTE` | `enable_key_rotation` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |

### Provider source

`internal/service/kms/key.go` L88-92, update L254 at v6.74.0: `enable_key_rotation` Optional, applied by
`EnableKeyRotation`/`DisableKeyRotation`; `customer_master_key_spec`, `key_usage`, `custom_key_store_id` and
`xks_key_id` are ForceNew and never edited. AWS: https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html
(asymmetric, HMAC, custom key store and imported keys cannot rotate automatically).

### Migration path

None: every case is drop-in or refused.

---

## EC2-IMDS: EC2 instance requires IMDSv2

- **Rule class:** `nimbus.rules.ec2_imds.Ec2Imdsv2`
- **Prowler checks:** `ec2_instance_imdsv2_enabled` (severity High; FAIL unless `http_tokens = required` or the
  metadata endpoint is disabled) and `ec2_confidential_workload_host_imdsv2_not_enforced` (FAIL when the
  instance has enclave options enabled and `HttpTokens != required`, whatever the endpoint state). Both use the
  instance id as `resources[0].name` and the instance ARN as `resources[0].uid`. When both fire for one instance the
  two results carry identical edits and the engine emits one hunk; the second check adds a note that it fails on
  `HttpTokens=optional` even when the endpoint is disabled. Offline only for the new check (an enclave-capable
  instance is a paid instance type).
- **Match basis:** `STATE_ID` only: an `aws_instance` in `--state` whose `values.id` or `values.arn` equals the
  finding's resource uid or name exactly. Without `--state` the finding is refused `STATE_REQUIRED`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `metadata_options` block | insert `metadata_options { http_tokens = "required" }` | IN_PLACE |
| `metadata_options` without `http_tokens`, or literal `"optional"` | `SetAttribute metadata_options.http_tokens = "required"` | IN_PLACE |
| literal `"required"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`CLIENT_IMPACT`. Applied with `ModifyInstanceMetadataOptions`: no stop or reboot, but software that still calls
IMDSv1 (no session token) breaks; check the instance's `MetadataNoToken` CloudWatch metric first. When the instance
sets `launch_template`, a note asks to require IMDSv2 in the launch template too, so future instances launch
compliant (Nimbus does not edit the template).

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `STATE_REQUIRED` | no `--state` was given |
| `NO_MATCHING_RESOURCE` | no `aws_instance` in state carries the id/ARN, or its state address is not declared |
| `REMOTE_MODULE` | the state address lives in a non-local module |
| `AMBIGUOUS_RESOURCE` | several state resources carry the identifier |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed (`count`/`for_each`), or the declaration uses them (engine) |
| `NON_LITERAL_ATTRIBUTE` | `http_tokens` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `metadata_options` (engine) |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | `metadata_options` is a `dynamic` block, an attribute, repeated, or a one-line block (engine) |

### Provider source

`internal/service/ec2/ec2_instance.go` L754-792, L1864-1895 (v5 L560-590): `metadata_options` changes on an
existing instance call `ModifyInstanceMetadataOptions` and wait for `applied`; no ForceNew. AWS:
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceMetadataOptions.html,
https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html.

### Migration path

None: every case is drop-in or refused.

---

## EBS-ENC: EBS volume encryption (migration only)

- **Rule class:** `nimbus.rules.ebs_volume.EbsVolumeEncryption`
- **Prowler check:** `ec2_ebs_volume_encryption` (severity High). `resources[0].name` is the volume id,
  `resources[0].uid` the volume ARN.
- **Match basis:** `STATE_ID` only: an `aws_ebs_volume` in `--state` whose `values.id` or `values.arn` equals the
  finding's resource uid or name exactly. Without `--state` the finding is refused `STATE_REQUIRED`.

### Edits

None, ever. `encrypted` and `kms_key_id` are ForceNew: setting them would destroy the volume and create an empty
one. The result is `PROPOSED` (`EBS_VOLUME_UNENCRYPTED`) with `impact = MIGRATION`, `redeploy_required = true`,
`disruption = MAINTENANCE_WINDOW`, and a guide `migrations/ebs-enc-<address>.md`.

### Migration guide (real addresses filled in)

1. Stop writes to the volume (writes after the snapshot are lost).
2. Add `aws_ebs_snapshot.<label>_pre_encryption` (`volume_id` = the literal volume id from state, so it survives
   step 4) and `aws_ebs_volume.<label>_encrypted` (same `availability_zone`/`size`/`type`/`iops`/`throughput`
   copied verbatim from the old block, `snapshot_id` = the snapshot, `encrypted = true`, optional `kms_key_id`).
   Plan: `create` only.
3. Maintenance window: in every `aws_volume_attachment` of the same module whose `volume_id` is
   `aws_ebs_volume.<label>.id` (or the literal volume id), set `volume_id = aws_ebs_volume.<label>_encrypted.id`
   and `stop_instance_before_detaching = true`. `volume_id` is ForceNew on the attachment, so the attachment
   (association only) is replaced. Attachments with a computed `volume_id` are listed as caveats. Without any
   attachment the guide says to detach/attach outside Terraform.
4. Delete the old `resource` block and add `removed { from = aws_ebs_volume.<label> lifecycle { destroy = false } }`
   (Terraform >= 1.7). Plan: `forget`, never `delete`.
5. Delete the old volume (and later the snapshot) manually after validation.
6. Optional, in a later apply: `moved { from = aws_ebs_volume.<label>_encrypted to = aws_ebs_volume.<label> }`.

A migration is deliberately not drop-in: steps 3–4 show attachment replacement and `forget` in the plan, and
`nimbus verify-plan` only checks drop-in proposals (MIGRATION results are excluded from its expectations).

### Disruption

`MAINTENANCE_WINDOW`: the workload stops while the attachment is swapped.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `STATE_REQUIRED` | no `--state` was given |
| `INLINE_BLOCK_DEVICE` | no `aws_ebs_volume` in state carries the id/ARN: a root or inline block device of `aws_instance` (not a separate state resource) or an unmanaged volume. The message points at the EC2 Replace Root Volume task with an encrypted snapshot, or the snapshot, encrypted copy and swap procedure |
| `NO_MATCHING_RESOURCE` | the matching state address is not declared in the configuration |
| `REMOTE_MODULE` | the state address lives in a non-local module |
| `AMBIGUOUS_RESOURCE` | several state resources carry the identifier |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed or the declaration uses `count`/`for_each` |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | the volume is declared in a module directory whose instance count is not exactly one (several calls, or a local call not followed for `count`/`for_each`/depth) |
| `DRIFT_DETECTED` | the configuration already declares literal `encrypted = true` (the next plan would replace the volume) |
| `ADDRESS_COLLISION` | `<label>_pre_encryption` or `<label>_encrypted` already exists |

### Provider source

`internal/service/ec2/ebs_volume.go` L71-76, L87-92 (v5 L65-69): `encrypted` and `kms_key_id` are ForceNew.
`internal/service/ec2/ebs_volume_attachment.go` L74-78: `volume_id` is ForceNew. AWS:
https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html#encrypt-unencrypted ("You can't directly
encrypt existing unencrypted volumes"), https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html.

---

## RDS-PUB: RDS no public access

- **Rule class:** `nimbus.rules.rds.RdsNoPublicAccess`
- **Prowler check:** `rds_instance_no_public_access`. `resources[0].name` is the DB instance identifier (verified
  in a real Prowler 5.51.0 scan). Prowler reports FAIL only when `publicly_accessible` is true **and** an open
  security group **and** a public subnet exist; it is PASS whenever `publicly_accessible` is false or no open
  security group plus public subnet exists, so a FAIL needs all three.
- **Match basis:** as RDS-DEL (`LITERAL_NAME` on `identifier` or `STATE_ID`; an instance or an Aurora member), but
  the **matched resource itself** is edited (an `aws_rds_cluster_instance` member is patched in place, it is not
  resolved to its cluster).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `publicly_accessible` absent or literal `true` | `SetAttribute publicly_accessible = false` on the matched `aws_db_instance` / `aws_rds_cluster_instance` (reason `RDS_PUBLICLY_ACCESSIBLE`) | IN_PLACE |
| literal `false` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`CLIENT_IMPACT`. AWS applies the change immediately with no downtime, but clients outside the VPC lose
connectivity. `false` makes Prowler PASS, because it returns before checking the security group and subnet. A
Multi-AZ `aws_rds_cluster` is out of scope (the setting forces a new cluster).

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as RDS-DEL (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`publicly_accessible` (engine).

### Provider source

`internal/service/rds/instance.go` L553-557 (`publicly_accessible`, update L2812-2814) and
`rds/cluster_instance.go` L232-236 (Optional+Computed, update L520-521): not ForceNew on instances; on
`aws_rds_cluster` it is ForceNew and therefore not edited. AWS:
https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.Settings.html.

### Migration path

None: every case is drop-in or refused.

---

## RDS-MINOR: RDS automatic minor version upgrade

- **Rule class:** `nimbus.rules.rds.RdsMinorVersionUpgrade`
- **Prowler check:** `rds_instance_minor_version_upgrade_enabled`. `resources[0].name` is the DB instance
  identifier (verified in a real Prowler 5.51.0 scan).
- **Match basis:** as RDS-DEL (`LITERAL_NAME` on `identifier` or `STATE_ID` (id or ARN) with `--state`; an
  instance or an Aurora member), and the **matched resource itself** is edited, like RDS-PUB:
  `auto_minor_version_upgrade` is a per-instance setting (provider `rds/cluster_instance.go` L68-72, updated in
  place at L468-469), so an `aws_rds_cluster_instance` member is patched in place and gets an extra note.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `auto_minor_version_upgrade` absent or literal `false` | `SetAttribute auto_minor_version_upgrade = true` (reason `RDS_MINOR_UPGRADE_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`MAINTENANCE_WINDOW`: AWS may apply minor engine upgrades during the maintenance window, which can restart the
instance.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as RDS-DEL for `aws_db_instance` (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`,
`MULTI_INSTANCE_RESOURCE`, `NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and
`IGNORED_BY_LIFECYCLE` for `auto_minor_version_upgrade` (engine).

### Provider source

`internal/service/rds/instance.go` L145-149 (`auto_minor_version_upgrade`, update L2611): Optional, not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## RDS-TAGS: RDS copy tags to snapshots

- **Rule class:** `nimbus.rules.rds.RdsCopyTags`
- **Prowler check:** `rds_instance_copy_tags_to_snapshots`. `resources[0].name` is the DB instance identifier
  (verified in a real Prowler 5.51.0 scan).
- **Match basis:** `LITERAL_NAME` on `aws_db_instance.identifier`, or `STATE_ID`. Only `aws_db_instance` is
  matched: Prowler 5.51.0 skips Aurora engines for this check, so it never reports an Aurora member; an
  `aws_rds_cluster_instance` is refused `NO_MATCHING_RESOURCE` (an Aurora cluster's `copy_tags_to_snapshot` lives on
  the `aws_rds_cluster`).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `copy_tags_to_snapshot` absent or literal `false` | `SetAttribute copy_tags_to_snapshot = true` (reason `RDS_COPY_TAGS_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. Only snapshots created after the change inherit the instance tags.

### Remote-overwrite hazard

None.

### Refusals

As RDS-MINOR, with `NON_LITERAL_ATTRIBUTE` / `IGNORED_BY_LIFECYCLE` for `copy_tags_to_snapshot`.

### Provider source

`internal/service/rds/instance.go` L209-213 (`copy_tags_to_snapshot`, update L2626): Optional, not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## RDS-CDEL: RDS cluster deletion protection

- **Rule class:** `nimbus.rules.rds.RdsClusterDeletionProtection`
- **Prowler check:** `rds_cluster_deletion_protection`.
- **Match basis:** `LITERAL_NAME` on `aws_rds_cluster.cluster_identifier`, or `STATE_ID` (id or ARN) with
  `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection` absent or literal `false` | `SetAttribute deletion_protection = true` on the cluster (reason `RDS_CLUSTER_DELETION_PROTECTION_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. As RDS-DEL: the change takes effect immediately without downtime, and any later Terraform destroy or
replacement of the cluster fails until `deletion_protection` is set back to `false`.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`deletion_protection` (engine).

### Provider source

`internal/service/rds/cluster.go` L220-223: `deletion_protection` Optional, not ForceNew. AWS:
https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.Settings.html.

### Migration path

None: every case is drop-in or refused.

---

## DDB-DEL: DynamoDB deletion protection

- **Rule class:** `nimbus.rules.dynamodb.DynamoDbDeletionProtection`
- **Prowler check:** `dynamodb_table_deletion_protection_enabled`. `resources[0].name` is the table name
  (verified in a real Prowler 5.51.0 scan), `resources[0].uid` the table ARN.
- **Match basis:** `LITERAL_NAME` on `aws_dynamodb_table.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection_enabled` absent or literal `false` | `SetAttribute deletion_protection_enabled = true` (reason `DYNAMODB_DELETION_PROTECTION_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. Note: `DeleteTable`, and therefore `terraform destroy`, is refused until the flag is set back to `false`.

### Remote-overwrite hazard

None.

### Refusals

As DDB-PITR (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`deletion_protection_enabled` (engine).

### Provider source

`internal/service/dynamodb/table.go` L178-181 (`deletion_protection_enabled`, update L1259-1261 via
`UpdateTable`): Optional; only `name` is ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## CT-MULTI: CloudTrail multi-Region trail

- **Rule class:** `nimbus.rules.cloudtrail.CloudTrailMultiRegion`
- **Prowler check:** `cloudtrail_multi_region_enabled`. A FAIL is an account-level finding (one per audited
  Region): `resources[0].name` is the account ID (verified in a real Prowler 5.51.0 scan) and `uid` is a template
  `arn:<partition>:cloudtrail:<region>:<account>:trail`, so the trail cannot be matched by name.
- **Match basis:** `SINGLETON`, the only `aws_cloudtrail` declared, in the root module and without its own
  `provider`/`region` (since v0.9.0 a trail in a module or with its own provider is refused, because it could belong
  to another account or Region).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| one trail | `SetAttribute is_multi_region_trail = true` (reason `CLOUDTRAIL_NOT_MULTI_REGION`); plus `enable_logging = true` only when `enable_logging` is the literal `false`; `include_global_service_events` is never written | IN_PLACE |
| one trail with `include_global_service_events = false` | none: refused `UNSUPPORTED_TERRAFORM_STRUCTURE` (D55). AWS: "For multi-Region trails, `IncludeGlobalServiceEvents` must be `true`" ([CloudTrail concepts](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html), [update-trail examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail-by-using-the-aws-cli-update-trail.html)); the [UpdateTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_UpdateTrail.html) rejects invalid parameter combinations with `InvalidParameterCombinationException`. D33 keeps the fix to one literal, so the user removes the line (the provider default is `true`) and reruns | — |
| literal `is_multi_region_trail = true` and logging not `false` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

Several FAIL findings (one per Region) produce identical edits, which the engine deduplicates into one patch.

### Disruption

`NONE`. Note: a multi-Region trail records management events from every Region into the same S3 bucket, which
increases log volume.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `NO_MATCHING_RESOURCE` | no `aws_cloudtrail` is declared (creating a trail needs an S3 bucket Nimbus cannot choose) |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | no trail is declared locally but a remote / skipped local module could declare one |
| `AMBIGUOUS_RESOURCE` | more than one `aws_cloudtrail` is declared, or the trail lives in a module or sets `provider`/`region` itself |
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | the trail declares `include_global_service_events = false` (AWS rejects it on a multi-Region trail) |
| `NON_LITERAL_ATTRIBUTE` | `enable_logging` or `include_global_service_events` (read by the rule) or `is_multi_region_trail` (engine) is an expression |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers an attribute to write (engine) |
| `MULTI_INSTANCE_RESOURCE` | the trail uses `count`/`for_each` |

### Provider source

`internal/service/cloudtrail/trail.go` L230-234 (`is_multi_region_trail`, update L494), L158-162
(`enable_logging`, applied by `StartLogging`/`StopLogging`) and L212-216 (`include_global_service_events`, Default
`true`) at v6.74.0: not ForceNew; only `name` is ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## CWL-RET: CloudWatch log group retention

- **Rule class:** `nimbus.rules.cloudwatch.CloudWatchLogRetention`
- **Prowler check:** `cloudwatch_log_group_retention_policy_specific_days_enabled`. `resources[0].name` is the log
  group name, for example `/cfxv3/app` (verified in a real Prowler 5.51.0 scan). Default threshold: 365 days
  (Prowler config `log_group_retention_days`).
- **Match basis:** `LITERAL_NAME` on `aws_cloudwatch_log_group.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| literal `retention_in_days` of 1 to 364 | `SetAttribute retention_in_days = 365`, or the `log_retention_days` parameter (reason `CLOUDWATCH_RETENTION_TOO_SHORT`) | IN_PLACE |
| whole-number literal (number or numeric string) `>=` the threshold | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| absent or `0` (never expires; Prowler passes such a group, so a FAIL means drift) | none: refused `DRIFT_DETECTED` | — |

### Disruption

`NONE`, also with the `log_retention_days` parameter (D57: a longer retention changes nothing a client sees, so
CWL-RET is the stated exception to D44's `CLIENT_IMPACT` class). Retention is only lengthened; events that have
already expired are not recovered, and storage cost rises with the retention (disclosed in the notes, D56).

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `DRIFT_DETECTED` | `retention_in_days` is absent or `0`: Nimbus will not shorten retention; apply or reconcile |
| `NON_LITERAL_ATTRIBUTE` | `retention_in_days` is an expression or not a whole number (`true`, `30.5`, `"thirty"`; shared `rules/base.py::declared_retention`) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | log group matching (§0) |

### Provider source

`internal/service/logs/group.go` L84-100 (`retention_in_days`, update L183 via `PutRetentionPolicy`): only `name`,
`name_prefix` and `log_group_class` are ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## S3-OWN: S3 bucket ACLs disabled (BucketOwnerEnforced)

- **Rule class:** `nimbus.rules.s3_ownership.S3OwnershipEnforced`
- **Prowler check:** `s3_bucket_acl_prohibited`. `resources[0].name` is the bucket name (verified in a real
  Prowler 5.51.0 scan). Prowler reports PASS for buckets created since April 2023 (default `BucketOwnerEnforced`),
  so real FAIL events come only from older or explicitly changed buckets.
- **Match basis:** `LITERAL_NAME` on `aws_s3_bucket.bucket`, or `STATE_ID` (id or ARN) with `--state`.
- **Binding of existing `aws_s3_bucket_ownership_controls` / `aws_s3_bucket_acl`:** as for S3-KMS
  (`rules/s3_common.py::bound`).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no ownership controls for the bucket, no ACL configuration | new `aws_s3_bucket_ownership_controls.nimbus_<label>` in `nimbus_s3_ownership.tf` beside the bucket, `rule { object_ownership = "BucketOwnerEnforced" }`, `bucket = aws_s3_bucket.<label>.id` (reason `S3_ACLS_ENABLED`) | ADDITIVE |
| exactly one bound resource with exactly one static `rule` block | `SetAttribute rule.object_ownership = "BucketOwnerEnforced"` | IN_PLACE |
| bound resource already `BucketOwnerEnforced` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

Generated resource for `aws_s3_bucket.demo`:

```hcl
resource "aws_s3_bucket_ownership_controls" "nimbus_demo" {
  bucket = aws_s3_bucket.demo.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
```

### Disruption

`CLIENT_IMPACT`. Object ACL grants stop affecting access (access is decided by policies); re-enabling ACLs
restores the grants stored before. Writers that rely on ACL grants, such as server access log delivery, fail
under this setting (Nimbus does not check for them). Destroying `aws_s3_bucket_acl` is a no-op in AWS, so
destroying it does not reset ACLs.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: create = PutBucketOwnershipControls, which replaces ownership
controls configured outside Terraform. Import it first (import ID = bucket name) if one exists.

### Refusals

| Code | When |
|---|---|
| `EXISTING_ACL_CONFIGURATION` | an `aws_s3_bucket_acl` is bound or may target the bucket, or the bucket has an inline `acl` or `grant` (`PutBucketAcl` fails with `AccessControlListNotSupported` under BucketOwnerEnforced) |
| `EXISTING_OWNERSHIP_CONFIGURATION` | several or unprovable ownership controls may manage the bucket; the bound one lacks exactly one static `rule` block |
| `NON_LITERAL_ATTRIBUTE` | `object_ownership` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `rule` (engine) |
| `MULTI_INSTANCE_RESOURCE` | the bound resource or the state address uses `count`/`for_each` |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` | bucket matching (§0) |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3/bucket_ownership_controls.go` L47-61 (`rule.object_ownership`, Update L142-158 via
`PutBucketOwnershipControls`); `bucket` is ForceNew (L41-46).

### Migration path

None: every case is drop-in or refused.

---

## SQS-SSE: SQS queue server-side encryption

- **Rule class:** `nimbus.rules.sqs.SqsEncryption`
- **Prowler check:** `sqs_queues_server_side_encryption_enabled`. Unlike the other checks, `resources[0].name` is
  the queue URL (`https://sqs.<region>.amazonaws.com/<account>/<queue>`), **not** the Terraform `name` (verified in
  a real Prowler 5.51.0 scan). Prowler passes SSE-SQS and KMS-encrypted queues.
- **Match basis:** `STATE_ID` only: an `aws_sqs_queue` in `--state` whose `values.id` (the queue URL) or
  `values.arn` equals the finding's resource name or uid. Without `--state` the finding is refused
  `STATE_REQUIRED`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `kms_master_key_id` absent or empty, `sqs_managed_sse_enabled` absent or literal `false` | `SetAttribute sqs_managed_sse_enabled = true` (inserted when absent; reason `SQS_SSE_DISABLED`) | IN_PLACE |
| literal non-empty `kms_master_key_id` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| literal `sqs_managed_sse_enabled = true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`CLIENT_IMPACT`. Anonymous `SendMessage`/`ReceiveMessage` requests are rejected once encryption is enabled;
messages sent before the change are not encrypted. `sqs_managed_sse_enabled` conflicts with `kms_master_key_id`
(provider ConflictsWith).

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `STATE_REQUIRED` | no `--state` was given |
| `NO_MATCHING_RESOURCE` | no `aws_sqs_queue` in state carries the URL/ARN, or its state address is not declared |
| `NON_LITERAL_ATTRIBUTE` | `kms_master_key_id` (rule) or `sqs_managed_sse_enabled` (engine) is an expression |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | state matching (§0) |

### Provider source

`internal/service/sqs/queue.go` L158-163 (`sqs_managed_sse_enabled`, Update L335 via `SetQueueAttributes`);
`name`, `name_prefix` and `fifo_queue` are ForceNew (L71, L111, L118).

### Migration path

None: every case is drop-in or refused.

---

## ECR-SCAN: ECR image scan on push

- **Rule class:** `nimbus.rules.ecr.EcrScanOnPush`
- **Prowler check:** `ecr_repositories_scan_images_on_push_enabled`. `resources[0].name` is the repository name
  (verified in a real Prowler 5.51.0 scan). Prowler marks this check deprecated in favour of registry-level
  scanning.
- **Match basis:** `LITERAL_NAME` on `aws_ecr_repository.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `image_scanning_configuration` absent, or `scan_on_push` absent or literal `false` | `SetAttribute image_scanning_configuration.scan_on_push = true` (reason `ECR_SCAN_ON_PUSH_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`image_scanning_configuration` (engine).

### Provider source

`internal/service/ecr/repository.go` L92-95 (`scan_on_push`, update L260): not ForceNew; only `name` is ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## ECR-IMM: ECR image tag immutability

- **Rule class:** `nimbus.rules.ecr.EcrTagImmutability`
- **Prowler check:** `ecr_repositories_tag_immutability`. `resources[0].name` is the repository name (verified in
  a real Prowler 5.51.0 scan). IMMUTABLE and the `*_WITH_EXCLUSION` variants pass.
- **Match basis:** as ECR-SCAN.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `image_tag_mutability` absent or literal `"MUTABLE"` | `SetAttribute image_tag_mutability = "IMMUTABLE"` (reason `ECR_TAGS_MUTABLE`) | IN_PLACE |
| any other literal (`IMMUTABLE`, `IMMUTABLE_WITH_EXCLUSION`, …) | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |

### Disruption

`CLIENT_IMPACT`. Re-pushing an existing tag (including `latest`) fails with `ImageTagAlreadyExistsException`;
pipelines that retag break.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as ECR-SCAN, plus `NON_LITERAL_ATTRIBUTE` when `image_tag_mutability` is an expression and
`IGNORED_BY_LIFECYCLE` when `lifecycle.ignore_changes` covers it (engine).

### Provider source

`internal/service/ecr/repository.go` L100-105 (`image_tag_mutability`, update L242): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## ELB-DEL: Load balancer deletion protection

- **Rule class:** `nimbus.rules.elbv2.LbDeletionProtection`
- **Prowler check:** `elbv2_deletion_protection`. `resources[0].name` is the load balancer name and
  `resources[0].uid` the load balancer ARN (verified in a real Prowler 5.51.0 scan).
- **Match basis:** `LITERAL_NAME` on `aws_lb.name`, or `STATE_ID` (id or ARN) with `--state`. Only `aws_lb` is
  matched (not the `aws_alb` alias).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `enable_deletion_protection` absent or literal `false` | `SetAttribute enable_deletion_protection = true` (reason `ELBV2_DELETION_PROTECTION_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. Deletion protection blocks `terraform destroy` and console deletion until it is set back to `false`.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`enable_deletion_protection` (engine).

### Provider source

`internal/service/elbv2/load_balancer.go` L182-186 (`enable_deletion_protection`), applied by
`ModifyLoadBalancerAttributes` (update L873-880); `name`, `name_prefix`, `load_balancer_type` and `internal`
are ForceNew (L269, L294, L317, L325) and never edited.

### Migration path

None: every case is drop-in or refused.

---

## ELB-HDR: ALB drops invalid header fields

- **Rule class:** `nimbus.rules.elbv2.AlbDropInvalidHeaders`
- **Prowler check:** `elbv2_alb_drop_invalid_header_fields_enabled`. `resources[0].name` is the load balancer
  name and `resources[0].uid` the load balancer ARN (verified in a real Prowler 5.51.0 scan).
- **Match basis:** as ELB-DEL.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `load_balancer_type` absent or `"application"`; `drop_invalid_header_fields` absent or literal `false` | `SetAttribute drop_invalid_header_fields = true` (reason `ELBV2_DROP_INVALID_HEADERS_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`CLIENT_IMPACT`. Requests with non-RFC-compliant header fields are dropped; backends relying on them break.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | `load_balancer_type` is a literal other than `application` (not an Application Load Balancer), besides the matching cases of §0 |
| `NON_LITERAL_ATTRIBUTE` | `load_balancer_type` (rule) or `drop_invalid_header_fields` (engine) is an expression |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | load balancer matching (§0) |

### Provider source

`internal/service/elbv2/load_balancer.go` L170-175 (`drop_invalid_header_fields`), applied by
`ModifyLoadBalancerAttributes` (update L873-880): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## EC2-IMDSD: EC2 account default requires IMDSv2

- **Rule class:** `nimbus.rules.ec2_account.Ec2ImdsDefault`
- **Prowler check:** `ec2_instance_account_imdsv2_enabled`. `resources[0].name` is the account ID and
  `resources[0].uid` is `arn:aws:ec2:us-east-1:123456789012:account` (`arn:<partition>:ec2:<region>:<account>:account`;
  observed in real Prowler 5.51.0 output). Prowler 5.51.0 reports this check only for Regions that contain
  instances unless it runs with `--scan-unused-services`; the real event was produced with that flag on an estate
  without instances.
- **Match basis:** `SINGLETON` per Region, region-gated exactly like EBS-DEF (literal default root provider
  region equal to the finding region; § 0).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `aws_ec2_instance_metadata_defaults` | new `aws_ec2_instance_metadata_defaults.nimbus` in `nimbus_ec2_imds_defaults.tf` (root) (`IMDS_ACCOUNT_DEFAULT_NOT_REQUIRED`) | ADDITIVE, `remote_overwrite = true` |
| one in the root with `http_tokens` absent or any literal other than `"required"` | `SetAttribute http_tokens = "required"` (inserted when absent) | IN_PLACE |
| literal `http_tokens = "required"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

Generated resource:

```hcl
resource "aws_ec2_instance_metadata_defaults" "nimbus" {
  http_tokens = "required"
}
```

### Disruption

`CLIENT_IMPACT`. Only instances launched afterwards use the new default; existing instances keep their setting
(see EC2-IMDS). Clients that use IMDSv1 on newly launched instances stop working.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: creating it sets the Region's instance metadata default whatever
was configured out of band. Destroying it later resets the regional default to `no-preference`.

### Refusals

| Code | When |
|---|---|
| `REGION_UNRESOLVED` | no default root `provider "aws"`, no `region`, a non-literal `region`, only aliased providers, or a region different from the finding's (checked before anything else, also when a resource is declared) |
| `AMBIGUOUS_RESOURCE` | an existing resource lives in a module or sets `provider`/`region` itself, or more than one is declared |
| `MULTI_INSTANCE_RESOURCE` | the existing resource uses `count`/`for_each` |
| `NON_LITERAL_ATTRIBUTE` | `http_tokens` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers `http_tokens` (engine) |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | none is declared locally but a remote / skipped local module could declare one |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/ec2/ec2_instance_metadata_defaults.go` L71-75 (`http_tokens`, Optional and Computed; framework
resource: updated in place). No attribute edited by Nimbus is ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## EBS-SNAP: EBS snapshot public sharing blocked

- **Rule class:** `nimbus.rules.ec2_account.EbsSnapshotBlockPublic`
- **Prowler check:** `ec2_ebs_snapshot_account_block_public_access`. `resources[0].name` is the account ID and
  `resources[0].uid` is `arn:aws:ec2:us-east-1:123456789012:account` (observed in real Prowler 5.51.0 output). As for
  EC2-IMDSD, Prowler 5.51.0 reports it only for Regions that contain snapshots unless it runs with
  `--scan-unused-services`, which produced the real event. Only `block-all-sharing` passes: `block-new-sharing` and
  `unblocked` both FAIL.
- **Match basis:** `SINGLETON` per Region, region-gated as EC2-IMDSD.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `aws_ebs_snapshot_block_public_access` | new `aws_ebs_snapshot_block_public_access.nimbus` in `nimbus_ebs_snapshot_block.tf` (root) (`EBS_SNAPSHOT_PUBLIC_SHARING_ALLOWED`) | ADDITIVE, `remote_overwrite = true` |
| one in the root with `state` absent or any literal other than `"block-all-sharing"` | `SetAttribute state = "block-all-sharing"` | IN_PLACE |
| literal `state = "block-all-sharing"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

Generated resource:

```hcl
resource "aws_ebs_snapshot_block_public_access" "nimbus" {
  state = "block-all-sharing"
}
```

### Disruption

`CLIENT_IMPACT`. Public sharing of EBS snapshots stops working and existing public snapshots become private.

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: creating it sets the Region's snapshot block state whatever was
configured out of band. Destroying it later disables the block; Prowler fails `block-new-sharing` and
`unblocked`, only `block-all-sharing` passes.

### Refusals

As EC2-IMDSD (`REGION_UNRESOLVED`, `AMBIGUOUS_RESOURCE`, `MULTI_INSTANCE_RESOURCE`, `REMOTE_MODULE`,
`ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS`), with `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`state` (engine).

### Provider source

`internal/service/ec2/ebs_snapshot_block_public_access.go` L30 (`UpdateWithoutTimeout` is the same Put as
create), L49-51 (`state`): no attribute is ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## S3-ACCT: S3 account-level public access block

- **Rule class:** `nimbus.rules.s3_account.S3AccountPublicAccessBlock`
- **Prowler check:** `s3_account_level_public_access_blocks`. `resources[0].name` is the account ID and
  `resources[0].uid` is `arn:aws:s3:us-east-1:123456789012:account` (observed in real Prowler 5.51.0 output). Prowler
  evaluates `ignore_public_acls` and `restrict_public_buckets`; an existing block only gets those two.
- **Match basis:** `SINGLETON`, account-level: **no region gate**. Findings from several Regions produce
  identical edits, which the engine deduplicates into one patch.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `aws_s3_account_public_access_block` | new `aws_s3_account_public_access_block.nimbus` in `nimbus_s3_account_pab.tf` (root) with **all four** flags `true` (`S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING`; since v0.9.0, as S3-PAB: the provider sends every flag on create, so an undeclared flag would be sent as `false` and reset a live `block_public_acls`/`block_public_policy`) | ADDITIVE, `remote_overwrite = true` |
| one in the root | `SetAttribute ignore_public_acls = true` and `SetAttribute restrict_public_buckets = true` (an attribute already `true` is a no-op, so only the missing flag is edited; `block_public_acls` and `block_public_policy` are left as declared) | IN_PLACE |
| both flags literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

Generated resource:

```hcl
resource "aws_s3_account_public_access_block" "nimbus" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

### Disruption

`CLIENT_IMPACT`. Account-wide: public ACLs are ignored and buckets with public policies become restricted for
every bucket in the account; with the new resource, new public ACLs and public bucket policies are also rejected
account-wide (`block_public_acls`, `block_public_policy`).

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: creating it writes the account-level public access block, whatever
was configured out of band; the provider's request carries all four booleans (`s3control/account_public_access_block.go`
update L142 at v6.74.0), which is why the generated resource declares all four. Destroying it later removes the
account-level block.

### Refusals

| Code | When |
|---|---|
| `AMBIGUOUS_RESOURCE` | an existing resource lives in a module or sets `provider`/`region` itself, or more than one is declared |
| `MULTI_INSTANCE_RESOURCE` | the existing resource uses `count`/`for_each` |
| `NON_LITERAL_ATTRIBUTE` | a flag to complete is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers a flag to complete (engine) |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | none is declared locally but a remote / skipped local module could declare one |
| `ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS` | the generated address or file already exists (engine) |

### Provider source

`internal/service/s3control/account_public_access_block.go` L61-70 (`ignore_public_acls`,
`restrict_public_buckets`: Optional, default `false`), update L142-150 sends all four booleans; only `account_id`
is ForceNew (L48).

### Migration path

None: every case is drop-in or refused.

---

## ELB-CZ: Classic load balancer cross-zone load balancing

- **Rule class:** `nimbus.rules.elb.ElbCrossZone`
- **Prowler check:** `elb_cross_zone_load_balancing_enabled`. `resources[0].name` is the load balancer name
  (`cfxv4-elb`) and `resources[0].uid` the load balancer ARN
  (`arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/cfxv4-elb`), observed in real Prowler 5.51.0
  output and equal to the Terraform `name` literal.
- **Match basis:** `LITERAL_NAME` on `aws_elb.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `cross_zone_load_balancing` literal `false` | `SetAttribute cross_zone_load_balancing = true` (reason `ELB_CROSS_ZONE_DISABLED`) | IN_PLACE |
| `cross_zone_load_balancing` absent (provider default `true`) | none: refused `DRIFT_DETECTED` | — |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. Traffic is distributed across the registered instances of all enabled Availability Zones.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `DRIFT_DETECTED` | `cross_zone_load_balancing` is absent: the provider default already passes, so the live setting differs from Terraform; apply or reconcile |
| `NON_LITERAL_ATTRIBUTE` | `cross_zone_load_balancing` is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | load balancer matching (§0) |

### Provider source

`internal/service/elb/load_balancer.go` L120-124 (`cross_zone_load_balancing`, default `true`, update L534-545);
only `name` and `name_prefix` are ForceNew (L226-238) and are never edited.

### Migration path

None: every case is drop-in or refused.

---

## ELB-DRAIN: Classic load balancer connection draining

- **Rule class:** `nimbus.rules.elb.ElbConnectionDraining`
- **Prowler check:** `elb_connection_draining_enabled`. `resources[0].name` / `uid` as ELB-CZ (observed in real
  Prowler 5.51.0 output).
- **Match basis:** as ELB-CZ.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `connection_draining` absent (provider default `false`) or literal `false` | `SetAttribute connection_draining = true` (inserted when absent; reason `ELB_CONNECTION_DRAINING_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. Deregistration waits up to `connection_draining_timeout` (default 300 s) for in-flight requests.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as ELB-CZ, plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for `connection_draining`
(engine). No `DRIFT_DETECTED`: the provider default `false` fails the check.

### Provider source

`internal/service/elb/load_balancer.go` L110-114 (`connection_draining`, default `false`, update L579-606): not
ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## ELB-DESYNC: Classic load balancer desync mitigation mode

- **Rule class:** `nimbus.rules.elb.ElbDesyncMode`
- **Prowler check:** `elb_desync_mitigation_mode`. `resources[0].name` / `uid` as ELB-CZ (observed in real
  Prowler 5.51.0 output).
- **Match basis:** as ELB-CZ.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `desync_mitigation_mode` any literal other than `"strictest"` / `"defensive"` (for example `"monitor"`) | `SetAttribute desync_mitigation_mode = "defensive"` (reason `ELB_DESYNC_MODE_MONITOR`) | IN_PLACE |
| absent (provider default `defensive`) | none: refused `DRIFT_DETECTED` | — |
| literal `"strictest"` or `"defensive"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |

### Disruption

`NONE`. `defensive` is AWS's default; non-compliant requests are blocked per the mode.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as ELB-CZ, plus `DRIFT_DETECTED` when `desync_mitigation_mode` is absent, and
`NON_LITERAL_ATTRIBUTE` / `IGNORED_BY_LIFECYCLE` for the attribute (engine).

### Provider source

`internal/service/elb/load_balancer.go` L125-128 (`desync_mitigation_mode`, default `defensive`, update
L534-545): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## ELBV2-DESYNC: ALB desync mitigation mode

- **Rule class:** `nimbus.rules.elbv2.AlbDesyncMode`
- **Prowler check:** `elbv2_desync_mitigation_mode`. `resources[0].name` is the load balancer name (`cfxv4-alb`)
  and `resources[0].uid` the load balancer ARN
  (`arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/cfxv4-alb/<id>`), observed in real
  Prowler 5.51.0 output and equal to the Terraform `name` literal. Prowler fails this check only when the mode is
  not `defensive`/`strictest` **and** `drop_invalid_header_fields` is false.
- **Match basis:** as ELB-DEL (`aws_lb`, `LITERAL_NAME` on `name`, or `STATE_ID`); Application type only, as
  ELB-HDR.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `load_balancer_type` absent or `"application"`; `desync_mitigation_mode` any literal other than `"strictest"` / `"defensive"` | `SetAttribute desync_mitigation_mode = "defensive"` (reason `ELBV2_DESYNC_MODE_MONITOR`) | IN_PLACE |
| `desync_mitigation_mode` absent (provider default `defensive`) | none: refused `DRIFT_DETECTED` | — |
| literal `"strictest"` or `"defensive"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |

### Disruption

`NONE`. This fix does not touch `drop_invalid_header_fields` (ELB-HDR does).

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `UNSUPPORTED_TERRAFORM_STRUCTURE` | `load_balancer_type` is a literal other than `application` (not an Application Load Balancer), besides the matching cases of §0 |
| `NON_LITERAL_ATTRIBUTE` | `load_balancer_type` (rule) or `desync_mitigation_mode` (engine) is an expression |
| `DRIFT_DETECTED` | `desync_mitigation_mode` is absent: the provider default already passes; apply or reconcile |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | load balancer matching (§0) |

### Provider source

`internal/service/elbv2/load_balancer.go` L152-158 (`desync_mitigation_mode`, Optional, default `defensive`,
application only), L944-948 (applied by `ModifyLoadBalancerAttributes` together with ELB-DEL's and ELB-HDR's
attributes): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## KIN-ENC: Kinesis stream encrypted at rest

- **Rule class:** `nimbus.rules.kinesis.KinesisEncryption`
- **Prowler check:** `kinesis_stream_encrypted_at_rest`. **Not observed on a real account** (the validation
  account's plan rejected Kinesis with `SubscriptionRequiredException`). Documented mapping:
  `resources[0].name` is the stream name and `resources[0].uid` the stream ARN.
- **Match basis:** `LITERAL_NAME` on `aws_kinesis_stream.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `encryption_type` literal `"KMS"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (`kms_key_id` is not examined) | — |
| `encryption_type` absent or another literal, `kms_key_id` absent or `""` | `SetAttribute encryption_type = "KMS"` and `SetAttribute kms_key_id` = the `kms_key_arn` parameter (`KIN-ENC`, else `default`) when set, else `"alias/aws/kinesis"` (inserted when absent; reason `KINESIS_STREAM_UNENCRYPTED`) | IN_PLACE |
| `encryption_type` absent or another literal, `kms_key_id` a non-empty literal | `SetAttribute encryption_type = "KMS"` only; the declared key is kept | IN_PLACE |

### Disruption

`CLIENT_IMPACT`. Notes:

- Without a declared `kms_key_id` the AWS-managed key `alias/aws/kinesis` is used (no key-policy control); declare
  a customer-managed `kms_key_id` yourself if you need one.
- The stream is `UPDATING` while encryption is applied (normally a few seconds, it can take minutes); reads and
  writes continue during the update.
- Encryption applies to records written once the stream is `ACTIVE`; it can take up to 5 seconds after that
  before all records written to the stream are encrypted.
- AWS allows applying a new KMS key to a stream 25 times in a rolling 24-hour period.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `NON_LITERAL_ATTRIBUTE` | `encryption_type` is an expression; or, when it is not `"KMS"`, `kms_key_id` is an expression (rule) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers an attribute to write (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | stream matching (§0) |

### Provider source

`internal/service/kinesis/stream.go` L143-149 (`encryption_type`, Optional, default `NONE`) and L155-158
(`kms_key_id`, Optional) at v6.74.0; update L495-535 calls `StartStreamEncryption` / `StopStreamEncryption`; only
`name` is ForceNew (L165-169) and is never edited.

### Migration path

None: every case is drop-in or refused.

---

## RDS-IAM: RDS IAM database authentication

- **Rule class:** `nimbus.rules.rds.RdsIamAuth`
- **Prowler check:** `rds_instance_iam_authentication_enabled`. `resources[0].name` is the DB instance identifier
  (`cfxv4-app`) and `resources[0].uid` the DB instance ARN
  (`arn:aws:rds:us-east-1:123456789012:db:cfxv4-app`), observed in real Prowler 5.51.0 output and equal to the
  Terraform `identifier` literal.
- **Match basis:** as RDS-DEL (`LITERAL_NAME` on `identifier` or `STATE_ID` (id or ARN) with `--state`). Prowler
  evaluates Aurora members for this check and reads the cluster-level setting, so an Aurora member resolves to its
  `aws_rds_cluster` (`iam_database_authentication_enabled` is a cluster setting: provider `rds/cluster.go`
  L330-333, updated in place at L1682-1683) and the cluster is edited; two members of one cluster yield one edit.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `iam_database_authentication_enabled` absent or literal `false` | `SetAttribute iam_database_authentication_enabled = true` (inserted when absent; reason `RDS_IAM_AUTH_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

The timing follows the edited resource's own `apply_immediately` (shared with RDS-BAK and RDS-CTAG,
`rules/base.py::apply_timing`): literal `true` (or `"true"`) → `NONE`, the change is applied during
`terraform apply`; absent or `false` → `MAINTENANCE_WINDOW`; an expression → `MAINTENANCE_WINDOW` (the higher of
the two), with a note.

### Disruption

`MAINTENANCE_WINDOW` (`NONE` with `apply_immediately = true`). IAM tokens are accepted in addition to passwords;
existing password logins keep working.
Nimbus never sets `apply_immediately`, so without it on the resource the change waits for the next maintenance window; until then
`terraform plan` keeps reporting the `update` and the live setting stays disabled (observed on the real instance:
after the apply the CLI showed `IAMDatabaseAuthenticationEnabled: false` with `true` in `PendingModifiedValues`;
with `apply_immediately = true` in the validation copy only, the setting became `true` and the Prowler check PASSed).

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as RDS-DEL for `aws_db_instance` (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`,
`MULTI_INSTANCE_RESOURCE`, `NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and
`IGNORED_BY_LIFECYCLE` for `iam_database_authentication_enabled` (engine).

### Provider source

`internal/service/rds/instance.go` L348-351 (`iam_database_authentication_enabled`, Optional, not ForceNew;
update L2696-2698 via `ModifyDBInstance` `EnableIAMDatabaseAuthentication`).

### Migration path

None: every case is drop-in or refused.

---

## RS-PUB: Redshift cluster not publicly accessible

- **Rule class:** `nimbus.rules.redshift.RedshiftNoPublicAccess`
- **Prowler check:** `redshift_cluster_public_access`. **Not observed on a real account** (the validation
  account's plan rejected Redshift with `OptInRequired`). Documented mapping: `resources[0].name` is the cluster
  identifier and `resources[0].uid` the cluster ARN. Prowler reports FAIL only when the flag, a public subnet and
  an open security group coincide; setting the flag to `false` makes it PASS.
- **Match basis:** `LITERAL_NAME` on `aws_redshift_cluster.cluster_identifier`, or `STATE_ID` (id or ARN) with
  `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `publicly_accessible` literal `true` | `SetAttribute publicly_accessible = false` (reason `REDSHIFT_PUBLICLY_ACCESSIBLE`) | IN_PLACE |
| `publicly_accessible` absent | `SetAttribute publicly_accessible = false`, inserted (since v0.9.0): the provider default is `false` only from v6.0.0 and `true` on v5, so an absent attribute proves nothing about the deployed value; a note says so | IN_PLACE |
| literal `false` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`CLIENT_IMPACT`. Clients outside the VPC lose connectivity to the cluster endpoint.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` / `IGNORED_BY_LIFECYCLE` for the attribute
(engine).

### Provider source

`internal/service/redshift/cluster.go` L339-343 (`publicly_accessible`, default `false` at v6.74.0; the default was
`true` before v6.0.0, provider CHANGELOG 6.0.0: "The `publicly_accessible` attribute now defaults to `false`"; update
L804-805): not ForceNew; only `cluster_identifier` is ForceNew (L107-117) and is never edited.

### Migration path

None: every case is drop-in or refused.

---

## RS-UPG: Redshift automatic version upgrades

- **Rule class:** `nimbus.rules.redshift.RedshiftVersionUpgrade`
- **Prowler check:** `redshift_cluster_automatic_upgrades`. **Not observed on a real account** (Redshift
  `OptInRequired`); documented mapping as RS-PUB.
- **Match basis:** as RS-PUB.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `allow_version_upgrade` literal `false` | `SetAttribute allow_version_upgrade = true` (reason `REDSHIFT_VERSION_UPGRADE_DISABLED`) | IN_PLACE |
| `allow_version_upgrade` absent (provider default `true`) | none: refused `DRIFT_DETECTED` | — |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`MAINTENANCE_WINDOW`. AWS applies version upgrades in the cluster's maintenance window.

### Remote-overwrite hazard

None.

### Refusals

As RS-PUB, for `allow_version_upgrade`.

### Provider source

`internal/service/redshift/cluster.go` L67-71 (`allow_version_upgrade`, default `true`, update L713-714): not
ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## EC-BAK: ElastiCache snapshot retention

- **Rule class:** `nimbus.rules.elasticache.ElasticacheBackup`
- **Prowler check:** `elasticache_redis_cluster_backup_enabled`. `resources[0].name` is the replication group ID
  (`cfxv4-rg`) and `resources[0].uid` the replication group ARN
  (`arn:aws:elasticache:us-east-1:123456789012:replicationgroup:cfxv4-rg`), observed in real Prowler 5.51.0 output
  and equal to the Terraform `replication_group_id` literal. The Prowler threshold defaults to 7 days.
- **Match basis:** `LITERAL_NAME` on `aws_elasticache_replication_group.replication_group_id`, or `STATE_ID` (id
  or ARN) with `--state`. A standalone `aws_elasticache_cluster` is not reported by this check and not matched.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `snapshot_retention_limit` absent, or a numeric literal (number or numeric string) from 0 to 6 | `SetAttribute snapshot_retention_limit = 7` (inserted when absent; reason `ELASTICACHE_BACKUP_DISABLED`) | IN_PLACE |
| numeric literal `>= 7` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`, never shortened (returned by the rule before any edit) | — |

### Disruption

`NONE`. Snapshot storage beyond the free allowance is billed.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `NON_LITERAL_ATTRIBUTE` | `snapshot_retention_limit` is an expression or not a numeric literal (rule) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | replication group matching (§0) |

### Provider source

`internal/service/elasticache/replication_group.go` L432-436 (`snapshot_retention_limit`, update L1230-1253): not
ForceNew; only `replication_group_id` is ForceNew (L397-400) and is never edited.

### Migration path

None: every case is drop-in or refused.

---

## EC-MINOR: ElastiCache automatic minor version upgrades

- **Rule class:** `nimbus.rules.elasticache.ElasticacheMinorUpgrade`
- **Prowler check:** `elasticache_redis_cluster_auto_minor_version_upgrades`. `resources[0].name` / `uid` as
  EC-BAK (observed in real Prowler 5.51.0 output).
- **Match basis:** as EC-BAK.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `auto_minor_version_upgrade` absent or literal `false` | `SetAttribute auto_minor_version_upgrade = true` (inserted when absent; reason `ELASTICACHE_MINOR_UPGRADE_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

No `DRIFT_DETECTED` for an absent attribute: `auto_minor_version_upgrade` is Optional and Computed without a
provider default (§ 0), so the live value is not implied by the configuration.

### Disruption

`MAINTENANCE_WINDOW`. AWS applies minor engine upgrades in the maintenance window.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as EC-BAK, plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`auto_minor_version_upgrade` (engine).

### Provider source

`internal/service/elasticache/replication_group.go` L108-113 (`auto_minor_version_upgrade`, Optional and
Computed nullable bool, update L1076-1079): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## DOC-BAK: DocumentDB cluster backup retention

- **Rule class:** `nimbus.rules.documentdb.DocDbBackup`
- **Prowler check:** `documentdb_cluster_backup_enabled`. **Not observed on a real account** (the validation
  account's plan rejected DocumentDB with `FreeTierRestrictionError`: engine type not available with free plan
  accounts). Documented mapping: `resources[0].name` is the cluster identifier and `resources[0].uid` the cluster
  ARN. The Prowler threshold defaults to 7 days.
- **Match basis:** `LITERAL_NAME` on `aws_docdb_cluster.cluster_identifier`, or `STATE_ID` (id or ARN) with
  `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `backup_retention_period` absent (provider default `1`), or a numeric literal (number or numeric string) below 7 | `SetAttribute backup_retention_period = 7` (inserted when absent; reason `DOCDB_BACKUP_RETENTION_SHORT`) | IN_PLACE |
| numeric literal `>= 7` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`, never shortened (returned by the rule before any edit) | — |

### Disruption

`NONE`. Retention is only lengthened, to 7 days; an already longer declared value is never shortened. Backup
storage beyond the cluster size is billed.

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `NON_LITERAL_ATTRIBUTE` | `backup_retention_period` is an expression or not a numeric literal (rule) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |
| `AMBIGUOUS_RESOURCE` / `UNSUPPORTED_TERRAFORM_STRUCTURE` / `NO_MATCHING_RESOURCE` / `REMOTE_MODULE` / `MULTI_INSTANCE_RESOURCE` | cluster matching (§0) |

### Provider source

`internal/service/docdb/cluster.go` L86-91 (`backup_retention_period`, default `1`, update L822-823): not
ForceNew; only `cluster_identifier` is ForceNew (L92-96) and is never edited.

### Migration path

None: every case is drop-in or refused.

---

## DOC-DEL: DocumentDB cluster deletion protection

- **Rule class:** `nimbus.rules.documentdb.DocDbDeletionProtection`
- **Prowler check:** `documentdb_cluster_deletion_protection`. **Not observed on a real account**
  (`FreeTierRestrictionError`); documented mapping as DOC-BAK.
- **Match basis:** as DOC-BAK.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection` absent or literal `false` | `SetAttribute deletion_protection = true` (inserted when absent; reason `DOCDB_DELETION_PROTECTION_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. As RDS-DEL: any later Terraform destroy or replacement of this cluster fails until `deletion_protection`
is set back to `false`.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as DOC-BAK, plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for `deletion_protection`
(engine).

### Provider source

`internal/service/docdb/cluster.go` L129-132 (`deletion_protection`, update L830-831): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## NEP-BAK: Neptune cluster backup retention

- **Rule class:** `nimbus.rules.neptune.NeptuneBackup`
- **Prowler check:** `neptune_cluster_backup_enabled`. **Not observed on a real account** (the validation
  account's plan rejected Neptune with `FreeTierRestrictionError`: engine type not available with free plan
  accounts). Documented mapping: the Prowler check sets the resource ID to the cluster name, which is the
  DB cluster identifier, so `resources[0].name` is the cluster identifier and `resources[0].uid` the cluster
  ARN. The Prowler threshold defaults to 7 days.
- **Match basis:** `LITERAL_NAME` on `aws_neptune_cluster.cluster_identifier`, or `STATE_ID` (id or ARN) with
  `--state`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `backup_retention_period` absent (provider default `1`), or a numeric literal (number or numeric string) below 7 | `SetAttribute backup_retention_period = 7` (inserted when absent; reason `NEPTUNE_BACKUP_RETENTION_SHORT`) | IN_PLACE |
| numeric literal `>= 7` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`, never shortened (returned by the rule before any edit) | — |

### Disruption

`NONE`. Retention is only lengthened, to 7 days; an already longer declared value is never shortened. Backup
storage beyond the cluster size is billed.

### Remote-overwrite hazard

None.

### Refusals

As DOC-BAK (`NON_LITERAL_ATTRIBUTE` for a non-numeric `backup_retention_period`, `IGNORED_BY_LIFECYCLE`, and the
matching refusals of §0 for `aws_neptune_cluster`).

### Provider source

`internal/service/neptune/cluster.go` L97-102 (`backup_retention_period`, default `1`, update L656-657): not
ForceNew; only `cluster_identifier` is ForceNew (L103-107) and is never edited.

### Migration path

None: every case is drop-in or refused.

---

## NEP-DEL: Neptune cluster deletion protection

- **Rule class:** `nimbus.rules.neptune.NeptuneDeletionProtection`
- **Prowler check:** `neptune_cluster_deletion_protection`. **Not observed on a real account**
  (`FreeTierRestrictionError`); documented mapping as NEP-BAK.
- **Match basis:** as NEP-BAK.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection` absent or literal `false` | `SetAttribute deletion_protection = true` (inserted when absent; reason `NEPTUNE_DELETION_PROTECTION_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

### Disruption

`NONE`. As RDS-DEL: any later Terraform destroy or replacement of this cluster fails until `deletion_protection`
is set back to `false`.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as NEP-BAK, plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for `deletion_protection`
(engine).

### Provider source

`internal/service/neptune/cluster.go` L131-134 (`deletion_protection`, update L664-665): not ForceNew.

### Migration path

None: every case is drop-in or refused.

---

## AMI-BPA: AMI public sharing blocked

- **Rule class:** `nimbus.rules.ec2_account.AmiBlockPublicAccess`
- **Prowler check:** `ec2_ami_account_block_public_access` (severity Medium). The check overrides the resource:
  `resources[0].name` is the account ID and `resources[0].uid` an account ARN
  (`arn:aws:ec2:<region>:<account>:account`), one finding per audited Region (Prowler 5.51.0
  `ec2_service.py` L623-635). FAIL when the Region's state is not `block-new-sharing` (the API returns `unblocked`).
  New accounts and accounts without public AMIs since 2023-07-15 default to enabled, so a FAIL means the account has
  or had public AMIs.
- **Match basis:** `SINGLETON` per Region, region-gated exactly like EBS-SNAP (literal default root provider region
  equal to the finding region; § 0). Never by name.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `aws_ec2_image_block_public_access` | new `aws_ec2_image_block_public_access.nimbus` in `nimbus_ec2_ami_bpa.tf` (root) (`AMI_PUBLIC_SHARING_ALLOWED`) | ADDITIVE, `remote_overwrite = true` |
| one in the root with `state = "unblocked"` (or any literal other than `"block-new-sharing"`) | `SetAttribute state = "block-new-sharing"` | IN_PLACE |
| literal `state = "block-new-sharing"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine); a FAIL then means drift | — |

Generated resource:

```hcl
resource "aws_ec2_image_block_public_access" "nimbus" {
  state = "block-new-sharing"
}
```

`state` is Required, so there is no provider default and no `DRIFT_DETECTED` case.

### Disruption

`CLIENT_IMPACT` (consistent with EBS-SNAP). Only new public sharing of AMIs is blocked: AWS documents that AMIs
that are already public remain public, so nothing running breaks, but pipelines that publish AMIs publicly fail
afterwards. AWS can take up to 10 minutes to apply the setting (the provider waits, update timeout 10 minutes).

### Remote-overwrite hazard

`remote_overwrite = true` for the new resource: creating it sets the Region's AMI block state whatever was
configured out of band. Destroying it later does **not** unblock sharing: the provider's delete is a no-op.

### Refusals

As EBS-SNAP (`REGION_UNRESOLVED`, `AMBIGUOUS_RESOURCE`, `MULTI_INSTANCE_RESOURCE`, `REMOTE_MODULE`,
`ADDRESS_COLLISION` / `GENERATED_FILE_EXISTS`), with `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for `state`
(engine).

### Provider source

`internal/service/ec2/ec2_image_block_public_access.go` (terraform-provider-aws `main`): L41-42 create and update
are the same Put function (body L61), L43 delete is a no-op, L51-55 `state` Required and not ForceNew, L68-72
`EnableImageBlockPublicAccess` for `block-new-sharing`. The resource is not importable. v5.100.0 has the same
behaviour (schema L37-41, update/delete L29-30; the v5 id is the Region).

### Migration path

None: every case is drop-in or refused.

### Real-account validation

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): with the
account's setting at `unblocked`, the real Prowler 5.51.0 finding (`resources[0].name` = the account id) matched as a
region singleton, `terraform plan` created `aws_ec2_image_block_public_access.nimbus` (`verify-plan` PASS), the
apply set `block-new-sharing` and the rescan reported PASS. As documented, `terraform destroy` left the setting
enabled (the provider's delete is a no-op).

---

## SUB-PUB: Subnet does not auto-assign public IPs

- **Rule class:** `nimbus.rules.vpc_subnet.SubnetPublicIp`
- **Prowler check:** `vpc_subnet_no_public_ip_by_default` (severity High). `resources[0].name` is the subnet id
  (`subnet-...`; Prowler's `resource_id` prefers the model `id` over the `Name` tag) and `resources[0].uid` the
  subnet ARN. FAIL when the subnet's `MapPublicIpOnLaunch` is true. Prowler iterates only subnets in use (at least
  one network interface) unless `--scan-unused-services` is set. Default-VPC subnets are also flagged.
- **Match basis:** `STATE_ID` only: an `aws_subnet` in `--state` whose `values.id` or `values.arn` equals the
  finding's resource uid or name exactly. The configuration never holds the subnet id, so without `--state` the
  finding is refused `STATE_REQUIRED`. `aws_default_subnet` is never matched (`NO_MATCHING_RESOURCE`).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| literal `map_public_ip_on_launch = true` | `SetAttribute map_public_ip_on_launch = false` | IN_PLACE |
| literal `false` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |
| attribute absent | refused `DRIFT_DETECTED` (D35): the provider default (false) already passes, so the live subnet differs from Terraform | — |

### Disruption

`CLIENT_IMPACT`. A subnet that assigns public IPs is usually an intentional public subnet. After the change,
instances launched afterwards (Auto Scaling replacements, new instances) get no public IPv4 address unless the launch
sets `associate_public_ip_address = true`; workloads relying on the subnet default lose internet reachability.
Running instances keep their addresses. The change is immediate (`ModifySubnetAttribute`).

### Remote-overwrite hazard

None.

### Refusals

| Code | When |
|---|---|
| `STATE_REQUIRED` | no `--state` was given |
| `NO_MATCHING_RESOURCE` | no `aws_subnet` in state carries the id/ARN (also a Default-VPC `aws_default_subnet`), or its state address is not declared |
| `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` | the state address lives in a non-local / unfollowed module |
| `AMBIGUOUS_RESOURCE` | several state resources carry the identifier |
| `MULTI_INSTANCE_RESOURCE` | the state address is indexed (`count`/`for_each`), or the declaration uses them (engine) |
| `DRIFT_DETECTED` | `map_public_ip_on_launch` is not declared |
| `NON_LITERAL_ATTRIBUTE` | the attribute is an expression (engine) |
| `IGNORED_BY_LIFECYCLE` | `lifecycle.ignore_changes` covers the attribute (engine) |

A subnet in a local module instantiated once is patched inside the module; one instantiated several times becomes
a `SHARED_MODULE` migration guide (engine).

### Provider source

`internal/service/ec2/vpc_subnet.go` (terraform-provider-aws `main`): L165-169 `map_public_ip_on_launch` Optional,
`Default: false`, not ForceNew; update L335 with `HasChange` L394-396 calling `modifySubnetMapPublicIPOnLaunch`
(L741-752, `ModifySubnetAttribute`). ForceNew attributes (`vpc_id`, `cidr_block`, `availability_zone`,
`availability_zone_id`) are never written. v5.100.0: schema L130-134, update L292, `HasChange` L344-345.

### Migration path

None beyond the shared-module guide.

### Real-account validation

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): the managed subnet (state id match) was
rewritten in place (`verify-plan` PASS) and the rescan passed. Observed: with `--scan-unused-services` Prowler also
flags the six subnets of the account's default VPC (`in_use: false`); they are not in Terraform state and were
refused `NO_MATCHING_RESOURCE`, never guessed.

---

## COG-DEL: Cognito user pool deletion protection

- **Rule class:** `nimbus.rules.cognito.CognitoDeletionProtection`
- **Prowler check:** `cognito_user_pool_deletion_protection_enabled` (severity medium, resource type `Other`).
  Prowler 5.51.0 sets `resources[0].name` to the **user pool id** (`us-east-1_AbCdEf123`, not the pool `name`) and
  `resources[0].uid` to the pool ARN. FAIL when `DeletionProtection != "ACTIVE"` (the service defaults an absent
  value to `INACTIVE`). **Validated in a maintainer-run test on a real account** (see Validation status).
- **Match basis:** `STATE_ID` only: `--state` with the pool's `id` (or `arn`) matches `aws_cognito_user_pool`.
  Without `--state` the finding is refused with `STATE_REQUIRED` (the Terraform `name` can never equal the pool
  id); a state entry whose id/ARN differs, or whose address is not declared, is `NO_MATCHING_RESOURCE`. No fuzzy
  matching.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `deletion_protection` absent (the provider default is `INACTIVE`, so this is not drift) or literal `"INACTIVE"` | `SetAttribute deletion_protection = "ACTIVE"` (inserted when absent; reason `COGNITO_DELETION_PROTECTION_OFF`) | IN_PLACE |
| literal `"ACTIVE"` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| any other literal | refused `UNSUPPORTED_TERRAFORM_STRUCTURE` | — |

### Disruption

`NONE`. Note emitted with the proposal: while `ACTIVE`, a later `terraform destroy` or a replacement of the pool
fails until `deletion_protection` is set back to `INACTIVE` and applied. (The AWS CLI/SDK default is inactive;
the console activates it for new pools.)

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`STATE_REQUIRED`, `NO_MATCHING_RESOURCE`, `AMBIGUOUS_RESOURCE`,
`MULTI_INSTANCE_RESOURCE`, `REMOTE_MODULE`, `MODULE_NOT_FOLLOWED`), plus `NON_LITERAL_ATTRIBUTE` for an expression,
`IGNORED_BY_LIFECYCLE` (engine) and `UNSUPPORTED_TERRAFORM_STRUCTURE` for an unexpected literal. A pool inside a
module directory that is instantiated more than once becomes a `SHARED_MODULE` guide.

### Provider source

`internal/service/cognitoidp/user_pool.go` L151-156 (`deletion_protection`: Optional, `Default: INACTIVE`, not
ForceNew, no Computed); update: L1065 (`HasChanges` list) and L1107-1109 (`UpdateUserPool`). Prowler:
`prowler/providers/aws/services/cognito/cognito_service.py` (`_describe_user_pools`, default `INACTIVE` L82-83).

### Migration path

None: every case is drop-in or refused.

### Validation status

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): the real finding's `resources[0].name` was the
pool id (state match), the update was in place (`verify-plan` PASS) and the rescan passed. Observed: with the
protection active, `terraform destroy` failed (`DeleteUserPool`: "deletion protection is activated") until it was set
back to `INACTIVE`, exactly the note emitted with the proposal.

---

## COG-PWD: Cognito user pool password policy

- **Rule class:** `nimbus.rules.cognito.CognitoPasswordPolicy` (one `PerFindingRule`; five checks)
- **Prowler checks:** `cognito_user_pool_password_policy_lowercase`, `cognito_user_pool_password_policy_uppercase`,
  `cognito_user_pool_password_policy_number`, `cognito_user_pool_password_policy_symbol`,
  `cognito_user_pool_password_policy_minimum_length_14` (severity medium; the 14 threshold is hard-coded in
  Prowler). `resources[0].name` is the user pool id, `resources[0].uid` the pool ARN, as COG-DEL. FAIL when the
  flag is falsy, when `minimum_length < 14`, or when no policy exists (Prowler defaults missing values to
  `False` / `0`). **Validated in a maintainer-run test on a real account** (see Validation status).
- **Match basis:** `STATE_ID` only (as COG-DEL): `STATE_REQUIRED` without `--state`, exact id/ARN with it.

### Edits

Each finding yields one `SetAttribute` on `password_policy.<attribute>`. Several findings on one pool produce
edits with different paths that the patcher merges into one hunk set; identical edits are deduplicated.

| Check | Attribute | Fix | Compliant literal (NO_CHANGE) | Reason |
|---|---|---|---|---|
| `_lowercase` | `require_lowercase` | `true` | `true` / `"true"` | `COGNITO_PASSWORD_LOWERCASE_OFF` |
| `_uppercase` | `require_uppercase` | `true` | `true` / `"true"` | `COGNITO_PASSWORD_UPPERCASE_OFF` |
| `_number` | `require_numbers` | `true` | `true` / `"true"` | `COGNITO_PASSWORD_NUMBER_OFF` |
| `_symbol` | `require_symbols` | `true` | `true` / `"true"` | `COGNITO_PASSWORD_SYMBOL_OFF` |
| `_minimum_length_14` | `minimum_length` | `14` | any integer ≥ 14 (also `"20"`): never shortened | `COGNITO_PASSWORD_TOO_SHORT` |

| Terraform declares | Result |
|---|---|
| exactly one literal `password_policy { }` block, attribute absent / `false` / below 14 / `null` | `SetAttribute` (inserted when absent), IN_PLACE |
| attribute already compliant | `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` |
| no `password_policy` block, `password_policy = {…}` attribute form, `dynamic "password_policy"`, several blocks | refused `UNSUPPORTED_TERRAFORM_STRUCTURE` |
| attribute is an expression | refused `NON_LITERAL_ATTRIBUTE` |
| attribute literal of an unusable type (`"many"`, `true` for the length, `"yes"` for a flag) | refused `UNSUPPORTED_TERRAFORM_STRUCTURE` |

The rule never creates a missing `password_policy` block, although the patcher could write one: the provider
sends every attribute of a declared block (an undeclared boolean is sent as `false`), so a new block holding a
single attribute could silently weaken the other settings of the live policy. The block is also Optional+Computed,
so an absent block says nothing about the live policy and no drift refusal is made.

### Disruption

`NONE`. Existing passwords stay valid; the policy applies only when a password is set or changed later (note
emitted with each proposal). The provider already sends the whole policy on update.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 and COG-DEL, plus those in the table above and `IGNORED_BY_LIFECYCLE` (engine,
`lifecycle.ignore_changes` naming the attribute or the block), `MULTI_INSTANCE_RESOURCE` for `count`/`for_each`
and `SHARED_MODULE` guides for a module directory instantiated more than once.

### Provider source

`internal/service/cognitoidp/user_pool.go` L403-445 (`password_policy`: Optional+Computed block, MaxItems 1;
`minimum_length` Optional `IntBetween(6,99)`, `require_lowercase`/`require_numbers`/`require_symbols`/
`require_uppercase` Optional bool; no default, none ForceNew); expansion L1808-1838 (every key of a declared block
is sent); update: L1072 (`HasChanges` list) and L1159. Prowler: `cognito/cognito_service.py` L56-100.

### Migration path

None: every case is drop-in or refused.

### Validation status

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): all five checks failed for a pool whose
`password_policy` block set the minimum length to 8 and every flag to `false`; the block was rewritten in place as a
unit together with COG-DEL (`verify-plan` PASS) and all five rescans passed.

---

## SNS-ENC: SNS topic encryption at rest

- **Rule class:** `nimbus.rules.sns.SnsEncryption`
- **Prowler check:** `sns_topics_kms_encryption_at_rest_enabled` (severity high). The `Topic` service model has no
  `id`, so `resources[0].name` is the topic name (last ARN segment, `.fifo` suffix included for FIFO topics) and
  `uid` is the topic ARN; the name equals the Terraform `name` literal. FAIL when the topic's `KmsMasterKeyId` is
  empty (`not topic.kms_master_key_id`); any non-empty value passes.
- **Match basis:** `LITERAL_NAME` on `aws_sns_topic.name`, or `STATE_ID` (id or ARN) with `--state`. A topic
  declared with `name_prefix` or a computed `name` follows the shared refusal
  (`UNSUPPORTED_TERRAFORM_STRUCTURE`: pass `--state`).

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `kms_master_key_id` absent or `""`, the `kms_key_arn` parameter set (`SNS-ENC`, else `default`) | `SetAttribute kms_master_key_id = "<arn>"` (reason `SNS_TOPIC_UNENCRYPTED`) | IN_PLACE |
| `kms_master_key_id` absent or `""`, no parameter, no AWS service publisher in the configuration | `SetAttribute kms_master_key_id = "alias/aws/sns"` (reason `SNS_TOPIC_UNENCRYPTED`) | IN_PLACE |
| `kms_master_key_id` absent or `""`, no parameter, and an `aws_cloudwatch_metric_alarm` (`alarm_actions`, `ok_actions`, `insufficient_data_actions`), `aws_s3_bucket_notification` (`topic.topic_arn`) or `aws_cloudwatch_event_target` (`arn`) references the topic (a reference in the topic's module, or its literal ARN) | none: refused `PARAMETER_REQUIRED` (since v0.9.0): those publishers cannot use `alias/aws/sns`, so the fallback would silently stop their messages | — |
| any other non-empty literal (the user already chose a key) | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| expression | refused `NON_LITERAL_ATTRIBUTE` | — |

The attribute has no provider default, so an absent attribute means "unencrypted" and is inserted (not drift).

### Disruption

`CLIENT_IMPACT`. AWS service publishers (CloudWatch alarms, EventBridge, S3 event notifications, RDS, Redshift,
DynamoDB, SES, Inspector, DMS, ...) cannot publish to a topic encrypted with the AWS-managed key
`alias/aws/sns`, because its key policy cannot be edited; the alarm then fails with "CloudWatch Alarms does not
have authorization to access the SNS topic encryption key" and alerts can be lost silently. Publishers need
`kms:GenerateDataKey*` and `kms:Decrypt`; subscribers need no change; messages published earlier are not
re-encrypted. A customer-managed key is the alternative for topics that service publishers use (AWS: "Enable
compatibility between event sources from AWS services and encrypted topics",
`docs.aws.amazon.com/sns/latest/dg/sns-key-management.html`; re:Post `cloudwatch-configure-alarm-sns`).

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0, plus `PARAMETER_REQUIRED` (AWS service publishers without a configured key, see Edits),
`NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` (`lifecycle.ignore_changes` covers `kms_master_key_id`),
`MULTI_INSTANCE_RESOURCE` (`count`/`for_each`). A module called more than once becomes a `SHARED_MODULE` migration
guide. Publishers Nimbus cannot see (outside the analyzed root, or RDS, SES and other event sources) are covered by
the note only.

### Provider source

`internal/service/sns/topic.go` L118-121 at v6.74.0 (`kms_master_key_id`: Optional, no Computed, no Default, not
ForceNew), update L328 (`putTopicAttributes`); ForceNew: `name`/`name_prefix` L143-156, `fifo_topic` L82-87.

### Real-account validation

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): the real finding's name was the topic name
(literal match), `kms_master_key_id = "alias/aws/sns"` was applied in place (`verify-plan` PASS) and the rescan
passed. Publisher behaviour (CloudWatch alarms and other AWS services) was not exercised.

### Migration path

None: every case is drop-in or refused.

---

## CB-S3ENC: CodeBuild S3 log encryption

- **Rule class:** `nimbus.rules.codebuild.CodeBuildS3LogsEncryption`
- **Prowler check:** `codebuild_project_s3_logs_encrypted` (severity low). The `Project` service model has no
  `id`, so `resources[0].name` is the project name (equals the Terraform `name` literal) and `uid` is the project
  ARN. Prowler evaluates only projects whose S3 logs are enabled; FAIL when `encryptionDisabled` is true.
- **Match basis:** `LITERAL_NAME` on `aws_codebuild_project.name`, or `STATE_ID` (id or ARN) with `--state`.

### Edits

The edit path is nested two blocks deep, `logs_config.s3_logs.encryption_disabled`, and is attempted only when the
`logs_config` block and its `s3_logs` block each exist exactly once as literal blocks.

| Terraform declares | Edit | Impact |
|---|---|---|
| `encryption_disabled = true` | `SetAttribute logs_config.s3_logs.encryption_disabled = false` (reason `CODEBUILD_S3_LOGS_UNENCRYPTED`) | IN_PLACE |
| `encryption_disabled = false` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| attribute absent inside the existing `s3_logs` block | refused `DRIFT_DETECTED`: the provider default (`false`) already passes, so the live project differs from Terraform | — |
| `logs_config` or `s3_logs` absent, repeated or `dynamic` | refused `UNSUPPORTED_TERRAFORM_STRUCTURE` | — |
| expression or non-boolean literal | refused `NON_LITERAL_ATTRIBUTE` | — |

### Disruption

`NONE` when the project declares no `encryption_key`: logs are encrypted with the AWS-managed S3 key by default
(`API_S3LogsConfig.html`, `security-encryption.html`). When the project declares `encryption_key` (any
expression) the result is `CLIENT_IMPACT` and the note says the CodeBuild service role needs access to that key,
otherwise log uploads fail.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0, plus `NON_LITERAL_ATTRIBUTE`, `IGNORED_BY_LIFECYCLE` (`lifecycle.ignore_changes`
covers `logs_config`), `MULTI_INSTANCE_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE` (block shape, above) and
`DRIFT_DETECTED`. A module called more than once becomes a `SHARED_MODULE` migration guide.

### Provider source

`internal/service/codebuild/project.go`: `logs_config` L404, `s3_logs` L434 (`SuppressMissingOptionalConfigurationBlock`
L460), `encryption_disabled` L445-449 (Optional, Default false, not ForceNew), update L1129-1131 (`UpdateProject`
with `LogsConfig`); `name` ForceNew L469-473.

### Real-account validation

Validated in a maintainer-run test on a real account (`fixtures/*/real_v06*`): the real finding's name was the project
name (literal match), `encryption_disabled = true` was rewritten to `false` in place (`verify-plan` PASS) and the
rescan passed.

### Migration path

None: every case is drop-in or refused.

---

## NEP-TAG: Neptune copy tags to snapshots

- **Rule class:** `nimbus.rules.neptune.NeptuneCopyTags`
- **Prowler check:** `neptune_cluster_copy_tags_to_snapshots` (note the trailing `s`; severity low). **Not observed on
  a real account** (the validation account's plan rejected Neptune with `FreeTierRestrictionError`); offline only,
  not validated against a real account. Documented mapping (Prowler 5.51.0 source): unlike NEP-BAK and NEP-DEL this
  check does **not** override `resource_id`, so `resources[0].name` is the cluster resource id
  (`DbClusterResourceId`, `cluster-XXXX…`), not the identifier, and `resources[0].uid` is the cluster ARN. The Prowler
  service lists only `Engine=neptune` clusters; the check FAILs when `CopyTagsToSnapshot` is false.
- **Match basis:** `STATE_ID` only: `match_resource(…, "aws_neptune_cluster", None)`. The state `values.id` of an
  `aws_neptune_cluster` is its cluster **identifier**, not the resource id Prowler reports as the name, so in practice
  only the finding's ARN (`uid`) matches the state `values.arn`. Without `--state` the result is `STATE_REQUIRED`,
  even if a literal `cluster_identifier` is declared, because the finding's name is not the identifier. No fuzzy or
  prefix matching.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `copy_tags_to_snapshot` absent (no provider default, so the live value is false) or literal `false` | `SetAttribute copy_tags_to_snapshot = true` (inserted when absent; reason `NEPTUNE_COPY_TAGS_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

An absent attribute is inserted, not refused as drift: the provider has no default, so a FAIL is consistent with the
declared configuration.

### Disruption

`NONE`, as the other Neptune rules. AWS `ModifyDBCluster` (Neptune): "The `ApplyImmediately` parameter only affects
`NewDBClusterIdentifier` values … All other changes are applied immediately". Only snapshots created after the change
inherit the cluster tags; existing snapshots keep theirs.

### Remote-overwrite hazard

None.

### Refusals

`STATE_REQUIRED` (no `--state`), `NO_MATCHING_RESOURCE` (no state resource carries the id/ARN, or the state address
is not declared), `AMBIGUOUS_RESOURCE` (two state resources carry the identifier), `MULTI_INSTANCE_RESOURCE`
(state instance with `count`/`for_each`), `REMOTE_MODULE` / `MODULE_NOT_FOLLOWED` as §0, plus
`NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for `copy_tags_to_snapshot` (engine). A cluster in a local module
that is instantiated more than once becomes a migration guide (`SHARED_MODULE`).

### Provider source

`internal/service/neptune/cluster.go` L127-130 (`copy_tags_to_snapshot`: Optional bool, no `Default`, no `Computed`,
not ForceNew); update handling L648 (`HasChangesExcept`) and L660-662 (`CopyTagsToSnapshot`). The ForceNew attributes
of the resource (`availability_zones`, `cluster_identifier`, `cluster_identifier_prefix`, `engine`, …) are not
touched.

### Migration path

None: every case is drop-in or refused.

---

## RDS-CTAG: RDS cluster copy tags to snapshots

- **Rule class:** `nimbus.rules.rds.RdsClusterCopyTags`
- **Prowler check:** `rds_cluster_copy_tags_to_snapshots` (severity low). **Not observed on a real account** (the
  validation account's plan rejected Aurora); offline only, not validated against a real account. Documented mapping
  (Prowler 5.51.0 `rds_service.py` `_describe_db_clusters`): `resources[0].name` is the `DBClusterIdentifier` and
  `resources[0].uid` the cluster ARN; the check FAILs when `copy_tags_to_snapshot` is false. The only engine filter is
  `engine != "docdb"`, so Aurora, Multi-AZ clusters **and Neptune clusters** are listed.
- **Match basis:** as RDS-CDEL: `LITERAL_NAME` on `aws_rds_cluster.cluster_identifier`, or `STATE_ID` (id or ARN) with
  `--state` (optional). A Neptune cluster is declared as `aws_neptune_cluster`, never matches `aws_rds_cluster` and is
  refused `NO_MATCHING_RESOURCE`, with or without state; it is handled by NEP-TAG through its own check.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `copy_tags_to_snapshot` absent (provider default `false` fails the check) or literal `false` | `SetAttribute copy_tags_to_snapshot = true` (inserted when absent; reason `RDS_CLUSTER_COPY_TAGS_DISABLED`) | IN_PLACE |
| literal `true` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` (engine) | — |

The provider default (`false`) fails the check, so an absent attribute is consistent with the FAIL and is inserted
(not a drift refusal).

### Disruption

`MAINTENANCE_WINDOW`, or `NONE` when the cluster declares `apply_immediately = true` (as RDS-IAM; an
expression counts as `MAINTENANCE_WINDOW`). AWS documents no outage for this change (Aurora modification table: "An outage doesn't
occur during this change"; `ModifyDBCluster` `CopyTagsToSnapshot` is valid for Aurora and Multi-AZ DB clusters).
Whether the cluster-level change is applied immediately when `apply_immediately = false` is **not verified** for
this attribute (AWS says only that most modifications can be applied immediately or in the next maintenance window),
so the rule follows the RDS-IAM convention for cluster-level modifications: Nimbus never sets `apply_immediately`,
the change may wait for the next maintenance window, `terraform plan` may keep reporting the `update` until then and
the live setting stays disabled. RDS-CDEL uses `NONE` only because AWS documents that deletion protection ignores
`apply_immediately`; no such statement exists for `copy_tags_to_snapshot`. (Instance-level RDS-TAGS stays `NONE`.)
Only snapshots created after the change inherit the cluster tags; existing snapshots keep theirs.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0 (`AMBIGUOUS_RESOURCE`, `UNSUPPORTED_TERRAFORM_STRUCTURE`, `MULTI_INSTANCE_RESOURCE`,
`NO_MATCHING_RESOURCE`, `REMOTE_MODULE`), plus `NON_LITERAL_ATTRIBUTE` and `IGNORED_BY_LIFECYCLE` for
`copy_tags_to_snapshot` (engine). A cluster in a local module instantiated more than once becomes a migration
guide (`SHARED_MODULE`) when matched through state; by literal name two instances are `AMBIGUOUS_RESOURCE`.

### Provider source

`internal/service/rds/cluster.go` L173-177 (`copy_tags_to_snapshot`: Optional bool, `Default: false`, not ForceNew);
update in `resourceClusterUpdate` (L1527), `HasChange("copy_tags_to_snapshot")` at L1603-1605. `apply_immediately`
documented at L95.

### Migration path

None: every case is drop-in or refused.

---

## CWL-KMS: CloudWatch log group KMS encryption

- **Rule class:** `nimbus.rules.cloudwatch.CloudWatchLogKms`
- **Prowler check:** `cloudwatch_log_group_kms_encryption_enabled`. `resources[0].name` is the log group name (as for
  CWL-RET). **Offline-validated only**: not run on a real account.
- **Match basis:** `LITERAL_NAME` on `aws_cloudwatch_log_group.name`, or `STATE_ID` (id or ARN) with `--state`
  (optional).
- **Parameter:** `[parameters.kms_key_arn]` `CWL-KMS` (else `default`); missing → `PARAMETER_REQUIRED`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `kms_key_id` absent or `""` | `SetAttribute kms_key_id = "<arn>"` (reason `CLOUDWATCH_LOG_GROUP_UNENCRYPTED`) | IN_PLACE |
| any other non-empty literal (the user already chose a key) | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| expression | refused `NON_LITERAL_ATTRIBUTE` | — |

### Disruption

`CLIENT_IMPACT`. Notes carried on the result: the key policy must authorize `logs.<region>.amazonaws.com`, scoped by
`kms:EncryptionContext:aws:logs:arn`, otherwise the association fails; the association can take up to five minutes;
only newly ingested data is encrypted with the key; revoking or deleting the key makes the encrypted logs
unreadable.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0, plus `PARAMETER_REQUIRED`, `NON_LITERAL_ATTRIBUTE`, `IGNORED_BY_LIFECYCLE`
(`lifecycle.ignore_changes` covers `kms_key_id`) and `MULTI_INSTANCE_RESOURCE`. A module called more than once
becomes a `SHARED_MODULE` migration guide.

### Provider source

`internal/service/logs/group.go` L57-60 (`kms_key_id`: Optional, not ForceNew), update L233-252 (association through
`AssociateKmsKey` / `DisassociateKmsKey`); `impact.IN_PLACE` gains `aws_cloudwatch_log_group` `("kms_key_id",)`.

### Real-account validation

None (offline-validated only).

### Migration path

None: every case is drop-in or refused.

---

## CT-KMS: CloudTrail log encryption with a KMS key

- **Rule class:** `nimbus.rules.cloudtrail.CloudTrailKms`
- **Prowler check:** `cloudtrail_kms_encryption_enabled`. `resources[0].name` is the trail name and `uid` the trail
  ARN. **Offline-validated only**.
- **Match basis:** `LITERAL_NAME` on `aws_cloudtrail.name`, or `STATE_ID` (id or ARN) with `--state` (optional).
- **Parameter:** `[parameters.kms_key_arn]` `CT-KMS` (else `default`); missing → `PARAMETER_REQUIRED`. The key's Region
  is **not** validated: a trail's key belongs in the log bucket's Region, which Nimbus does not read.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| `kms_key_id` absent or `""` | `SetAttribute kms_key_id = "<arn>"` (reason `CLOUDTRAIL_UNENCRYPTED`) | IN_PLACE |
| any other non-empty literal | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| expression | refused `NON_LITERAL_ATTRIBUTE` | — |

### Disruption

`CLIENT_IMPACT`. Notes: the key policy must allow `cloudtrail.amazonaws.com` (`kms:GenerateDataKey*`,
`kms:DescribeKey`); readers of the log files need `kms:Decrypt`; a wrong or inaccessible key stops log delivery.

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0, plus `PARAMETER_REQUIRED`, `NON_LITERAL_ATTRIBUTE`, `IGNORED_BY_LIFECYCLE` and
`MULTI_INSTANCE_RESOURCE`. A module called more than once becomes a `SHARED_MODULE` migration guide.

### Provider source

`internal/service/cloudtrail/trail.go` L240-244 (`kms_key_id`: Optional, not ForceNew), L471-478 and L502-524 (update
through `UpdateTrail`); `impact.IN_PLACE` gains `aws_cloudtrail` `("kms_key_id",)`.

### Real-account validation

None (offline-validated only).

### Migration path

None: every case is drop-in or refused.

---

## DDB-KMS: DynamoDB table encrypted with a customer-managed KMS key

- **Rule class:** `nimbus.rules.dynamodb.DynamoDbKms`
- **Prowler check:** `dynamodb_tables_kms_cmk_encryption_enabled`; `resources[0].name` is the table name and `uid` the
  table ARN (as DDB-PITR). **Offline-validated only**. Prowler passes any KMS key, including an AWS-managed one, so
  this rule only guarantees the key you configured.
- **Match basis:** `LITERAL_NAME` on `aws_dynamodb_table.name`, or `STATE_ID` (id or ARN) with `--state` (optional).
- **Parameter:** `[parameters.kms_key_arn]` `DDB-KMS` (else `default`); missing → `PARAMETER_REQUIRED`.

### Edits

| Terraform declares | Edit | Impact |
|---|---|---|
| no `server_side_encryption` block, or one without a usable `kms_key_arn` | `SetAttribute ("server_side_encryption","enabled") = true` and `("server_side_encryption","kms_key_arn") = "<arn>"` (reason `DYNAMODB_TABLE_NOT_CMK_ENCRYPTED`) | IN_PLACE |
| `enabled = true` and a non-empty literal `kms_key_arn` | none: `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT` | — |
| a nested `replica` block, or a `dynamic` `replica` | refused `UNSUPPORTED_TERRAFORM_STRUCTURE`: global table replicas need a replica-aware change | — |
| expression | refused `NON_LITERAL_ATTRIBUTE` | — |

The block is created when absent: the two scalar edits insert `server_side_encryption { enabled = true … }` through
`hcl_patch` with the re-parse proof (covered by `fixtures/terraform/v07_kms` and `tests/test_rule_v09.py`).

### Disruption

`CLIENT_IMPACT`. Notes: DynamoDB needs `kms:CreateGrant` plus `kms:Encrypt`, `kms:Decrypt`, `kms:ReEncrypt*`,
`kms:GenerateDataKey*` and `kms:DescribeKey` on the key; the previous key must stay usable until the switch
completes; if the key is disabled or scheduled for deletion the table becomes `Inaccessible`, and after more than
seven days without access to the key DynamoDB archives the table (emitted as a note; AWS:
https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.howitworks.html).

### Remote-overwrite hazard

None.

### Refusals

Matching refusals as §0, plus `PARAMETER_REQUIRED`, `NON_LITERAL_ATTRIBUTE`, `IGNORED_BY_LIFECYCLE` (covers
`server_side_encryption`), `MULTI_INSTANCE_RESOURCE` and `UNSUPPORTED_TERRAFORM_STRUCTURE` (replicas). A module called
more than once becomes a `SHARED_MODULE` migration guide.

### Provider source

`internal/service/dynamodb/table.go` L493-512 at v6.74.0 (`server_side_encryption` block: `enabled`, `kms_key_arn`; not
ForceNew); `impact.IN_PLACE` gains `aws_dynamodb_table` `("server_side_encryption","enabled")` and
`("server_side_encryption","kms_key_arn")`.

### Real-account validation

None (offline-validated only).

### Migration path

None: every case is drop-in or refused.

---

## Parameter extensions of existing rules
When `nimbus.toml` sets the parameter, four existing rules use it; without it they behave exactly as before.

| Rule | With the parameter | Unchanged |
|---|---|---|
| CWL-RET | the retention threshold is `parameters.log_retention_days` instead of 365 | never shorten, `DRIFT_DETECTED` for absent/`0`, `NO_CHANGE` at or above the threshold |
| SNS-ENC | writes the `SNS-ENC` (else `default`) key ARN instead of `alias/aws/sns` when it resolves (non-raising lookup; never `PARAMETER_REQUIRED`) | any non-empty declared key is `NO_CHANGE` |
| S3-KMS | additionally writes `rule.apply_server_side_encryption_by_default.kms_master_key_id` on every fix it already makes | its edits and refusals |
| KIN-ENC | writes `kms_key_id` = the key parameter instead of `alias/aws/kinesis` only when no key is declared | `encryption_type = "KMS"` |

**SQS-SSE stays unchanged.** The provider declares `ConflictsWith` between `sqs_managed_sse_enabled` and
`kms_master_key_id`, so switching an existing queue to a customer key in place is not drop-in safe; the check is not
extended. All four extensions are offline-validated only.

---

## Checks excluded on purpose (first table)

These Prowler checks were considered and are **not** in the catalog, because no drop-in edit exists
that Nimbus can make without a choice it cannot make or an attribute the patcher cannot write:

| Check | Reason |
|---|---|
| `eks_control_plane_logging_all_types_enabled` | the fix is a list value; `SetAttribute.value` must be a plain scalar literal, so list-valued fixes are impossible in the patcher |
| `rds_cluster_multi_az` | `aws_rds_cluster` has no `multi_az` argument |
| `rds_instance_multi_az` | doubles the cost and is a failover-style modification: the owner's cost choice |
| `rds_cluster_iam_authentication_enabled` | Prowler evaluates every engine, the provider may reject the setting for some of them |
| `rds_instance_integration_cloudwatch_logs` | the log type list is engine-specific |
| `redshift_cluster_encrypted_at_rest` | the re-encryption disruption was not verified |
| `redshift_cluster_automated_snapshot` | the FAIL persists until a first snapshot exists |
| `elasticache_redis_cluster_automatic_failover_enabled` | needs a second node |
| `efs_have_backup_enabled` | recurring cost |
| `ec2_instance_detailed_monitoring_enabled` | recurring cost |
| `accessanalyzer_enabled` | needs a name and analyzer type choice |
| `efs_encryption_at_rest_enabled` | ForceNew; a guide would need a data-copy procedure, not in this release |
| `ec2_launch_template_imdsv2_required` | needs nested-block insertion when `metadata_options` is missing; see the second table for the stronger reason |
| `apigateway*` (other), `cloudfront*`, `lambda*` | user choices or client breakage |
| `dynamodb_tables_kms_cmk_encryption_enabled` | needs a customer-managed KMS key (admitted as DDB-KMS when `nimbus.toml` supplies the key, D44) |

---

## Checks excluded on purpose (second table)

Vetted against the Prowler 5.51.0 sources and the terraform-provider-aws schema, and rejected under D33.
The `sagemaker*` family named above is now itemized here; `apigateway*` and `cloudfront*` rows above stand, with
the API Gateway checks itemized as well.

| Check | Reason |
|---|---|
| `neptune_cluster_iam_authentication_enabled` | Neptune has no password authentication: enabling IAM auth locks out every unsigned client and needs new IAM policies for all callers |
| `cloudwatch_alarm_actions_enabled` | a FAIL can only come from an explicit `actions_enabled = false`, a deliberate mute; flipping it starts paging and scaling actions (a decision, not a fix) |
| `sagemaker_notebook_instance_root_access_disabled` | the provider stops and restarts the notebook; offline-only and unvalidatable on a free plan, left out of this release |
| `sagemaker_notebook_instance_encryption_enabled`, `_without_direct_internet_access_configured`, `_vpc_settings_configured` | `kms_key_id`, `direct_internet_access`, `subnet_id` are ForceNew and need a key or subnet choice |
| `sagemaker_models_*`, `sagemaker_endpoint_config_*`, `sagemaker_training_jobs_*` | ForceNew attributes, lists, or immutable run records |
| `redshift_cluster_enhanced_vpc_routing` | AWS restarts the cluster on change and COPY/UNLOAD fail without VPC endpoints or a NAT, which Nimbus can neither see nor create |
| `mq_broker_auto_minor_version_upgrades` | AWS requires the flag for every supported engine version, so a FAIL cannot persist on a supported broker; the finding is state-only |
| `mq_broker_not_publicly_accessible`, `mq_broker_*_deployment_mode`, `dms_instance_no_public_access` | ForceNew attributes |
| `dms_instance_minor_version_upgrade_enabled` | valid (`auto_minor_version_upgrade = true`, `MAINTENANCE_WINDOW`) but needs a paid instance, a subnet group and an IAM role to observe; left for a later release |
| `ec2_transitgateway_auto_accept_vpc_attachments` | valid but the provider default already passes, so only an explicit `"enable"` is patchable, and it cannot be observed cheaply; left for a later release |
| `emr_cluster_account_public_block_enabled` | both attributes of `aws_emr_block_public_access_configuration` are ForceNew and Create overwrites the permitted port ranges (a choice) |
| `fsx_file_system_copy_tags_to_volumes_enabled` | valid for OpenZFS only, paid from the first hour; left for a later release |
| `athena_workgroup_logging_enabled`, `athena_workgroup_enforce_configuration` | the provider default already passes, so only an explicit `false` is patchable, and Prowler checks only workgroups with recent queries |
| `cognito_user_pool_client_token_revocation_enabled`, `cognito_user_pool_client_prevent_user_existence_errors` | client-id matching was only lightly vetted; the second breaks apps that branch on `UserNotFoundException` |
| `ec2_launch_template_imdsv2_required` | Prowler passes if ANY template version requires IMDSv2: a `http_tokens` patch alone turns Prowler green while instances launched from `$Default` stay unchanged (the fix also needs `update_default_version`, which conflicts with `default_version`) |
| `ec2_launch_template_no_public_ip` | Prowler fails if any version assigns a public IP; the provider keeps old versions, so the FAIL never clears |
| `apigateway_restapi_tracing_enabled` | X-Ray bills per trace: recurring usage cost (D33) |
| `apigateway_restapi_cache_encrypted` | the fix lives on `aws_api_gateway_method_settings`, whose state id is `<restApiId>-<stage>-<methodPath>`; the finding carries only the API name and the stage ARN, so exact matching is impossible |
| `vpc_flow_logs_enabled`, `vpc_endpoint_for_ec2_enabled` | need a log destination and IAM role, or subnets and security groups, and add recurring cost |
| `kms_cmk_are_used` | a FAIL means the key was disabled; re-enabling it undoes a deliberate decision |
| `ec2_instance_public_ip`, `kms_cmk_not_multi_region`, `efs_multi_az_enabled` | the attribute is ForceNew |
| `secretsmanager_automatic_rotation_enabled` | needs a rotation Lambda (`cloudwatch_log_group_kms_encryption_enabled` was excluded here for needing a key ARN; admitted as CWL-KMS, D44) |
| `emr_*`, `ec2_securitygroup_*`, `ec2_networkacl_*`, `cloudwatch_log_metric_filter_*`, `secretsmanager_*` (other) | rule or policy lists, deletion, or new multi-resource monitoring setups with user-chosen targets |

---

## Checks excluded on purpose (third table)

Vetted and left out although `nimbus.toml` parameters now exist (D44).

| Check | Reason |
|---|---|
| `efs_encryption_at_rest_enabled` | ForceNew on `aws_efs_file_system.encrypted` / `kms_key_id`; the fix is a data-copy migration, not a parameter |
| ECR repository KMS encryption | Prowler 5.51.0 has no such check, so there is nothing to map; `encryption_configuration` is ForceNew |
| `rds_instance_storage_encrypted`, `rds_cluster_storage_encrypted` | stay migrations (RDS-ENC): `storage_encrypted` and `kms_key_id` are ForceNew, a parameter cannot make them drop-in |

---

## Candidates after 1.0

Each candidate is vetted against the provider and Prowler source under
D33/D44 before it is added; none has been vetted yet.

- `opensearch_service_domains_https_communications_enforced`
- `opensearch_service_domains_updated_to_the_latest_service_software_version`
- `athena_workgroup_encryption`
- `codebuild_report_group_export_encrypted`
- `glue_data_catalogs_metadata_encryption_enabled`
- `glue_data_catalogs_connection_passwords_encryption_enabled`
- `rds_cluster_minor_version_upgrade_enabled`
- `dms_instance_minor_version_upgrade_enabled`
- `eks_cluster_not_publicly_accessible` (needs two literals; D33 decision first)
- `elbv2_insecure_ssl_ciphers` / `elb_insecure_ssl_ciphers` (needs a D44 parameter)
- `memorydb_cluster_auto_minor_version_upgrades`
