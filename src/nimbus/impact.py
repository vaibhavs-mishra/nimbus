# SPDX-License-Identifier: Apache-2.0
"""Curated drop-in classification for every attribute Nimbus may write.

The provider decides whether a change is applied in place or forces
replacement (`ForceNew`). Nimbus never guesses: a `SetAttribute` edit is
accepted only when its path is in `IN_PLACE`, and a `NewResource` only when its
type is in `CREATABLE`. `FORCE_NEW` documents the attributes that force a
replacement (`ForceNew` in the schema or a `CustomizeDiff` `ForceNew`); nested
attributes are written `block.attribute`. They are never edited on an existing
resource.

Every entry cites github.com/hashicorp/terraform-provider-aws at tag v6.74.0
(`internal/service/<service>/<file>.go`, schema lines `#Lstart-Lend`, then the
update path). The ForceNew status of every cited attribute was compared with
v5.100.0: every `IN_PLACE` path is updated in place there too, and every
`FORCE_NEW` entry is ForceNew there too or does not exist in v5
(`aws_s3_bucket.bucket_namespace`, `aws_rds_cluster.publicly_accessible`,
`aws_elasticache_replication_group.durability`, the `aws_subnet` IPAM
arguments); v5 makes `object_lock_enabled` and `expected_bucket_owner`
unconditionally ForceNew. v5 differences in defaults are stated in the entry
(the only one is `aws_redshift_cluster.publicly_accessible`). docs/rules.md lists
the minimum provider per generated type.
"""

Path = tuple[str, ...]

IN_PLACE: dict[str, frozenset[Path]] = {
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/instance.go#L255-L258
    # deletion_protection L255-L258 (update L2660), backup_retention_period L156-L161 (update L2616),
    # auto_minor_version_upgrade L145-L149 (update L2611), copy_tags_to_snapshot L209-L213 (update L2626),
    # iam_database_authentication_enabled L348-L351 (update L2696), publicly_accessible L553-L557 (update L2812):
    # Optional, none ForceNew; applied by ModifyDBInstance (apply_immediately L136-L140 decides when).
    "aws_db_instance": frozenset({
        ("deletion_protection",), ("backup_retention_period",), ("publicly_accessible",),
        ("auto_minor_version_upgrade",), ("copy_tags_to_snapshot",), ("iam_database_authentication_enabled",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/cluster_instance.go#L232-L236
    # publicly_accessible L232-L236 (Optional+Computed, update L520), auto_minor_version_upgrade L68-L72
    # (Optional, Default true, update L468): neither ForceNew.
    "aws_rds_cluster_instance": frozenset({("publicly_accessible",), ("auto_minor_version_upgrade",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/cluster.go#L220-L223
    # deletion_protection L220-L223 (update L1633), backup_retention_period L119-L124 (update L1595),
    # iam_database_authentication_enabled L330-L333 (update L1682), copy_tags_to_snapshot L173-L177 (Default false,
    # update L1603): Optional, none ForceNew; applied by ModifyDBCluster (apply_immediately L97-L101).
    "aws_rds_cluster": frozenset({
        ("deletion_protection",), ("backup_retention_period",), ("iam_database_authentication_enabled",),
        ("copy_tags_to_snapshot",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/cloudtrail/trail.go#L153-L157
    # enable_log_file_validation L153-L157 (update L486), enable_logging L158-L162 (StartLogging/StopLogging,
    # update L475, L541), is_multi_region_trail L230-L234 (update L494), kms_key_id L240-L244 (update L502):
    # Optional, none ForceNew; sent through UpdateTrail. include_global_service_events L212-L216 (Default true)
    # must stay true on a multi-Region trail (AWS; see docs/rules.md § CT-MULTI).
    "aws_cloudtrail": frozenset({
        ("enable_log_file_validation",), ("is_multi_region_trail",), ("enable_logging",), ("kms_key_id",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/dynamodb/table.go#L378-L400
    # point_in_time_recovery L378-L400 (enabled L385-L388; UpdateContinuousBackups, update L1515),
    # deletion_protection_enabled L178-L181 (UpdateTable, update L1259), server_side_encryption L493-L512
    # (enabled L500-L503, kms_key_arn L504-L509; UpdateTable SSESpecification, update L1407): none ForceNew.
    "aws_dynamodb_table": frozenset({
        ("point_in_time_recovery", "enabled"), ("deletion_protection_enabled",),
        ("server_side_encryption", "enabled"), ("server_side_encryption", "kms_key_arn"),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/kms/key.go#L88-L92
    # enable_key_rotation L88-L92 (Optional, Default false, not ForceNew; EnableKeyRotation, update L254).
    "aws_kms_key": frozenset({("enable_key_rotation",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_instance.go#L754-L793
    # metadata_options L754-L793 (http_tokens L779-L784, Optional+Computed, not ForceNew); update L1864-L1895 calls
    # ModifyInstanceMetadataOptions (no stop, no reboot).
    "aws_instance": frozenset({("metadata_options", "http_tokens")}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/iam/account_password_policy.go#L27-L30
    # Create and Update are both resourceAccountPasswordPolicyUpdate (L27, L29, L92: UpdateAccountPasswordPolicy);
    # max_password_age L52-L56, minimum_password_length L57-L61, password_reuse_prevention L62-L66,
    # require_lowercase_characters L67-L71, require_numbers L72-L76, require_symbols L77-L81,
    # require_uppercase_characters L82-L86: Optional, none ForceNew.
    "aws_iam_account_password_policy": frozenset({
        ("minimum_password_length",), ("require_lowercase_characters",),
        ("require_uppercase_characters",), ("require_numbers",), ("require_symbols",),
        ("password_reuse_prevention",), ("max_password_age",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_encryption_by_default.go#L34-L38
    # enabled L34-L38 (Optional, Default true, not ForceNew); update L74 toggles Enable/DisableEbsEncryptionByDefault.
    "aws_ebs_encryption_by_default": frozenset({("enabled",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_versioning.go#L63-L82
    # versioning_configuration L63-L82 (status L75-L79, not ForceNew); update L219 (PutBucketVersioning).
    "aws_s3_bucket_versioning": frozenset({("versioning_configuration", "status")}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_server_side_encryption_configuration.go#L60-L100
    # rule L60-L100: apply_server_side_encryption_by_default L65-L83 (kms_master_key_id L71-L75, sse_algorithm
    # L76-L80), bucket_key_enabled L93-L97; none ForceNew; update L198 (PutBucketEncryption).
    "aws_s3_bucket_server_side_encryption_configuration": frozenset({
        ("rule", "apply_server_side_encryption_by_default", "sse_algorithm"),
        ("rule", "apply_server_side_encryption_by_default", "kms_master_key_id"),
        ("rule", "bucket_key_enabled"),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_public_access_block.go#L38-L62
    # block_public_acls L38-L42, block_public_policy L43-L47, ignore_public_acls L53-L57, restrict_public_buckets
    # L58-L62: Optional, Default false, not ForceNew; update L151 (PutPublicAccessBlock).
    "aws_s3_bucket_public_access_block": frozenset({
        ("block_public_acls",), ("block_public_policy",),
        ("ignore_public_acls",), ("restrict_public_buckets",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_policy.go#L45-L46
    # policy L45 (not ForceNew); Create and Update are both resourceBucketPolicyPut (L33, L35, L51).
    "aws_s3_bucket_policy": frozenset({("policy",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/logs/group.go#L84-L100
    # retention_in_days L84-L100 (PutRetentionPolicy, update L183), kms_key_id L57-L60 (Optional, not ForceNew;
    # AssociateKmsKey/DisassociateKmsKey, update L233).
    "aws_cloudwatch_log_group": frozenset({("retention_in_days",), ("kms_key_id",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_ownership_controls.go#L47-L61
    # rule L47-L61 (object_ownership L54-L58, not ForceNew); update L141 (PutBucketOwnershipControls).
    "aws_s3_bucket_ownership_controls": frozenset({("rule", "object_ownership")}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/sqs/queue.go#L158-L163
    # sqs_managed_sse_enabled L158-L163 (Optional+Computed, not ForceNew); update L335 (SetQueueAttributes).
    "aws_sqs_queue": frozenset({("sqs_managed_sse_enabled",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ecr/repository.go#L86-L105
    # image_scanning_configuration L86-L99 (scan_on_push L92-L95, update L260), image_tag_mutability L100-L105
    # (update L242): neither ForceNew.
    "aws_ecr_repository": frozenset({
        ("image_scanning_configuration", "scan_on_push"), ("image_tag_mutability",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elbv2/load_balancer.go#L152-L186
    # desync_mitigation_mode L152-L158 (Default "defensive", application only), drop_invalid_header_fields
    # L170-L175, enable_deletion_protection L182-L186: none ForceNew; attribute map L944-L969, update L689
    # (ModifyLoadBalancerAttributes L880).
    "aws_lb": frozenset({
        ("enable_deletion_protection",), ("drop_invalid_header_fields",), ("desync_mitigation_mode",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_instance_metadata_defaults.go#L71-L76
    # http_tokens L71-L76 (Optional+Computed, framework resource without RequiresReplace); Update L177.
    "aws_ec2_instance_metadata_defaults": frozenset({("http_tokens",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_snapshot_block_public_access.go#L35-L39
    # state L35-L39 (Required, not ForceNew); Create and Update are both the Put function (L28, L30, L45).
    "aws_ebs_snapshot_block_public_access": frozenset({("state",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3control/account_public_access_block.go#L51-L70
    # block_public_acls L51-L55, block_public_policy L56-L60, ignore_public_acls L61-L65, restrict_public_buckets
    # L66-L70: Optional, Default false, not ForceNew; update L142 sends all four booleans (PutPublicAccessBlock).
    "aws_s3_account_public_access_block": frozenset({("ignore_public_acls",), ("restrict_public_buckets",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elb/load_balancer.go#L110-L134
    # connection_draining L110-L114 (Default false, update L579), cross_zone_load_balancing L120-L124 (Default true,
    # update L534), desync_mitigation_mode L125-L134 (Default "defensive", update L534): none ForceNew.
    "aws_elb": frozenset({
        ("cross_zone_load_balancing",), ("connection_draining",), ("desync_mitigation_mode",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/kinesis/stream.go#L143-L158
    # encryption_type L143-L149 (Default NONE), kms_key_id L155-L158: neither ForceNew; update L495-L535 calls
    # StartStreamEncryption/StopStreamEncryption.
    "aws_kinesis_stream": frozenset({("encryption_type",), ("kms_key_id",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/redshift/cluster.go#L339-L343
    # publicly_accessible L339-L343 (Default false since v6.0.0; Default true on v5, so an absent attribute means
    # public there; update L804), allow_version_upgrade L67-L71 (Default true, update L713): neither ForceNew.
    "aws_redshift_cluster": frozenset({("publicly_accessible",), ("allow_version_upgrade",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elasticache/replication_group.go#L432-L436
    # snapshot_retention_limit L432-L436 (update L1230), auto_minor_version_upgrade L108-L113 (Optional+Computed,
    # no Default, update L1076): neither ForceNew.
    "aws_elasticache_replication_group": frozenset({
        ("snapshot_retention_limit",), ("auto_minor_version_upgrade",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/docdb/cluster.go#L86-L91
    # backup_retention_period L86-L91 (Default 1, update L822), deletion_protection L129-L132 (update L830):
    # neither ForceNew.
    "aws_docdb_cluster": frozenset({("backup_retention_period",), ("deletion_protection",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/neptune/cluster.go#L97-L102
    # backup_retention_period L97-L102 (Default 1, update L656), copy_tags_to_snapshot L127-L130 (no Default,
    # update L660), deletion_protection L131-L134 (update L664): none ForceNew.
    "aws_neptune_cluster": frozenset({
        ("backup_retention_period",), ("deletion_protection",), ("copy_tags_to_snapshot",),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_image_block_public_access.go#L51-L55
    # state L51-L55 (Required, not ForceNew); Create and Update are both the Put function (L40, L42, L61); Delete
    # is a no-op (L43).
    "aws_ec2_image_block_public_access": frozenset({("state",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/cognitoidp/user_pool.go#L151-L156
    # deletion_protection L151-L156 (Default INACTIVE, update L1065, L1107); password_policy L403-L444
    # (Optional+Computed, MaxItems 1; minimum_length L410-L414, require_lowercase L420-L423, require_numbers
    # L424-L427, require_symbols L428-L431, require_uppercase L432-L435; update L1159-L1165): none ForceNew.
    "aws_cognito_user_pool": frozenset({
        ("deletion_protection",), ("password_policy", "minimum_length"),
        ("password_policy", "require_lowercase"), ("password_policy", "require_numbers"),
        ("password_policy", "require_symbols"), ("password_policy", "require_uppercase"),
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/sns/topic.go#L118-L121
    # kms_master_key_id L118-L121 (Optional, not ForceNew); update L328 (SetTopicAttributes).
    "aws_sns_topic": frozenset({("kms_master_key_id",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/vpc_subnet.go#L165-L169
    # map_public_ip_on_launch L165-L169 (Default false, not ForceNew); update L394 (ModifySubnetAttribute).
    "aws_subnet": frozenset({("map_public_ip_on_launch",)}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/codebuild/project.go#L404-L468
    # logs_config L404-L468, s3_logs L434-L464, encryption_disabled L445-L449 (Default false): none ForceNew;
    # update L1129 (UpdateProject).
    "aws_codebuild_project": frozenset({("logs_config", "s3_logs", "encryption_disabled")}),
}

FORCE_NEW: dict[str, frozenset[str]] = {
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket.go#L126-L136
    # bucket L126-L136, bucket_namespace L141-L147, bucket_prefix L148-L157; object_lock_enabled replaces only when
    # it goes from true to false (CustomizeDiff ForceNewIf L93-L96).
    "aws_s3_bucket": frozenset({"bucket", "bucket_namespace", "bucket_prefix", "object_lock_enabled"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_public_access_block.go#L48-L52
    # bucket L48-L52.
    "aws_s3_bucket_public_access_block": frozenset({"bucket"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_versioning.go#L47-L52
    # bucket L47-L52; expected_bucket_owner through CustomizeDiff (L108-L117).
    "aws_s3_bucket_versioning": frozenset({"bucket", "expected_bucket_owner"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_server_side_encryption_configuration.go#L48-L53
    # bucket L48-L53; expected_bucket_owner through CustomizeDiff (L108-L117).
    "aws_s3_bucket_server_side_encryption_configuration": frozenset({"bucket", "expected_bucket_owner"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_policy.go#L40-L44
    # bucket L40-L44.
    "aws_s3_bucket_policy": frozenset({"bucket"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_ownership_controls.go#L41-L46
    # bucket L41-L46.
    "aws_s3_bucket_ownership_controls": frozenset({"bucket"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3control/account_public_access_block.go#L44-L50
    # account_id L44-L50.
    "aws_s3_account_public_access_block": frozenset({"account_id"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/instance.go#L680-L684
    # storage_encrypted L680-L684, kms_key_id L375-L381, availability_zone L150-L155, backup_target L162-L171,
    # character_set_name L196-L208, custom_iam_instance_profile L214-L219, db_name L230-L239, engine L309-L318,
    # nchar_character_set_name L487-L492, restore_to_point_in_time L587-L625, snapshot_identifier L670-L675,
    # timezone L697-L705, username L719-L725. identifier/identifier_prefix (L352-L365) are not ForceNew.
    "aws_db_instance": frozenset({
        "storage_encrypted", "kms_key_id", "availability_zone", "backup_target", "character_set_name",
        "custom_iam_instance_profile", "db_name", "engine", "nchar_character_set_name", "restore_to_point_in_time",
        "snapshot_identifier", "timezone", "username",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/cluster.go#L704-L709
    # storage_encrypted L704-L709, kms_key_id L344-L350, availability_zones L111-L118, cluster_identifier
    # L139-L146, cluster_identifier_prefix L147-L154, cluster_scalability_type L166-L172, database_name L184-L189,
    # db_subnet_group_name L203-L208, db_system_id L209-L214, engine L259-L267, engine_mode L274-L286,
    # master_username L401-L406, publicly_accessible L462-L468, restore_to_point_in_time L477-L537,
    # snapshot_identifier L683-L698, source_region L699-L703.
    "aws_rds_cluster": frozenset({
        "storage_encrypted", "kms_key_id", "availability_zones", "cluster_identifier", "cluster_identifier_prefix",
        "cluster_scalability_type", "database_name", "db_subnet_group_name", "db_system_id", "engine",
        "engine_mode", "master_username", "publicly_accessible", "restore_to_point_in_time", "snapshot_identifier",
        "source_region",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/rds/cluster_instance.go#L84-L88
    # cluster_identifier L84-L88, availability_zone L73-L78, custom_iam_instance_profile L94-L99,
    # db_subnet_group_name L105-L110, engine L119-L127, identifier L142-L149, identifier_prefix L150-L157.
    "aws_rds_cluster_instance": frozenset({
        "cluster_identifier", "availability_zone", "custom_iam_instance_profile", "db_subnet_group_name", "engine",
        "identifier", "identifier_prefix",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_volume.go#L71-L76
    # encrypted L71-L76, kms_key_id L87-L93, availability_zone L62-L66, multi_attach_enabled L94-L98,
    # outpost_arn L99-L104, snapshot_id L111-L117.
    "aws_ebs_volume": frozenset({
        "encrypted", "kms_key_id", "availability_zone", "multi_attach_enabled", "outpost_arn", "snapshot_id",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_volume_attachment.go#L52-L78
    # device_name L52-L56, instance_id L61-L65, volume_id L74-L78.
    "aws_volume_attachment": frozenset({"device_name", "instance_id", "volume_id"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/cloudtrail/trail.go#L245-L250
    # name L245-L250.
    "aws_cloudtrail": frozenset({"name"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/dynamodb/table.go#L372-L376
    # name L372-L376, hash_key L265-L270, local_secondary_index L340-L371, range_key L401-L405,
    # restore_date_time L465-L470, restore_to_latest_time L488-L492.
    "aws_dynamodb_table": frozenset({
        "name", "hash_key", "local_secondary_index", "range_key", "restore_date_time", "restore_to_latest_time",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/kms/key.go#L64-L131
    # custom_key_store_id L64-L69, customer_master_key_spec L70-L76, key_usage L102-L108, multi_region L109-L114,
    # xks_key_id L125-L131.
    "aws_kms_key": frozenset({
        "custom_key_store_id", "customer_master_key_spec", "key_usage", "multi_region", "xks_key_id",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_instance.go#L293-L299
    # ami L293-L299, associate_public_ip_address L304-L309, availability_zone L310-L315, ebs_block_device L433-L510
    # (every element attribute is ForceNew), ebs_optimized L511-L516, ephemeral_block_device L538-L569,
    # hibernation L580-L584, host_id L585-L590, instance_market_options L611-L672, key_name L699-L704,
    # launch_template L705-L737, private_dns_name_options L887-L913, private_ip L914-L920,
    # root_block_device.encrypted L947-L952, root_block_device.kms_key_id L959-L964, security_groups L1074-L1081,
    # subnet_id L1096-L1101, tenancy L1104-L1110.
    "aws_instance": frozenset({
        "ami", "associate_public_ip_address", "availability_zone", "ebs_block_device", "ebs_optimized",
        "ephemeral_block_device", "hibernation", "host_id", "instance_market_options", "key_name", "launch_template",
        "private_dns_name_options", "private_ip", "root_block_device.encrypted", "root_block_device.kms_key_id",
        "security_groups", "subnet_id", "tenancy",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/sqs/queue.go#L68-L120
    # fifo_queue L68-L73, name L107-L113, name_prefix L114-L120.
    "aws_sqs_queue": frozenset({"name", "name_prefix", "fifo_queue"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ecr/repository.go#L129-L133
    # name L129-L133, encryption_configuration L59-L81.
    "aws_ecr_repository": frozenset({"name", "encryption_configuration"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/logs/group.go#L61-L83
    # log_group_class L61-L67, name L68-L75, name_prefix L76-L83.
    "aws_cloudwatch_log_group": frozenset({"name", "name_prefix", "log_group_class"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elbv2/load_balancer.go#L313-L328
    # name L313-L320, name_prefix L321-L328, customer_owned_ipv4_pool L147-L151, internal L266-L271,
    # load_balancer_type L292-L298.
    "aws_lb": frozenset({"name", "name_prefix", "customer_owned_ipv4_pool", "internal", "load_balancer_type"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elb/load_balancer.go#L226-L241
    # name L226-L233, name_prefix L234-L241, internal L186-L191.
    "aws_elb": frozenset({"name", "name_prefix", "internal"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/kinesis/stream.go#L165-L169
    # name L165-L169.
    "aws_kinesis_stream": frozenset({"name"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/redshift/cluster.go#L107-L117
    # cluster_identifier L107-L117, cluster_subnet_group_name L155-L160, master_username L294-L301, snapshot_arn
    # L349-L355, snapshot_cluster_identifier L356-L360, snapshot_identifier L361-L366.
    "aws_redshift_cluster": frozenset({
        "cluster_identifier", "cluster_subnet_group_name", "master_username", "snapshot_arn",
        "snapshot_cluster_identifier", "snapshot_identifier",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/elasticache/replication_group.go#L397-L405
    # replication_group_id L397-L405, at_rest_encryption_enabled L75-L81, data_tiering_enabled L148-L153,
    # durability L154-L160, global_replication_group_id L197-L215, kms_key_id L222-L226, network_type L275-L281,
    # port L365-L376, security_group_names L406-L412, snapshot_arns L419-L431, snapshot_name L443-L447,
    # subnet_group_name L448-L453.
    "aws_elasticache_replication_group": frozenset({
        "replication_group_id", "at_rest_encryption_enabled", "data_tiering_enabled", "durability",
        "global_replication_group_id", "kms_key_id", "network_type", "port", "security_group_names",
        "snapshot_arns", "snapshot_name", "subnet_group_name",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/docdb/cluster.go#L92-L99
    # cluster_identifier L92-L99, availability_zones L78-L85, cluster_identifier_prefix L100-L107,
    # db_subnet_group_name L123-L128, engine L148-L154, kms_key_id L187-L193, master_username L237-L242,
    # port L249-L255, restore_to_point_in_time L278-L314, snapshot_identifier L345-L356, storage_encrypted L357-L361.
    "aws_docdb_cluster": frozenset({
        "cluster_identifier", "availability_zones", "cluster_identifier_prefix", "db_subnet_group_name", "engine",
        "kms_key_id", "master_username", "port", "restore_to_point_in_time", "snapshot_identifier",
        "storage_encrypted",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/neptune/cluster.go#L103-L110
    # cluster_identifier L103-L110, availability_zones L89-L96, cluster_identifier_prefix L111-L117, engine
    # L150-L156, kms_key_arn L201-L207, neptune_subnet_group_name L217-L222, port L229-L234, snapshot_identifier
    # L291-L299, storage_encrypted L300-L305.
    "aws_neptune_cluster": frozenset({
        "cluster_identifier", "availability_zones", "cluster_identifier_prefix", "engine", "kms_key_arn",
        "neptune_subnet_group_name", "port", "snapshot_identifier", "storage_encrypted",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/cognitoidp/user_pool.go#L121-L130
    # alias_attributes L121-L130, username_attributes L636-L645.
    "aws_cognito_user_pool": frozenset({"alias_attributes", "username_attributes"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/sns/topic.go#L143-L156
    # name L143-L149, name_prefix L150-L156, fifo_topic L82-L87.
    "aws_sns_topic": frozenset({"name", "name_prefix", "fifo_topic"}),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/vpc_subnet.go#L192-L196
    # vpc_id L192-L196, availability_zone L71-L77, availability_zone_id L78-L84, cidr_block L85-L91,
    # ipv4_ipam_pool_id L117-L122, ipv4_netmask_length L123-L130, ipv6_ipam_pool_id L141-L145, ipv6_native
    # L146-L151, ipv6_netmask_length L152-L159, outpost_arn L174-L179.
    "aws_subnet": frozenset({
        "vpc_id", "availability_zone", "availability_zone_id", "cidr_block", "ipv4_ipam_pool_id",
        "ipv4_netmask_length", "ipv6_ipam_pool_id", "ipv6_native", "ipv6_netmask_length", "outpost_arn",
    }),
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/codebuild/project.go#L469-L474
    # name L469-L474.
    "aws_codebuild_project": frozenset({"name"}),
}

CREATABLE: frozenset[str] = frozenset({
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_public_access_block.go#L31-L34
    # CRUD L31-L34; Create L72 (PutPublicAccessBlock replaces an unmanaged block).
    "aws_s3_bucket_public_access_block",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_server_side_encryption_configuration.go#L41-L44
    # CRUD L41-L44; Create L124 (PutBucketEncryption).
    "aws_s3_bucket_server_side_encryption_configuration",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_versioning.go#L40-L43
    # CRUD L40-L43; Create L125 (PutBucketVersioning).
    "aws_s3_bucket_versioning",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_policy.go#L33-L36
    # CRUD L33-L36; Create is resourceBucketPolicyPut L51 (PutBucketPolicy).
    "aws_s3_bucket_policy",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/iam/account_password_policy.go#L27-L30
    # CRUD L27-L30; Create is resourceAccountPasswordPolicyUpdate L92 (UpdateAccountPasswordPolicy).
    "aws_iam_account_password_policy",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_encryption_by_default.go#L23-L26
    # CRUD L23-L26; Create L44 (EnableEbsEncryptionByDefault).
    "aws_ebs_encryption_by_default",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3/bucket_ownership_controls.go#L34-L37
    # CRUD L34-L37; Create L67 (PutBucketOwnershipControls).
    "aws_s3_bucket_ownership_controls",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_instance_metadata_defaults.go#L99
    # framework resource: Create L99, Update L177, Delete L203 (Delete resets to no-preference).
    "aws_ec2_instance_metadata_defaults",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ebs_snapshot_block_public_access.go#L28-L31
    # CRUD L28-L31; Create is the Put function L45 (EnableSnapshotBlockPublicAccess).
    "aws_ebs_snapshot_block_public_access",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/s3control/account_public_access_block.go#L37-L40
    # CRUD L37-L40; Create L76 (PutPublicAccessBlock with all four booleans).
    "aws_s3_account_public_access_block",
    # https://github.com/hashicorp/terraform-provider-aws/blob/v6.74.0/internal/service/ec2/ec2_image_block_public_access.go#L40-L43
    # CRUD L40-L43; Create is the Put function L61; Delete is a no-op (L43).
    "aws_ec2_image_block_public_access",
})


def in_place_allowed(resource_type: str, path: Path) -> bool:
    return path in IN_PLACE.get(resource_type, frozenset())
