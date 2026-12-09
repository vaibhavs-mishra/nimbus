# SPDX-License-Identifier: Apache-2.0
"""One actionable sentence per reason code, shown by the CLI, TUI and HTML report."""

from __future__ import annotations

_PROPOSED = (
    "Review the proposed patch for this finding, apply it in your own workflow, then re-scan."
)

# Per-finding PROPOSED reasons emitted by rules: they share one sentence.
_PROPOSED_CODES = (
    "AMI_PUBLIC_SHARING_ALLOWED CLOUDTRAIL_LOG_VALIDATION_DISABLED CLOUDTRAIL_NOT_MULTI_REGION "
    "CLOUDTRAIL_UNENCRYPTED CLOUDWATCH_LOG_GROUP_UNENCRYPTED CLOUDWATCH_RETENTION_TOO_SHORT "
    "CODEBUILD_S3_LOGS_UNENCRYPTED COGNITO_DELETION_PROTECTION_OFF "
    "COGNITO_PASSWORD_LOWERCASE_OFF COGNITO_PASSWORD_NUMBER_OFF COGNITO_PASSWORD_SYMBOL_OFF "
    "COGNITO_PASSWORD_TOO_SHORT COGNITO_PASSWORD_UPPERCASE_OFF DOCDB_BACKUP_RETENTION_SHORT "
    "DOCDB_DELETION_PROTECTION_DISABLED DYNAMODB_DELETION_PROTECTION_DISABLED DYNAMODB_PITR_DISABLED "
    "DYNAMODB_TABLE_NOT_CMK_ENCRYPTED "
    "EBS_DEFAULT_ENCRYPTION_DISABLED EBS_DEFAULT_ENCRYPTION_MISSING EBS_SNAPSHOT_PUBLIC_SHARING_ALLOWED "
    "EBS_VOLUME_UNENCRYPTED ECR_SCAN_ON_PUSH_DISABLED ECR_TAGS_MUTABLE ELASTICACHE_BACKUP_DISABLED "
    "ELASTICACHE_MINOR_UPGRADE_DISABLED ELBV2_DELETION_PROTECTION_DISABLED ELBV2_DESYNC_MODE_MONITOR "
    "ELBV2_DROP_INVALID_HEADERS_DISABLED ELB_CONNECTION_DRAINING_DISABLED ELB_CROSS_ZONE_DISABLED "
    "ELB_DESYNC_MODE_MONITOR IMDSV2_NOT_REQUIRED IMDS_ACCOUNT_DEFAULT_NOT_REQUIRED "
    "KINESIS_STREAM_UNENCRYPTED KMS_KEY_ROTATION_DISABLED NEPTUNE_BACKUP_RETENTION_SHORT "
    "NEPTUNE_COPY_TAGS_DISABLED NEPTUNE_DELETION_PROTECTION_DISABLED PASSWORD_POLICY_MISSING "
    "PASSWORD_POLICY_WEAK RDS_BACKUP_DISABLED RDS_CLUSTER_COPY_TAGS_DISABLED "
    "RDS_CLUSTER_DELETION_PROTECTION_DISABLED RDS_COPY_TAGS_DISABLED RDS_DELETION_PROTECTION_DISABLED "
    "RDS_IAM_AUTH_DISABLED RDS_MINOR_UPGRADE_DISABLED RDS_PUBLICLY_ACCESSIBLE RDS_STORAGE_UNENCRYPTED "
    "REDSHIFT_PUBLICLY_ACCESSIBLE REDSHIFT_VERSION_UPGRADE_DISABLED "
    "S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING S3_ACLS_ENABLED S3_BUCKET_POLICY_MERGE_REQUIRED "
    "S3_KMS_ENCRYPTION_MISSING S3_LEGACY_INLINE_ENCRYPTION S3_LEGACY_INLINE_POLICY "
    "S3_LEGACY_INLINE_VERSIONING S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE S3_PUBLIC_ACCESS_BLOCK_MISSING "
    "S3_SECURE_TRANSPORT_POLICY_MISSING S3_VERSIONING_DISABLED SHARED_MODULE SNS_TOPIC_UNENCRYPTED "
    "SQS_SSE_DISABLED SUBNET_AUTO_PUBLIC_IP"
).split()

HINTS: dict[str, str] = {code: _PROPOSED for code in _PROPOSED_CODES}

HINTS.update({
    # Input-level refusals
    "INVALID_JSON": "The input is not valid JSON; regenerate the file and pass it again.",
    "INVALID_OCSF_PROFILE": "The findings file is not a supported Prowler export; use JSON-OCSF, the findings CSV or JSON-ASFF.",
    "UNSUPPORTED_CLASS": "Only OCSF Detection Finding events (class_uid 2004) are supported; re-export the scan from Prowler.",
    "MISSING_RESULT": "A finding has no PASS/FAIL result; re-export the scan with a complete Prowler run.",
    "CHECK_ID_CONFLICT": "One finding carries two different check ids; re-export the scan from Prowler.",
    "INPUT_TOO_LARGE": "The input exceeds the size or count limit; split the scan or narrow it to fewer findings.",
    "INVALID_STATE": "The state file is not Terraform show -json output; regenerate it and pass it again.",
    "UNSAFE_PATH": "Use a regular file or directory inside the workspace, without symlinks or '..' components.",
    "INPUT_NOT_FOUND": "The named file or directory does not exist; check the path (relative to the workspace) and retry.",
    "OUTPUT_CONFLICT": "The output location already holds different files; choose a new --output-dir or remove the old one.",
    "VALIDATION_FAILED": "Generated HCL failed the offline formatting check; report this as a bug with the check id.",
    "INTERNAL_ERROR": "Nimbus hit an unexpected error; report it with the check id, without secrets.",
    "INVALID_CONFIG": "Fix nimbus.toml: it has an unknown key, a bad value or is unreadable (see https://vaibhavs-mishra.github.io/nimbus/docs/configuration/).",
    "PARAMETER_REQUIRED": "Add the named parameter to nimbus.toml (see https://vaibhavs-mishra.github.io/nimbus/docs/configuration/).",
    # Per-finding refusals
    "NO_MATCHING_RESOURCE": "Terraform does not declare this resource. Manage it in Terraform, or pass --state if its name is built from variables.",
    "AMBIGUOUS_RESOURCE": "More than one Terraform resource matches; pass --state so the exact address can be chosen.",
    "UNSUPPORTED_TERRAFORM_STRUCTURE": "The Terraform shape is outside the supported profile; edit it by hand using the patch notes as a guide.",
    "MULTI_INSTANCE_RESOURCE": "The resource uses count or for_each; set the compliant value on the block by hand.",
    "NON_LITERAL_ATTRIBUTE": "The attribute is an expression Nimbus never rewrites; set the compliant value at its source by hand.",
    "IGNORED_BY_LIFECYCLE": "lifecycle ignore_changes hides this attribute from Terraform; remove it from ignore_changes or fix it outside Terraform.",
    "STATE_REQUIRED": "This check cannot be matched by name. Run `terraform show -json > state.json` and pass --state.",
    "REMOTE_MODULE": "The resource lives in a downloaded module Nimbus never edits; set the compliant value through a module input.",
    "MODULE_NOT_FOLLOWED": "The module source is not a local directory Nimbus follows; change the module input by hand.",
    "SHARED_MODULE_MIGRATION": "A shared module serves several callers; follow the migration guide in the report instead of a patch.",
    "CONFLICTING_EDITS": "Two findings edit the same attribute differently; resolve them by hand and re-run.",
    "ADDRESS_COLLISION": "A generated resource name already exists in Terraform; rename the existing resource or add the setting by hand.",
    "GENERATED_FILE_EXISTS": "The generated companion file already exists; remove or rename it and re-run.",
    "EXISTING_PUBLIC_ACCESS_BLOCK": "A public access block is already declared separately; edit that resource by hand.",
    "EXISTING_ENCRYPTION_CONFIGURATION": "An encryption configuration already exists; edit that resource by hand.",
    "EXISTING_VERSIONING_CONFIGURATION": "A versioning configuration already exists; edit that resource by hand.",
    "EXISTING_BUCKET_POLICY": "A bucket policy already exists; merge the required statement into it by hand.",
    "EXISTING_ACL_CONFIGURATION": "An ACL configuration already exists; edit that resource by hand.",
    "EXISTING_OWNERSHIP_CONFIGURATION": "An ownership configuration already exists; edit that resource by hand.",
    "UNRESOLVED_CLUSTER": "The owning cluster could not be resolved in Terraform; fix the cluster resource by hand.",
    "MULTIPLE_ACCOUNTS": "Findings span several accounts; run once per account or filter with --account.",
    "REGION_UNRESOLVED": "The region could not be determined; pass findings that carry a region or set it in the provider.",
    "UNSUPPORTED_KEY_SPEC": "Only symmetric KMS keys can be rotated; no change is proposed for this key.",
    "INLINE_BLOCK_DEVICE": "The volume is an inline block device of an instance; change the instance block by hand.",
    "DRIFT_DETECTED": "Terraform already says the compliant value; apply it or reconcile the drift.",
    "DISRUPTION_ABOVE_LIMIT": "Raise --max-disruption or apply the next tier patch.",
    "EXCLUDED_BY_FILTER": "A filter in nimbus.toml or the command line excluded this finding; relax the filter to process it.",
    "ACCEPTED_BY_EXCEPTION": "An exception in nimbus.toml accepts this finding until its expiry date; renew or remove it.",
    # NO_CHANGE and aggregates
    "CONFIG_ALREADY_COMPLIANT": "Terraform already holds the compliant value; the finding may be stale, so re-scan after the next apply.",
    "REMEDIATIONS_PROPOSED": "Patches were proposed; review them, apply them yourself and re-scan.",
    "PARTIALLY_REFUSED": "Some findings got patches and some were refused; see each refusal for what to do.",
    "MULTIPLE_REFUSALS": "Findings were refused for different reasons; see each result for what to do.",
    "NO_CHANGE_REQUIRED": "Nothing needs to change in Terraform for these findings.",
    "NO_ELIGIBLE_FINDINGS": "No failing, unmuted finding is supported; check the input file and the filters.",
    # verify-plan
    "DROP_IN_CONFIRMED": "The plan changes only what the patch intends; this is a file comparison, not a cloud verification.",
    "UNRELATED_CHANGES": "The plan changes more than the patch; review the extra changes before applying.",
    "DESTRUCTIVE_ACTION": "The plan deletes, replaces or forgets a resource, or uses an unknown action; do not apply it before understanding why.",
    "EXPECTED_CHANGE_MISSING": "The plan lacks a change the patch should cause; check that the patch was applied and planned.",
    "UNEXPECTED_ACTION": "An address Nimbus changes shows a different action than proposed; review the plan entry by hand.",
    "INVALID_REPORT": "The report file is not a Nimbus report; pass the report.json from a fix run.",
    "INVALID_PLAN": "The plan file is not valid terraform show -json plan output; regenerate it.",
    "UNSUPPORTED_PLAN_FORMAT": "The plan format version is not supported; use a current Terraform to produce it.",
    # confirm
    "RESCAN_CONFIRMED": "Every evaluated finding now passes in the new scan.",
    "RESCAN_INCOMPLETE": "The new scan does not cover every finding; re-run the scan on the same accounts and regions.",
    "NOTHING_TO_CONFIRM": "The report has no proposed fixes to confirm.",
    "RESCAN_STILL_FAILING": "Some findings still fail in the new scan; check that the patch was applied and deployed.",
    "NOT_EVALUATED": "The finding was excluded by a filter or exception and was not compared.",
})
