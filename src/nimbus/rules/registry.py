# SPDX-License-Identifier: Apache-2.0
"""The rule catalog: every supported Prowler check maps to exactly one rule."""
from typing import Any

from nimbus.rules.base import Rule
from nimbus.rules.cloudtrail import (
    CloudTrailKms,
    CloudTrailLogValidation,
    CloudTrailMultiRegion,
)
from nimbus.rules.cloudwatch import CloudWatchLogKms, CloudWatchLogRetention
from nimbus.rules.codebuild import CodeBuildS3LogsEncryption
from nimbus.rules.cognito import CognitoDeletionProtection, CognitoPasswordPolicy
from nimbus.rules.documentdb import DocDbBackup, DocDbDeletionProtection
from nimbus.rules.dynamodb import DynamoDbDeletionProtection, DynamoDbKms, DynamoDbPitr
from nimbus.rules.ebs_default import EbsDefaultEncryption
from nimbus.rules.ebs_volume import EbsVolumeEncryption
from nimbus.rules.ec2_account import (
    AmiBlockPublicAccess,
    EbsSnapshotBlockPublic,
    Ec2ImdsDefault,
)
from nimbus.rules.ec2_imds import Ec2Imdsv2
from nimbus.rules.ecr import EcrScanOnPush, EcrTagImmutability
from nimbus.rules.elasticache import ElasticacheBackup, ElasticacheMinorUpgrade
from nimbus.rules.elb import ElbConnectionDraining, ElbCrossZone, ElbDesyncMode
from nimbus.rules.elbv2 import (
    AlbDesyncMode,
    AlbDropInvalidHeaders,
    LbDeletionProtection,
)
from nimbus.rules.iam_password import IamPasswordPolicy
from nimbus.rules.kinesis import KinesisEncryption
from nimbus.rules.kms import KmsKeyRotation
from nimbus.rules.neptune import (
    NeptuneBackup,
    NeptuneCopyTags,
    NeptuneDeletionProtection,
)
from nimbus.rules.rds import (
    RdsBackupEnabled,
    RdsClusterCopyTags,
    RdsClusterDeletionProtection,
    RdsCopyTags,
    RdsDeletionProtection,
    RdsIamAuth,
    RdsMinorVersionUpgrade,
    RdsNoPublicAccess,
    RdsStorageEncrypted,
)
from nimbus.rules.redshift import RedshiftNoPublicAccess, RedshiftVersionUpgrade
from nimbus.rules.s3_account import S3AccountPublicAccessBlock
from nimbus.rules.s3_kms import S3KmsEncryption
from nimbus.rules.s3_ownership import S3OwnershipEnforced
from nimbus.rules.s3_public_access import S3PublicAccessBlock
from nimbus.rules.s3_tls import S3SecureTransport
from nimbus.rules.s3_versioning import S3Versioning
from nimbus.rules.sns import SnsEncryption
from nimbus.rules.sqs import SqsEncryption
from nimbus.rules.vpc_subnet import SubnetPublicIp

RULES: tuple[Rule, ...] = (
    S3PublicAccessBlock(),
    S3KmsEncryption(),
    S3Versioning(),
    S3SecureTransport(),
    RdsDeletionProtection(),
    RdsBackupEnabled(),
    RdsStorageEncrypted(),
    CloudTrailLogValidation(),
    DynamoDbPitr(),
    IamPasswordPolicy(),
    EbsDefaultEncryption(),
    KmsKeyRotation(),
    Ec2Imdsv2(),
    EbsVolumeEncryption(),
    RdsNoPublicAccess(),
    RdsMinorVersionUpgrade(),
    RdsCopyTags(),
    RdsClusterDeletionProtection(),
    DynamoDbDeletionProtection(),
    CloudTrailMultiRegion(),
    CloudWatchLogRetention(),
    S3OwnershipEnforced(),
    SqsEncryption(),
    EcrScanOnPush(),
    EcrTagImmutability(),
    LbDeletionProtection(),
    AlbDropInvalidHeaders(),
    Ec2ImdsDefault(),
    EbsSnapshotBlockPublic(),
    S3AccountPublicAccessBlock(),
    ElbCrossZone(),
    ElbConnectionDraining(),
    ElbDesyncMode(),
    AlbDesyncMode(),
    KinesisEncryption(),
    RdsIamAuth(),
    RedshiftNoPublicAccess(),
    RedshiftVersionUpgrade(),
    ElasticacheBackup(),
    ElasticacheMinorUpgrade(),
    DocDbBackup(),
    DocDbDeletionProtection(),
    NeptuneBackup(),
    NeptuneDeletionProtection(),
    AmiBlockPublicAccess(),
    SubnetPublicIp(),
    CognitoDeletionProtection(),
    CognitoPasswordPolicy(),
    SnsEncryption(),
    CodeBuildS3LogsEncryption(),
    NeptuneCopyTags(),
    RdsClusterCopyTags(),
    CloudWatchLogKms(),
    CloudTrailKms(),
    DynamoDbKms(),
)

RULE_BY_CHECK: dict[str, Rule] = {}
for _rule in RULES:
    for _check in _rule.check_ids:
        if _check in RULE_BY_CHECK:
            raise RuntimeError(f"Check {_check} is claimed by two rules.")
        RULE_BY_CHECK[_check] = _rule

SUPPORTED_CHECKS = frozenset(RULE_BY_CHECK)


def catalog() -> list[dict[str, Any]]:
    """One entry per rule, sorted by rule id: identity, checks and the metadata of every outcome it can propose."""
    return [{
        "rule_id": rule.rule_id,
        "title": rule.title,
        "check_ids": sorted(rule.check_ids),
        "match_basis": [basis.value for basis in rule.match_basis],
        "state_only": rule.state_only,
        "impacts": [impact.value for impact in rule.impacts],
        "disruptions": [disruption.value for disruption in rule.disruptions],
        "parameter": rule.parameter,
        "parameter_required": rule.parameter_required,
    } for rule in sorted(RULES, key=lambda r: r.rule_id)]


def _parameter(entry: dict[str, Any]) -> str:
    if entry["parameter"] is None:
        return "—"
    return f"`{entry['parameter']}`" + (" (required)" if entry["parameter_required"] else "")


def catalog_markdown() -> str:
    """The rule catalog as a Markdown table (the README block), sorted by rule id."""
    lines = ["| Rule | Title | Prowler check(s) | Match | Impact | Disruption | Parameter |",
             "|---|---|---|---|---|---|---|"]
    lines += [f"| {e['rule_id']} | {e['title']} | {', '.join(f'`{c}`' for c in e['check_ids'])} | "
              f"{'state only' if e['state_only'] else ', '.join(e['match_basis'])} | {', '.join(e['impacts'])} | "
              f"{', '.join(e['disruptions'])} | {_parameter(e)} |"
              for e in catalog()]
    return "\n".join(lines)
