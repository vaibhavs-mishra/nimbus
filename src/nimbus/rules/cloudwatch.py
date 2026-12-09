# SPDX-License-Identifier: Apache-2.0
"""CWL-RET and CWL-KMS: CloudWatch log group retention (at least 365 days) and KMS encryption, in place."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    declared_retention,
    match_resource,
    target_of,
)

MINIMUM_DAYS = 365
GROUP = "aws_cloudwatch_log_group"


class CloudWatchLogRetention(PerFindingRule):
    rule_id = "CWL-RET"
    title = "CloudWatch log group retention"
    check_ids = frozenset({"cloudwatch_log_group_retention_policy_specific_days_enabled"})
    parameter = "log_retention_days"  # D57: a parameterized rule that stays NONE (retention is no client impact)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        group, basis = match_resource(ctx, finding, GROUP, "name")
        days = declared_retention(group, "retention_in_days")
        target = target_of(group, basis)
        if not days:
            raise NimbusError(
                "DRIFT_DETECTED",
                f"{group.address} declares no retention (never expires) but the log group has a shorter one; "
                "apply or reconcile, Nimbus will not shorten retention.")
        minimum = ctx.params.get("log_retention_days", MINIMUM_DAYS)
        if days >= minimum:
            return self.compliant((finding,), target, group, "retention_in_days")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "CLOUDWATCH_RETENTION_TOO_SHORT",
            f"Sets retention_in_days = {minimum} on {group.address} in place; no cloud change was applied.",
            edits=(SetAttribute(group, ("retention_in_days",), str(minimum)),),
            notes=(
                f"Retention is only lengthened, to the {'configured' if 'log_retention_days' in ctx.params else 'default'} "
                f"threshold of {minimum} days; "
                "events that have already expired are not recovered.",
                "Storage cost rises with the longer retention.",
            ),
        )


class CloudWatchLogKms(PerFindingRule):
    rule_id = "CWL-KMS"
    title = "CloudWatch log group KMS encryption"
    check_ids = frozenset({"cloudwatch_log_group_kms_encryption_enabled"})
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"
    parameter_required = True

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        group, basis = match_resource(ctx, finding, GROUP, "name")
        target = target_of(group, basis)
        done = self.key_already_set(finding, group, "kms_key_id", target)
        if done is not None:
            return done
        arn = ctx.kms_key_arn(self.rule_id)
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "CLOUDWATCH_LOG_GROUP_UNENCRYPTED",
            f"Sets kms_key_id of {group.address} to the key configured in nimbus.toml in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(group, ("kms_key_id",), f'"{arn}"'),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "The key policy must allow logs.<region>.amazonaws.com to use the key (kms:Encrypt*, kms:Decrypt*, "
                "kms:ReEncrypt*, kms:GenerateDataKey*, kms:Describe*), scoped with the condition "
                "kms:EncryptionContext:aws:logs:arn to this log group; otherwise the association fails.",
                "The association can take up to 5 minutes to take effect.",
                "Only newly ingested log events are encrypted with the key; existing events keep their encryption.",
                "If the key is disabled, deleted or its grants are revoked, the log data becomes unreadable.",
            ),
        )
