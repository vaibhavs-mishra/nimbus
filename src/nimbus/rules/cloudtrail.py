# SPDX-License-Identifier: Apache-2.0
"""CT-VAL, CT-MULTI and CT-KMS: CloudTrail log file validation, multi-Region coverage and KMS encryption, in place."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    account_singleton,
    flag,
    literal_attr,
    match_resource,
    module_error,
    target_of,
)

TRAIL = "aws_cloudtrail"


class CloudTrailLogValidation(PerFindingRule):
    rule_id = "CT-VAL"
    title = "CloudTrail log file validation"
    check_ids = frozenset({"cloudtrail_log_file_validation_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        trail, basis = match_resource(ctx, finding, TRAIL, "name")
        return self.proposed(
            (finding,), target_of(trail, basis), Impact.IN_PLACE, "CLOUDTRAIL_LOG_VALIDATION_DISABLED",
            f"Sets enable_log_file_validation = true on {trail.address} in place; no cloud change was applied.",
            edits=(SetAttribute(trail, ("enable_log_file_validation",), "true"),),
            notes=(
                "CloudTrail writes hourly signed digest files to the same S3 bucket under a separate prefix; "
                "bucket policies, lifecycle rules and consumers must tolerate them.",
                "Validation is not retroactive: log files delivered before the change have no digest.",
            ),
        )


class CloudTrailMultiRegion(PerFindingRule):
    rule_id = "CT-MULTI"
    title = "CloudTrail multi-Region trail"
    check_ids = frozenset({"cloudtrail_multi_region_enabled"})
    match_basis = (MatchBasis.SINGLETON,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        # The finding is account-level (one per Region): the only declared trail is the target.
        trail = account_singleton(ctx, TRAIL)
        if trail is None:
            if ctx.index.unresolved_modules:
                raise module_error(ctx.index.unresolved_modules, f"No {TRAIL} is declared locally; one may be declared")
            raise NimbusError("NO_MATCHING_RESOURCE",
                              "No aws_cloudtrail is declared; creating a trail needs an S3 bucket Nimbus cannot choose.")
        if flag(literal_attr(trail, "include_global_service_events")) is False:
            # CloudTrail user guide: "For multi-Region trails, IncludeGlobalServiceEvents must be true"; the UpdateTrail
            # API lists InvalidParameterCombinationException for such combinations. D33 allows one literal per fix,
            # so the rule refuses instead of also writing include_global_service_events (D55).
            raise NimbusError(
                "UNSUPPORTED_TERRAFORM_STRUCTURE",
                f"{trail.address} declares include_global_service_events = false, which AWS rejects on a "
                "multi-Region trail; remove that line (or set it to true) before applying this fix.")
        logging = literal_attr(trail, "enable_logging")
        edits = [SetAttribute(trail, ("is_multi_region_trail",), "true")]
        if logging is False:
            edits.append(SetAttribute(trail, ("enable_logging",), "true"))
        return self.proposed(
            (finding,), target_of(trail, MatchBasis.SINGLETON), Impact.IN_PLACE, "CLOUDTRAIL_NOT_MULTI_REGION",
            f"Sets is_multi_region_trail = true on {trail.address} in place; no cloud change was applied.",
            edits=tuple(edits),
            notes=(
                "A multi-Region trail records management events from every Region into the same S3 bucket, "
                "which increases log volume.",
                "Several FAIL findings (one per Region) produce the same edit; it appears once in the patch.",
            ),
        )


class CloudTrailKms(PerFindingRule):
    rule_id = "CT-KMS"
    title = "CloudTrail log encryption with a KMS key"
    check_ids = frozenset({"cloudtrail_kms_encryption_enabled"})
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"
    parameter_required = True

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        trail, basis = match_resource(ctx, finding, TRAIL, "name")
        target = target_of(trail, basis)
        done = self.key_already_set(finding, trail, "kms_key_id", target)
        if done is not None:
            return done
        # The key Region is not validated: it must match the log bucket's Region, which Nimbus cannot read.
        arn = ctx.kms_key_arn(self.rule_id)
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "CLOUDTRAIL_UNENCRYPTED",
            f"Sets kms_key_id of {trail.address} to the key configured in nimbus.toml in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(trail, ("kms_key_id",), f'"{arn}"'),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "The key policy must allow cloudtrail.amazonaws.com to use kms:GenerateDataKey* and kms:DescribeKey.",
                "Everyone who reads the log files needs kms:Decrypt on the key.",
                "A key CloudTrail cannot use stops log delivery; check the key policy before applying.",
                "The key must be in the same Region as the log bucket; Nimbus does not check this.",
            ),
        )
