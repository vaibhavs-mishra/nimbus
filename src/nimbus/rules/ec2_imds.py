# SPDX-License-Identifier: Apache-2.0
"""EC2-IMDS: require IMDSv2 session tokens on an existing instance (in place, no reboot)."""
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    target_of,
)

INSTANCE_TYPE = "aws_instance"


class Ec2Imdsv2(PerFindingRule):
    rule_id = "EC2-IMDS"
    title = "EC2 instance requires IMDSv2"
    check_ids = frozenset({"ec2_instance_imdsv2_enabled", "ec2_confidential_workload_host_imdsv2_not_enforced"})
    match_basis = (MatchBasis.STATE_ID,)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        instance, basis = match_resource(ctx, finding, INSTANCE_TYPE, None)
        notes = [
            "Applied with ModifyInstanceMetadataOptions: no stop or reboot.",
            "Software that still calls IMDSv1 (no session token) breaks; check the `MetadataNoToken` "
            "CloudWatch metric of the instance before applying.",
        ]
        if instance.nested("launch_template") or instance.has_dynamic("launch_template") \
                or "launch_template" in instance.attributes:
            notes.append("The instance uses a launch template; also require IMDSv2 in its `metadata_options` "
                         "so future instances launch compliant.")
        if finding.check_id == "ec2_confidential_workload_host_imdsv2_not_enforced":
            notes.append("This Prowler check fails on `HttpTokens=optional` even when the metadata endpoint is "
                         "disabled (EC2-IMDS's own check treats a disabled endpoint as passing); the edit is the same.")
        return self.proposed(
            (finding,), target_of(instance, basis), Impact.IN_PLACE, "IMDSV2_NOT_REQUIRED",
            "Requires IMDSv2 session tokens in place; no cloud change was applied.",
            edits=(SetAttribute(instance, ("metadata_options", "http_tokens"), '"required"'),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=tuple(notes),
        )
