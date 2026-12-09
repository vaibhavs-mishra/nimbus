# SPDX-License-Identifier: Apache-2.0
"""EBS-DEF: turn on EBS encryption by default for the region the root provider targets.

`aws_ebs_encryption_by_default` is a per-region singleton whose region comes
from its provider. Nimbus only acts when the root's default `provider "aws"`
declares a literal `region` equal to the finding's region; anything else could
silently target another region.
"""
from nimbus.errors import NimbusError
from nimbus.models import Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    account_singleton,
    flag,
    literal_attr,
    region_gate,
    target_of,
)

DEFAULT_TYPE = "aws_ebs_encryption_by_default"
LABEL = "nimbus"
FILENAME = "nimbus_ebs_default_encryption.tf"
NEW_HCL = f'resource "{DEFAULT_TYPE}" "{LABEL}" {{\n  enabled = true\n}}\n'
NEW_VOLUMES_NOTE = (
    "Only new EBS volumes and snapshot copies are encrypted; existing volumes stay unencrypted (see EBS-ENC).")


class EbsDefaultEncryption(PerFindingRule):
    rule_id = "EBS-DEF"
    title = "EBS encryption by default"
    check_ids = frozenset({"ec2_ebs_default_encryption"})
    match_basis = (MatchBasis.SINGLETON,)
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        region = region_gate(ctx, finding, DEFAULT_TYPE)
        existing = account_singleton(ctx, DEFAULT_TYPE)
        if existing is None:
            return self.new_singleton(
                (finding,), ctx, NewResource(DEFAULT_TYPE, LABEL, NEW_HCL, FILENAME), "EBS_DEFAULT_ENCRYPTION_MISSING",
                f"Adds EBS encryption by default for {region} as a new resource; no cloud change was applied.",
                notes=(NEW_VOLUMES_NOTE, "Destroying this resource later disables encryption by default for the region."),
            )
        target = target_of(existing, MatchBasis.SINGLETON)
        value = literal_attr(existing, "enabled")
        enabled = True if value is None else flag(value)  # absent or null: the provider default, true
        if enabled is True:
            return self.compliant(
                (finding,), target, existing, "enabled",
                message="Terraform already enables EBS encryption by default; apply it or check drift.")
        if enabled is None:
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                              f"{existing.address}: `enabled` has an unexpected literal type; edit it manually.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "EBS_DEFAULT_ENCRYPTION_DISABLED",
            f"Sets enabled = true on the existing {DEFAULT_TYPE} in place; no cloud change was applied.",
            edits=(SetAttribute(existing, ("enabled",), "true"),),
            notes=(NEW_VOLUMES_NOTE,),
        )
