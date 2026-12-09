# SPDX-License-Identifier: Apache-2.0
"""S3-ACCT: turn on the account-level S3 public access block flags Prowler evaluates.

`aws_s3_account_public_access_block` is an account-wide singleton, so there is no region gate;
findings from several regions produce identical edits that the engine deduplicates. The provider sends
all four flags on every create and update (an undeclared flag is sent as false), so a new block declares
all four; an existing block keeps its other two flags as declared.
"""
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    account_singleton,
    target_of,
)

BLOCK_TYPE = "aws_s3_account_public_access_block"
LABEL = "nimbus"
FILENAME = "nimbus_s3_account_pab.tf"
FLAGS = ("ignore_public_acls", "restrict_public_buckets")  # the two flags Prowler evaluates
NEW_HCL = (
    f'resource "{BLOCK_TYPE}" "{LABEL}" {{\n'
    "  block_public_acls       = true\n"
    "  block_public_policy     = true\n"
    "  ignore_public_acls      = true\n"
    "  restrict_public_buckets = true\n"
    "}\n"
)
NOTES = (
    "Account-wide: public ACLs are ignored and buckets with public policies become restricted "
    "for every bucket in the account.",
    "Destroying this resource later removes the account-level block.",
)


class S3AccountPublicAccessBlock(PerFindingRule):
    rule_id = "S3-ACCT"
    title = "S3 account-level public access block"
    check_ids = frozenset({"s3_account_level_public_access_blocks"})
    match_basis = (MatchBasis.SINGLETON,)
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        existing = account_singleton(ctx, BLOCK_TYPE)
        if existing is None:
            return self.new_singleton(
                (finding,), ctx, NewResource(BLOCK_TYPE, LABEL, NEW_HCL, FILENAME),
                "S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING",
                "Adds the account-level S3 public access block (all four flags true) as a new resource; "
                "no cloud change was applied.",
                disruption=Disruption.CLIENT_IMPACT,
                notes=NOTES + (
                    "All four flags are declared because the provider sends every flag: block_public_acls and "
                    "block_public_policy also reject new public ACLs and public bucket policies account-wide.",
                ),
            )
        return self.proposed(
            (finding,), target_of(existing, MatchBasis.SINGLETON), Impact.IN_PLACE,
            "S3_ACCOUNT_PUBLIC_ACCESS_BLOCK_MISSING",
            f"Sets ignore_public_acls and restrict_public_buckets to true on the existing {BLOCK_TYPE} in place; "
            "no cloud change was applied.",
            edits=tuple(SetAttribute(existing, (flag,), "true") for flag in FLAGS),
            disruption=Disruption.CLIENT_IMPACT, notes=NOTES,
        )
