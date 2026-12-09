# SPDX-License-Identifier: Apache-2.0
"""S3-PAB: add a bucket-level public access block, or complete the one that owns the bucket."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    target_of,
)
from nimbus.rules.s3_common import bound, match_bucket

PAB_TYPE = "aws_s3_bucket_public_access_block"
FILENAME = "nimbus_public_access.tf"
IMMEDIATE_NOTE = ("Public bucket policies and ACLs stop granting access immediately; check intentionally public "
                  "content.")


class S3PublicAccessBlock(PerFindingRule):
    rule_id = "S3-PAB"
    title = "S3 bucket-level public access block"
    check_ids = frozenset({"s3_bucket_level_public_access_block"})
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        match = match_bucket(ctx, finding)
        bucket = match.bucket
        owned, unknown = bound(ctx, match, PAB_TYPE)
        if unknown or len(owned) > 1:
            raise NimbusError(
                "EXISTING_PUBLIC_ACCESS_BLOCK",
                "A public access block in the configuration targets or may target this bucket; reconcile ownership manually.",
            )
        target = target_of(bucket, match.basis)
        if owned:
            # Prowler checks only these two flags; the owned block is completed in place.
            pab = owned[0]
            return self.proposed(
                (finding,), target, Impact.IN_PLACE, "S3_PUBLIC_ACCESS_BLOCK_INCOMPLETE",
                "Completes the existing public access block in place; no cloud change was applied.",
                edits=(SetAttribute(pab, ("ignore_public_acls",), "true"),
                       SetAttribute(pab, ("restrict_public_buckets",), "true")),
                disruption=Disruption.CLIENT_IMPACT,
                notes=(f"Edits {pab.address}, which already manages this bucket.",
                       "Public ACLs are ignored and public-policy access is restricted immediately; "
                       "check intentionally public content."),
            )
        label = f"nimbus_{bucket.label}"
        if any(p.label == label and p.module_path == bucket.module_path for p in ctx.index.of_type(PAB_TYPE)):
            raise NimbusError(
                "EXISTING_PUBLIC_ACCESS_BLOCK",
                "The generated public access block label already exists; reconcile manually.",
            )
        hcl = (
            f'resource "{PAB_TYPE}" "{label}" {{\n'
            f"  bucket = {bucket.local_address}.id\n"
            "\n"
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}\n"
        )
        return self.proposed(
            (finding,), target, Impact.ADDITIVE, "S3_PUBLIC_ACCESS_BLOCK_MISSING",
            "Adds a bucket-level public access block as a new resource; no cloud change was applied.",
            edits=(NewResource.beside(bucket, PAB_TYPE, label, hcl, FILENAME),),
            disruption=Disruption.CLIENT_IMPACT, remote_overwrite=True,
            notes=("PutPublicAccessBlock replaces any bucket-level block configured outside Terraform.", IMMEDIATE_NOTE),
        )
