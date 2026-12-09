# SPDX-License-Identifier: Apache-2.0
"""S3-OWN: enforce bucket-owner ownership (BucketOwnerEnforced) so ACLs are disabled."""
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
from nimbus.rules.s3_common import bound, has_inline, match_bucket

OWNERSHIP_TYPE = "aws_s3_bucket_ownership_controls"
ACL_TYPE = "aws_s3_bucket_acl"
FILENAME = "nimbus_s3_ownership.tf"
REASON = "S3_ACLS_ENABLED"

NOTES = (
    "Under BucketOwnerEnforced, object ACL grants stop affecting access; access is decided by policies only.",
    "Re-enabling ACLs later restores the grants that were stored before the change.",
    "Server access log delivery and other writers that rely on ACL grants fail under this setting; "
    "Nimbus does not check for them.",
    "Destroying `aws_s3_bucket_acl` is a no-op in AWS, so destroying it does not reset ACLs.",
)
OVERWRITE_NOTE = (
    "PutBucketOwnershipControls replaces ownership controls configured outside Terraform; "
    "if one exists, import it first (import ID = bucket name)."
)


def _hcl(label: str, bucket_ref: str) -> str:
    return (
        f'resource "{OWNERSHIP_TYPE}" "{label}" {{\n'
        f"  bucket = {bucket_ref}.id\n"
        "\n"
        "  rule {\n"
        '    object_ownership = "BucketOwnerEnforced"\n'
        "  }\n"
        "}\n"
    )


def _own_refuse(message: str) -> NimbusError:
    return NimbusError("EXISTING_OWNERSHIP_CONFIGURATION", message)


class S3OwnershipEnforced(PerFindingRule):
    rule_id = "S3-OWN"
    title = "S3 bucket ACLs disabled (BucketOwnerEnforced)"
    check_ids = frozenset({"s3_bucket_acl_prohibited"})
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        match = match_bucket(ctx, finding)
        bucket = match.bucket
        own, own_unknown = bound(ctx, match, OWNERSHIP_TYPE)
        acl, acl_unknown = bound(ctx, match, ACL_TYPE)
        if acl or acl_unknown or has_inline(bucket, "acl") or has_inline(bucket, "grant"):
            raise NimbusError(
                "EXISTING_ACL_CONFIGURATION",
                "The bucket (or a possibly matching `aws_s3_bucket_acl`) configures ACLs; they stop working under "
                "BucketOwnerEnforced (PutBucketAcl fails with AccessControlListNotSupported). Remove them first.")
        if own_unknown or len(own) > 1:
            raise _own_refuse("Several or unprovable ownership controls may manage this bucket; keep exactly one.")
        target = target_of(bucket, match.basis)
        if own:
            resource = own[0]
            rules = resource.nested("rule")
            if len(rules) != 1 or resource.has_dynamic("rule"):
                raise _own_refuse(f"{resource.address} does not have exactly one static `rule` block.")
            return self.proposed(
                (finding,), target, Impact.IN_PLACE, REASON,
                f"Sets object_ownership of {resource.address} to BucketOwnerEnforced in place; "
                "no cloud change was applied.",
                edits=(SetAttribute(resource, ("rule", "object_ownership"), '"BucketOwnerEnforced"'),),
                disruption=Disruption.CLIENT_IMPACT, notes=NOTES,
            )
        label = f"nimbus_{bucket.label}"
        return self.proposed(
            (finding,), target, Impact.ADDITIVE, REASON,
            "Enforces bucket-owner ownership with a new resource; no cloud change was applied.",
            edits=(NewResource.beside(bucket, OWNERSHIP_TYPE, label, _hcl(label, bucket.local_address), FILENAME),),
            disruption=Disruption.CLIENT_IMPACT, remote_overwrite=True, notes=(OVERWRITE_NOTE, *NOTES),
        )
