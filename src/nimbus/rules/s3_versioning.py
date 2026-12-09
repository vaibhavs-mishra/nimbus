# SPDX-License-Identifier: Apache-2.0
"""S3-VER: enable bucket versioning (new resource or in-place Suspended/Disabled -> Enabled)."""
from nimbus.errors import NimbusError
from nimbus.models import Impact, NormalizedFinding, Target
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    migration_guide,
    resolved_note,
    target_of,
)
from nimbus.rules.s3_common import BucketMatch, bound, has_inline, match_bucket
from nimbus.terraform_reader import Resource, literal_value
from nimbus.tf_eval import NOT_LITERAL

VERSIONING_TYPE = "aws_s3_bucket_versioning"
FILENAME = "nimbus_s3_versioning.tf"
INLINE = "versioning"
REASON = "S3_VERSIONING_DISABLED"

NOTES = (
    "Enabling versioning is irreversible: the bucket can afterwards only be Suspended, never unversioned again.",
    "Noncurrent object versions add storage cost; add noncurrent-version expiration to lifecycle rules.",
    "After versioning is first enabled, AWS recommends waiting about 15 minutes before writing objects.",
)
OVERWRITE_NOTE = (
    "PutBucketVersioning replaces the versioning state configured outside Terraform (including MFA delete); "
    "if one exists, import it first (import ID = bucket name)."
)


def _hcl(label: str, bucket_ref: str) -> str:
    return (
        f'resource "{VERSIONING_TYPE}" "{label}" {{\n'
        f"  bucket = {bucket_ref}.id\n"
        "\n"
        "  versioning_configuration {\n"
        '    status = "Enabled"\n'
        "  }\n"
        "}\n"
    )


def _refuse(message: str) -> NimbusError:
    return NimbusError("EXISTING_VERSIONING_CONFIGURATION", message)


class S3Versioning(PerFindingRule):
    rule_id = "S3-VER"
    title = "S3 bucket versioning"
    check_ids = frozenset({"s3_bucket_object_versioning"})
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE, Impact.MIGRATION)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        match = match_bucket(ctx, finding)
        bucket = match.bucket
        this, unknown = bound(ctx, match, VERSIONING_TYPE)
        if unknown:
            raise _refuse("A versioning configuration in the configuration may target this bucket; "
                          "reconcile ownership manually.")
        if has_inline(bucket, INLINE):
            if this:
                raise _refuse("The bucket has both inline and standalone versioning configurations; "
                              "reconcile them manually.")
            return self._migration(finding, match)
        if len(this) > 1:
            raise _refuse("Several versioning configurations manage this bucket; keep exactly one.")
        target = target_of(bucket, match.basis)
        if this:
            return self._in_place(finding, this[0], target)
        label = f"nimbus_{bucket.label}"
        return self.proposed(
            (finding,), target, Impact.ADDITIVE, REASON,
            "Enables versioning with a new resource; no cloud change was applied.",
            edits=(NewResource.beside(bucket, VERSIONING_TYPE, label, _hcl(label, bucket.local_address), FILENAME),),
            remote_overwrite=True, notes=(OVERWRITE_NOTE, *NOTES),
        )

    def _in_place(self, finding: NormalizedFinding, versioning: Resource, target: Target) -> Outcome:
        configs = versioning.nested("versioning_configuration")
        if len(configs) != 1 or versioning.has_dynamic("versioning_configuration"):
            raise _refuse(f"{versioning.address} does not have exactly one static `versioning_configuration` block.")
        tree = configs[0].attributes.get("status")
        status = NOT_LITERAL if tree is None else literal_value(tree)
        if tree is not None and status is NOT_LITERAL:
            raise NimbusError("NON_LITERAL_ATTRIBUTE",
                                f"{versioning.address}: `status` is an expression; change it manually.")
        if status == "Enabled":
            return self.no_change((finding,), "CONFIG_ALREADY_COMPLIANT",
                                  f"{versioning.address} already enables versioning; apply it or check drift.", target,
                                  resolved=resolved_note(configs[0], "status"))
        if status not in ("Suspended", "Disabled"):
            raise _refuse(f"{versioning.address} declares an unexpected versioning `status`; edit it manually.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, REASON,
            f"Sets {versioning.address} to Enabled in place; no cloud change was applied.",
            edits=(SetAttribute(versioning, ("versioning_configuration", "status"), '"Enabled"'),),
            notes=NOTES,
        )

    def _migration(self, finding: NormalizedFinding, match: BucketMatch) -> Outcome:
        bucket = match.bucket
        new = NewResource.beside(bucket, VERSIONING_TYPE, f"nimbus_{bucket.label}", "", FILENAME)
        guide = migration_guide(
            self.rule_id, bucket.address,
            title=f"S3-VER: move the inline versioning of {bucket.address} to a standalone resource",
            why=(f"`{bucket.address}` declares the deprecated inline `{INLINE}` block; a standalone "
                 f"`{VERSIONING_TYPE}` next to it would fight over the same bucket setting."),
            steps=[
                f"Add the resource below next to `{bucket.address}` (in the directory of `{bucket.source_file}`).",
                (f"Add the `import` block below to the root module so Terraform adopts the bucket's current "
                 f"versioning state (import ID = bucket name `{match.name}`). If the bucket was never "
                 "versioned, omit the `import` block; the resource is then simply created."),
                (f"Delete the inline `{INLINE}` block from `{bucket.address}` in `{bucket.source_file}`. "
                 "The provider treats it as optional and computed, so removing it does not change the bucket."),
                (f"Run `terraform plan -out=tfplan`; expect `{new.address}` to be imported and updated in place "
                 f"(or created) with status `Enabled`, and no delete or replace of `{bucket.address}`."),
                "Run `terraform show -json tfplan > plan.json` and `nimbus verify-plan`, then apply.",
                "After the apply, the `import` block is a no-op and can be removed.",
            ],
            snippets=[
                ("Import block (root module)", f'import {{\n  to = {new.address}\n  id = "{match.name}"\n}}\n'),
                ("Standalone versioning resource", _hcl(new.label, bucket.local_address)),
            ],
            caveats=NOTES,
        )
        return self.proposed(
            (finding,), target_of(bucket, match.basis), Impact.MIGRATION, "S3_LEGACY_INLINE_VERSIONING",
            "The bucket uses a legacy inline versioning block; follow the migration guide (no patch).",
            guide=guide, notes=NOTES,
        )
