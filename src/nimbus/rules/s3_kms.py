# SPDX-License-Identifier: Apache-2.0
"""S3-KMS: default bucket encryption with SSE-KMS (new resource or in-place AES256 -> aws:kms)."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding, Target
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

SSE_TYPE = "aws_s3_bucket_server_side_encryption_configuration"
FILENAME = "nimbus_s3_encryption.tf"
INLINE = "server_side_encryption_configuration"
KMS_ALGORITHMS = ("aws:kms", "aws:kms:dsse")
REASON = "S3_KMS_ENCRYPTION_MISSING"

NOTES = (
    "Without `kms_master_key_id` S3 uses the AWS managed key `aws/s3`, which cannot be shared across "
    "accounts; cross-account readers need a customer managed key whose key policy grants them access.",
    "Writers need `kms:GenerateDataKey` and readers `kms:Decrypt` on the key; review IAM and key policies first.",
    "Default encryption applies to new objects only; existing objects keep their encryption until rewritten.",
    "A server access logging destination bucket must stay on SSE-S3 (AES256); do not apply this to a log bucket.",
    "`bucket_key_enabled = true` reduces KMS request volume and cost.",
)
OVERWRITE_NOTE = (
    "PutBucketEncryption replaces any default encryption configured outside Terraform; if one exists, "
    "import it first (import ID = bucket name)."
)


def _hcl(label: str, bucket_ref: str, key_arn: str | None = None) -> str:
    algorithm = "sse_algorithm     " if key_arn else "sse_algorithm "
    key = f'      kms_master_key_id = "{key_arn}"\n' if key_arn else ""
    return (
        f'resource "{SSE_TYPE}" "{label}" {{\n'
        f"  bucket = {bucket_ref}.id\n"
        "\n"
        "  rule {\n"
        "    apply_server_side_encryption_by_default {\n"
        f'      {algorithm}= "aws:kms"\n'
        f"{key}"
        "    }\n"
        "    bucket_key_enabled = true\n"
        "  }\n"
        "}\n"
    )


def _refuse(message: str) -> NimbusError:
    return NimbusError("EXISTING_ENCRYPTION_CONFIGURATION", message)


class S3KmsEncryption(PerFindingRule):
    rule_id = "S3-KMS"
    title = "S3 default encryption with SSE-KMS"
    check_ids = frozenset({"s3_bucket_kms_encryption"})
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE, Impact.MIGRATION)
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        arn = ctx.optional_kms_key_arn(self.rule_id)
        match = match_bucket(ctx, finding)
        bucket = match.bucket
        this, unknown = bound(ctx, match, SSE_TYPE)
        if unknown:
            raise _refuse("An encryption configuration in the configuration may target this bucket; "
                          "reconcile ownership manually.")
        if has_inline(bucket, INLINE):
            if this:
                raise _refuse("The bucket has both inline and standalone encryption configurations; "
                              "reconcile them manually.")
            return self._migration(finding, match, arn)
        if len(this) > 1:
            raise _refuse("Several encryption configurations manage this bucket; keep exactly one.")
        target = target_of(bucket, match.basis)
        if this:
            return self._in_place(finding, this[0], match, target, arn)
        label = f"nimbus_{bucket.label}"
        return self.proposed(
            (finding,), target, Impact.ADDITIVE, REASON,
            "Adds SSE-KMS default encryption as a new resource; no cloud change was applied.",
            edits=(NewResource.beside(bucket, SSE_TYPE, label, _hcl(label, bucket.local_address, arn), FILENAME),),
            disruption=Disruption.CLIENT_IMPACT, remote_overwrite=True, notes=(OVERWRITE_NOTE, *NOTES),
        )

    def _in_place(self, finding: NormalizedFinding, sse: Resource, match: BucketMatch, target: Target,
                  arn: str | None) -> Outcome:
        rules = sse.nested("rule")
        if len(rules) != 1 or sse.has_dynamic("rule"):
            raise _refuse(f"{sse.address} does not have exactly one static `rule` block; edit it manually.")
        rule = rules[0]
        defaults = rule.nested("apply_server_side_encryption_by_default")
        if len(defaults) != 1 or rule.has_dynamic("apply_server_side_encryption_by_default"):
            raise _refuse(f"{sse.address} has no single `apply_server_side_encryption_by_default` block.")
        tree = defaults[0].attributes.get("sse_algorithm")
        algorithm = NOT_LITERAL if tree is None else literal_value(tree)
        if tree is not None and algorithm is NOT_LITERAL:
            raise NimbusError("NON_LITERAL_ATTRIBUTE",
                                f"{sse.address}: `sse_algorithm` is an expression; change it manually.")
        if algorithm in KMS_ALGORITHMS:
            return self.no_change((finding,), "CONFIG_ALREADY_COMPLIANT",
                                  f"{sse.address} already declares SSE-KMS; apply it or check drift.", target,
                                  resolved=resolved_note(defaults[0], "sse_algorithm"))
        if algorithm != "AES256":
            raise _refuse(f"{sse.address} declares an unexpected `sse_algorithm`; edit it manually.")
        edits: tuple[SetAttribute, ...] = (
            SetAttribute(sse, ("rule", "apply_server_side_encryption_by_default", "sse_algorithm"), '"aws:kms"'),
            SetAttribute(sse, ("rule", "bucket_key_enabled"), "true"),
        )
        if arn is not None:
            edits += (SetAttribute(
                sse, ("rule", "apply_server_side_encryption_by_default", "kms_master_key_id"), f'"{arn}"'),)
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, REASON,
            f"Switches {sse.address} from AES256 to SSE-KMS in place; no cloud change was applied.",
            edits=edits, disruption=Disruption.CLIENT_IMPACT, notes=NOTES,
        )

    def _migration(self, finding: NormalizedFinding, match: BucketMatch, arn: str | None) -> Outcome:
        bucket = match.bucket
        new = NewResource.beside(bucket, SSE_TYPE, f"nimbus_{bucket.label}", "", FILENAME)
        guide = migration_guide(
            self.rule_id, bucket.address,
            title=f"S3-KMS: move the inline encryption of {bucket.address} to a standalone resource",
            why=(f"`{bucket.address}` declares the deprecated inline `{INLINE}` block; a standalone "
                 f"`{SSE_TYPE}` next to it would fight over the same bucket setting."),
            steps=[
                f"Add the resource below next to `{bucket.address}` (in the directory of `{bucket.source_file}`).",
                f"Add the `import` block below to the root module so Terraform adopts the bucket's current "
                f"encryption configuration (import ID = bucket name `{match.name}`).",
                (f"Delete the inline `{INLINE}` block from `{bucket.address}` in `{bucket.source_file}`. "
                 "The provider treats it as optional and computed, so removing it does not change the bucket."),
                (f"Run `terraform plan -out=tfplan`; expect `{new.address}` to be imported and updated in place "
                 f"to `aws:kms`, and no delete or replace of `{bucket.address}`."),
                "Run `terraform show -json tfplan > plan.json` and `nimbus verify-plan`, then apply.",
                "After the apply, the `import` block is a no-op and can be removed.",
            ],
            snippets=[
                ("Import block (root module)", f'import {{\n  to = {new.address}\n  id = "{match.name}"\n}}\n'),
                ("Standalone SSE-KMS resource", _hcl(new.label, bucket.local_address, arn)),
            ],
            caveats=NOTES,
        )
        return self.proposed(
            (finding,), target_of(bucket, match.basis), Impact.MIGRATION, "S3_LEGACY_INLINE_ENCRYPTION",
            "The bucket uses a legacy inline encryption block; follow the migration guide (no patch).",
            guide=guide, disruption=Disruption.CLIENT_IMPACT, notes=NOTES,
        )
