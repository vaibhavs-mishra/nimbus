# SPDX-License-Identifier: Apache-2.0
"""Shared S3 matching and conservative sub-resource binding for S3 rules."""
import re
from dataclasses import dataclass
from enum import Enum

from nimbus.errors import NimbusError
from nimbus.models import MatchBasis, NormalizedFinding
from nimbus.rules.base import RuleContext, match_resource
from nimbus.terraform_reader import Resource, TerraformIndex, literal_string, traversal

BUCKET_TYPE = "aws_s3_bucket"
# Characters allowed in names placed into generated HCL/Markdown (covers legacy bucket names).
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z", re.ASCII)


class Binding(Enum):
    THIS = "this"  # provably manages the finding's bucket
    OTHER = "other"  # provably manages a different bucket
    UNKNOWN = "unknown"  # may manage the finding's bucket


@dataclass(frozen=True)
class BucketMatch:
    bucket: Resource
    basis: MatchBasis
    name: str  # real bucket name (literal, or the finding's name when matched through state)


def match_bucket(ctx: RuleContext, finding: NormalizedFinding) -> BucketMatch:
    bucket, basis = match_resource(ctx, finding, BUCKET_TYPE, "bucket")
    literal = literal_string(bucket.attributes["bucket"]) if "bucket" in bucket.attributes else None
    name = literal if literal is not None else finding.resource_name
    if not _SAFE_NAME.fullmatch(name or ""):
        raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                            "The bucket name contains characters Nimbus will not place in generated text.")
    return BucketMatch(bucket, basis, name)


def binding(sub: Resource, match: BucketMatch, index: TerraformIndex) -> Binding:
    """Which bucket a standalone S3 sub-resource manages; anything unprovable is UNKNOWN."""
    attrs = sub.attributes
    if "bucket" not in attrs or any(k in attrs for k in ("count", "for_each", "provider")):
        return Binding.UNKNOWN
    literal = literal_string(attrs["bucket"])
    if literal is not None:
        return Binding.THIS if literal == match.name else Binding.OTHER
    ref = traversal(attrs["bucket"])
    if ref is None or len(ref) != 3 or ref[0] != BUCKET_TYPE or ref[2] not in ("id", "bucket"):
        return Binding.UNKNOWN
    # References resolve inside the sub-resource's own module.
    target = next((r for r in index.of_type(BUCKET_TYPE)
                   if r.module_path == sub.module_path and r.label == ref[1]), None)
    if target is None:
        return Binding.UNKNOWN
    if target is match.bucket:
        return Binding.THIS
    other = literal_string(target.attributes["bucket"]) if "bucket" in target.attributes else None
    if other is None:
        return Binding.UNKNOWN
    return Binding.THIS if other == match.name else Binding.OTHER


def bound(ctx: RuleContext, match: BucketMatch, resource_type: str) -> tuple[list[Resource], list[Resource]]:
    """(resources provably managing the bucket, resources that may manage it)."""
    this, unknown = [], []
    for sub in ctx.index.of_type(resource_type):
        kind = binding(sub, match, ctx.index)
        if kind == Binding.THIS:
            this.append(sub)
        elif kind == Binding.UNKNOWN:
            unknown.append(sub)
    return this, unknown


def has_inline(bucket: Resource, name: str) -> bool:
    """The bucket sets a legacy inline argument or block `name` (dynamic included)."""
    return name in bucket.attributes or bool(bucket.nested(name)) or bucket.has_dynamic(name)
