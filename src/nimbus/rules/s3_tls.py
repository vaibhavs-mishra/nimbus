# SPDX-License-Identifier: Apache-2.0
"""S3-TLS: deny requests without TLS through the bucket policy (new policy or merge guide)."""
import re
from dataclasses import dataclass

from lark import Token, Tree

from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    migration_guide,
    target_of,
)
from nimbus.rules.s3_common import (
    BUCKET_TYPE,
    BucketMatch,
    bound,
    has_inline,
    match_bucket,
)
from nimbus.terraform_reader import (
    Resource,
    TerraformIndex,
    literal_string,
    literal_value,
    traversal,
)
from nimbus.tf_eval import NOT_LITERAL

POLICY_TYPE = "aws_s3_bucket_policy"
FILENAME = "nimbus_s3_tls.tf"
SID = "NimbusDenyInsecureTransport"
_BUCKET_ARN = re.compile(r"arn:(aws[a-z-]*):s3:::(.+)\Z", re.ASCII)

CLIENT_NOTE = "Clients that call S3 over plain HTTP (`aws:SecureTransport = false`) get AccessDenied."
OVERWRITE_NOTE = (
    "PutBucketPolicy replaces the whole bucket policy, including one set outside Terraform. If the bucket "
    "already has a policy, do not apply this file: import it (import ID = bucket name) and merge the statement."
)
MERGE_NOTES = (
    CLIENT_NOTE,
    "`source_policy_documents` statements need unique `Sid`s; keep the existing statements unchanged.",
)


def _hcl(label: str, bucket_ref: str) -> str:
    return (
        f'resource "{POLICY_TYPE}" "{label}" {{\n'
        f"  bucket = {bucket_ref}.id\n"
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [\n"
        "      {\n"
        f'        Sid       = "{SID}"\n'
        '        Effect    = "Deny"\n'
        '        Principal = "*"\n'
        '        Action    = "s3:*"\n'
        "        Resource = [\n"
        f"          {bucket_ref}.arn,\n"
        f'          "${{{bucket_ref}.arn}}/*",\n'
        "        ]\n"
        "        Condition = {\n"
        "          Bool = {\n"
        '            "aws:SecureTransport" = "false"\n'
        "          }\n"
        "        }\n"
        "      },\n"
        "    ]\n"
        "  })\n"
        "}\n"
    )


def _document(label: str, current: str, arn: str, objects: str) -> str:
    return (
        f'data "aws_iam_policy_document" "{label}" {{\n'
        f"  source_policy_documents = [{current}]\n"
        "\n"
        "  statement {\n"
        f'    sid     = "{SID}"\n'
        '    effect  = "Deny"\n'
        '    actions = ["s3:*"]\n'
        "    resources = [\n"
        f"      {arn},\n"
        f"      {objects},\n"
        "    ]\n"
        "\n"
        "    principals {\n"
        '      type        = "*"\n'
        '      identifiers = ["*"]\n'
        "    }\n"
        "\n"
        "    condition {\n"
        '      test     = "Bool"\n'
        '      variable = "aws:SecureTransport"\n'
        '      values   = ["false"]\n'
        "    }\n"
        "  }\n"
        "}\n"
    )


def _current_policy(resource: Resource, index: TerraformIndex, attribute: str) -> str:
    """The single-line source of `attribute`, or a paste marker for longer expressions."""
    tree = resource.attributes[attribute]
    text = index.sources.get(resource.source_file, "")[tree.meta.start_pos:tree.meta.end_pos].strip()
    if text and "\n" not in text and "\r" not in text and "`" not in text and len(text) <= 200:
        return text
    return f"\n    # paste the current `{attribute}` expression of {resource.address} here\n  "


@dataclass(frozen=True)
class _Expr:
    """A non-literal HCL expression inside a `jsonencode` argument (kept as its tree)."""
    tree: Tree[Token]


_OPAQUE = object()  # an object/tuple whose structure cannot be read literally


def _trees(tree: Tree[Token]) -> list[Tree[Token]]:
    return [c for c in tree.children if isinstance(c, Tree) and c.data != "new_line_or_comment"]


def _structure(tree: Tree[Token]) -> object:
    """Python view of an HCL object/tuple/literal; `_Expr` leaves for expressions, `_OPAQUE` if unreadable."""
    node = tree.children[0] if tree.data == "expr_term" and len(tree.children) == 1 \
        and isinstance(tree.children[0], Tree) else tree
    if node.data == "object":
        out: dict[str, object] = {}
        for element in _trees(node):
            parts = _trees(element)
            if element.data != "object_elem" or len(parts) != 2 or parts[0].data != "object_elem_key":
                return _OPAQUE
            key_trees = _trees(parts[0])
            if len(key_trees) != 1:
                return _OPAQUE
            key_tree = key_trees[0]
            key = str(key_tree.children[0]) if key_tree.data == "identifier" and len(key_tree.children) == 1 \
                else literal_string(key_tree)
            if key is None or key in out:
                return _OPAQUE
            out[key] = _structure(parts[1])
        return out
    if node.data == "tuple":
        return [_structure(c) for c in _trees(node)]
    value = literal_value(tree)
    return _Expr(tree) if value is NOT_LITERAL else value


def _jsonencode_document(resource: Resource) -> object:
    tree = resource.attributes["policy"]
    call = tree.children[0] if tree.data == "expr_term" and len(tree.children) == 1 else None
    if not isinstance(call, Tree) or call.data != "function_call":
        return _OPAQUE
    parts = _trees(call)
    if len(parts) != 2 or parts[0].data != "identifier" or str(parts[0].children[0]) != "jsonencode" \
            or parts[1].data != "arguments":
        return _OPAQUE
    arguments = _trees(parts[1])
    # A lone argument; any other token (e.g. `...` expansion) makes the call unreadable.
    if len(arguments) != 1 or any(isinstance(c, Token) and str(c) != "," for c in parts[1].children):
        return _OPAQUE
    return _structure(arguments[0])


def _as_list(value: object) -> list[object]:
    return value if isinstance(value, list) else [value]


def _same_bucket(label: str, policy: Resource, match: BucketMatch, index: TerraformIndex) -> bool:
    target = next((r for r in index.of_type(BUCKET_TYPE)
                   if r.module_path == policy.module_path and r.label == label), None)
    if target is None:
        return False
    return target is match.bucket or (
        "bucket" in target.attributes and literal_string(target.attributes["bucket"]) == match.name)


def _covers_objects(resource: object, policy: Resource, match: BucketMatch, index: TerraformIndex) -> bool:
    """`*`, the literal objects ARN, or `"${aws_s3_bucket.<this bucket>.arn}/*"`."""
    if isinstance(resource, str):
        arn = resource.split(":", 5)
        return resource == "*" or (len(arn) == 6 and arn[0] == "arn" and arn[1].startswith("aws")
                                   and arn[2] == "s3" and arn[3] == arn[4] == "" and arn[5] in (f"{match.name}/*", "*"))
    if not isinstance(resource, _Expr):
        return False
    tree = resource.tree
    string = tree.children[0] if tree.data == "expr_term" and len(tree.children) == 1 else None
    if not isinstance(string, Tree) or string.data != "string":
        return False
    parts = [c for c in string.children if isinstance(c, Tree)]
    if len(parts) != 2 or any(p.data != "string_part" for p in parts):
        return False
    head, tail = parts
    if len(head.children) != 1 or not isinstance(head.children[0], Tree) or head.children[0].data != "interpolation" \
            or not all(isinstance(c, Token) for c in tail.children) or "".join(map(str, tail.children)) != "/*":
        return False
    inner = _trees(head.children[0])
    ref = traversal(inner[0]) if len(inner) == 1 else None
    return ref is not None and len(ref) == 3 and ref[0] == BUCKET_TYPE and ref[2] == "arn" \
        and _same_bucket(ref[1], policy, match, index)


def _insecure_transport_condition(condition: object) -> bool:
    """Exactly `{ Bool = { "aws:SecureTransport" = "false" | false } }` (optionally a one-element list)."""
    if not isinstance(condition, dict) or set(condition) != {"Bool"}:
        return False
    test = condition["Bool"]
    if not isinstance(test, dict) or set(test) != {"aws:SecureTransport"}:
        return False
    value = test["aws:SecureTransport"]
    value = value[0] if isinstance(value, list) and len(value) == 1 else value
    return value == "false" or value is False


def _denies_insecure_transport(statement: object, policy: Resource, match: BucketMatch, index: TerraformIndex) -> bool:
    """Prowler's PASS shape: public Deny on s3:PutObject whose only condition is SecureTransport=false."""
    if not isinstance(statement, dict) or set(statement) - {"Sid", "Effect", "Principal", "Action", "Resource",
                                                            "Condition"}:
        return False
    principal = statement.get("Principal")
    if isinstance(principal, dict) and set(principal) == {"AWS"}:
        principal = principal["AWS"]
    actions = _as_list(statement.get("Action"))
    return (
        statement.get("Effect") == "Deny"
        and _as_list(principal) == ["*"]
        and any(isinstance(a, str) and a.lower() in ("*", "s3:*", "s3:putobject") for a in actions)
        and _insecure_transport_condition(statement.get("Condition"))
        and any(_covers_objects(r, policy, match, index) for r in _as_list(statement.get("Resource")))
    )


def _enforces_tls(policy: Resource, match: BucketMatch, index: TerraformIndex) -> bool:
    document = _jsonencode_document(policy)
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement")
    return any(_denies_insecure_transport(s, policy, match, index) for s in _as_list(statements))


def _arns(match: BucketMatch, finding: NormalizedFinding, module_path: tuple[str, ...]) -> tuple[str, str]:
    """Bucket and object ARN expressions usable in a module at `module_path`."""
    if module_path == match.bucket.module_path:
        ref = match.bucket.local_address
        return f"{ref}.arn", f'"${{{ref}.arn}}/*"'
    parsed = _BUCKET_ARN.match(finding.resource_uid or "")
    partition = parsed.group(1) if parsed and parsed.group(2) == match.name else "aws"
    arn = f"arn:{partition}:s3:::{match.name}"
    return f'"{arn}"', f'"{arn}/*"'


class S3SecureTransport(PerFindingRule):
    rule_id = "S3-TLS"
    title = "S3 bucket policy denying insecure transport"
    check_ids = frozenset({"s3_bucket_secure_transport_policy"})
    impacts = (Impact.ADDITIVE, Impact.MIGRATION)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        match = match_bucket(ctx, finding)
        bucket = match.bucket
        this, unknown = bound(ctx, match, POLICY_TYPE)
        if unknown or len(this) > 1:
            raise NimbusError("EXISTING_BUCKET_POLICY",
                                "A bucket policy in the configuration may target this bucket, or several do; "
                                "reconcile ownership manually.")
        inline = has_inline(bucket, "policy")
        if inline and (this or "policy" not in bucket.attributes):
            raise NimbusError("EXISTING_BUCKET_POLICY",
                                "The bucket policy is declared inline in an unsupported shape or twice; "
                                "reconcile it manually.")
        if inline:
            return self._legacy(finding, ctx, match)
        if this:
            if "policy" in this[0].attributes and _enforces_tls(this[0], match, ctx.index):
                return self.no_change((finding,), "CONFIG_ALREADY_COMPLIANT",
                                      f"{this[0].address} already denies non-TLS requests; apply it or check drift.",
                                      target_of(bucket, match.basis))
            return self._merge(finding, ctx, match, this[0])
        label = f"nimbus_{bucket.label}"
        return self.proposed(
            (finding,), target_of(bucket, match.basis), Impact.ADDITIVE, "S3_SECURE_TRANSPORT_POLICY_MISSING",
            "Adds a bucket policy that denies non-TLS requests; no cloud change was applied.",
            edits=(NewResource.beside(bucket, POLICY_TYPE, label, _hcl(label, bucket.local_address), FILENAME),),
            disruption=Disruption.CLIENT_IMPACT, remote_overwrite=True, notes=(OVERWRITE_NOTE, CLIENT_NOTE),
        )

    def _merge(self, finding: NormalizedFinding, ctx: RuleContext, match: BucketMatch, policy: Resource) -> Outcome:
        if "policy" not in policy.attributes:
            raise NimbusError("EXISTING_BUCKET_POLICY", f"{policy.address} has no `policy` argument; edit it manually.")
        data = f"nimbus_{match.bucket.label}_tls"
        arn, objects = _arns(match, finding, policy.module_path)
        guide = migration_guide(
            self.rule_id, policy.address,
            title=f"S3-TLS: add the TLS-only statement to the existing policy of bucket {match.name}",
            why=(f"`{policy.address}` already manages the bucket policy and PutBucketPolicy replaces the whole "
                 "document; the deny statement must be merged into it (an in-place `policy` update)."),
            steps=[
                (f"Add the data source below next to `{policy.address}` (in the directory of "
                 f"`{policy.source_file}`); it merges the current document with the deny statement."),
                (f"In `{policy.address}` (`{policy.source_file}`), set "
                 f"`policy = data.aws_iam_policy_document.{data}.json`. Leave `bucket` unchanged: "
                 "changing it forces replacement."),
                (f"Run `terraform plan -out=tfplan`; expect only an in-place `update` of `{policy.address}` "
                 "and no delete or replace."),
                "Run `terraform show -json tfplan > plan.json` and `nimbus verify-plan`, then apply.",
            ],
            snippets=[
                ("Merged policy document", _document(data, _current_policy(policy, ctx.index, "policy"),
                                                     arn, objects)),
                (f"Updated argument in {policy.address}", f"policy = data.aws_iam_policy_document.{data}.json\n"),
            ],
            caveats=MERGE_NOTES,
        )
        return self.proposed(
            (finding,), target_of(match.bucket, match.basis), Impact.MIGRATION, "S3_BUCKET_POLICY_MERGE_REQUIRED",
            "A bucket policy already manages this bucket; merge the TLS statement as the guide shows (no patch).",
            guide=guide, disruption=Disruption.CLIENT_IMPACT, notes=MERGE_NOTES,
        )

    def _legacy(self, finding: NormalizedFinding, ctx: RuleContext, match: BucketMatch) -> Outcome:
        bucket = match.bucket
        data = f"nimbus_{bucket.label}_tls"
        new = NewResource.beside(bucket, POLICY_TYPE, f"nimbus_{bucket.label}", "", FILENAME)
        arn, objects = _arns(match, finding, bucket.module_path)
        resource = (
            f'resource "{POLICY_TYPE}" "{new.label}" {{\n'
            f"  bucket = {bucket.local_address}.id\n"
            f"  policy = data.aws_iam_policy_document.{data}.json\n"
            "}\n"
        )
        guide = migration_guide(
            self.rule_id, bucket.address,
            title=f"S3-TLS: move the inline policy of {bucket.address} to aws_s3_bucket_policy",
            why=(f"`{bucket.address}` sets the deprecated inline `policy` argument; a separate "
                 f"`{POLICY_TYPE}` next to it would fight over the same policy document."),
            steps=[
                (f"Add the data source and the resource below next to `{bucket.address}` (in the directory of "
                 f"`{bucket.source_file}`); the data source merges the current statements with the deny statement."),
                (f"Add the `import` block below to the root module so Terraform adopts the existing policy "
                 f"(import ID = bucket name `{match.name}`)."),
                (f"Remove the `policy` argument from `{bucket.address}` in `{bucket.source_file}`. The provider "
                 "treats it as optional and computed, so removing it does not delete the remote policy."),
                (f"Run `terraform plan -out=tfplan`; expect `{new.address}` to be imported and updated in place, "
                 f"and no delete or replace of `{bucket.address}`."),
                "Run `terraform show -json tfplan > plan.json` and `nimbus verify-plan`, then apply.",
                "After the apply, the `import` block is a no-op and can be removed.",
            ],
            snippets=[
                ("Import block (root module)", f'import {{\n  to = {new.address}\n  id = "{match.name}"\n}}\n'),
                ("Merged policy document", _document(data, _current_policy(bucket, ctx.index, "policy"),
                                                     arn, objects)),
                ("Standalone bucket policy", resource),
            ],
            caveats=(*MERGE_NOTES, "Apply the removal and the import in the same run so the policy is never unmanaged."),
        )
        return self.proposed(
            (finding,), target_of(bucket, match.basis), Impact.MIGRATION, "S3_LEGACY_INLINE_POLICY",
            "The bucket uses a legacy inline policy; follow the migration guide (no patch).",
            guide=guide, disruption=Disruption.CLIENT_IMPACT, notes=MERGE_NOTES,
        )
