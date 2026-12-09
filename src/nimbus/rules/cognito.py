# SPDX-License-Identifier: Apache-2.0
"""COG-DEL and COG-PWD: Cognito user pool deletion protection and password policy, in place.

Prowler names a user pool by its id (`us-east-1_XXXX`), never by the Terraform pool name, so both rules match
through `--state` only. The password policy is only patched through an existing literal `password_policy`
block: the provider sends every attribute of a declared block (an undeclared boolean becomes `false`), so
creating a block with one attribute could weaken the live policy.
"""
from collections.abc import Callable
from dataclasses import dataclass

from nimbus.errors import NimbusError
from nimbus.models import Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    flag,
    literal_attr,
    match_resource,
    number,
    target_of,
)
from nimbus.terraform_reader import literal_value
from nimbus.tf_eval import NOT_LITERAL, Scalar

POOL = "aws_cognito_user_pool"
BLOCK = "password_policy"


class CognitoDeletionProtection(PerFindingRule):
    rule_id = "COG-DEL"
    title = "Cognito user pool deletion protection"
    check_ids = frozenset({"cognito_user_pool_deletion_protection_enabled"})
    match_basis = (MatchBasis.STATE_ID,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        pool, basis = match_resource(ctx, finding, POOL, None)
        target = target_of(pool, basis)
        value = literal_attr(pool, "deletion_protection")
        if value == "ACTIVE":
            return self.compliant((finding,), target, pool, "deletion_protection",
                                  message=f"{pool.address} already has deletion protection ACTIVE; apply it or "
                                  "check drift.")
        if value not in (None, "INACTIVE"):  # the provider default is INACTIVE, so absent is inserted
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                f"{pool.address}: `deletion_protection` has an unexpected literal; edit it manually.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "COGNITO_DELETION_PROTECTION_OFF",
            f"Sets deletion_protection of {pool.address} to ACTIVE in place; no cloud change was applied.",
            edits=(SetAttribute(pool, ("deletion_protection",), '"ACTIVE"'),),
            notes=(
                "While ACTIVE, a later `terraform destroy` or a replacement of this user pool fails until "
                "`deletion_protection` is set back to INACTIVE and applied.",
            ),
        )


@dataclass(frozen=True)
class _Setting:
    attribute: str
    value: str  # compliant HCL literal
    reason: str
    compliant: Callable[[Scalar], bool | None]  # None: literal of an unusable type


def _at_least_14(value: Scalar) -> bool | None:
    found = number(value)
    return None if found is None else found >= 14


SETTINGS: dict[str, _Setting] = {
    "cognito_user_pool_password_policy_lowercase":
        _Setting("require_lowercase", "true", "COGNITO_PASSWORD_LOWERCASE_OFF", flag),
    "cognito_user_pool_password_policy_uppercase":
        _Setting("require_uppercase", "true", "COGNITO_PASSWORD_UPPERCASE_OFF", flag),
    "cognito_user_pool_password_policy_number":
        _Setting("require_numbers", "true", "COGNITO_PASSWORD_NUMBER_OFF", flag),
    "cognito_user_pool_password_policy_symbol":
        _Setting("require_symbols", "true", "COGNITO_PASSWORD_SYMBOL_OFF", flag),
    "cognito_user_pool_password_policy_minimum_length_14":
        _Setting("minimum_length", "14", "COGNITO_PASSWORD_TOO_SHORT", _at_least_14),
}


class CognitoPasswordPolicy(PerFindingRule):
    rule_id = "COG-PWD"
    title = "Cognito user pool password policy"
    check_ids = frozenset(SETTINGS)
    match_basis = (MatchBasis.STATE_ID,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        setting = SETTINGS[finding.check_id]
        pool, basis = match_resource(ctx, finding, POOL, None)
        target = target_of(pool, basis)
        if BLOCK in pool.attributes or pool.has_dynamic(BLOCK) or len(pool.nested(BLOCK)) != 1:
            raise NimbusError(
                "UNSUPPORTED_TERRAFORM_STRUCTURE",
                f"{pool.address}: needs exactly one literal `{BLOCK}` block to patch `{setting.attribute}`; "
                "Nimbus does not create the block because the provider sends every attribute of a declared "
                "block. Add it manually.")
        tree = pool.nested(BLOCK)[0].attributes.get(setting.attribute)
        value = None if tree is None else literal_value(tree)
        if value is NOT_LITERAL:
            raise NimbusError("NON_LITERAL_ATTRIBUTE",
                                f"{pool.address}: `{BLOCK}.{setting.attribute}` is an expression; change it manually.")
        if value is not None:  # explicit null means "unset"
            compliant = setting.compliant(value)
            if compliant is None:
                raise NimbusError(
                    "UNSUPPORTED_TERRAFORM_STRUCTURE",
                    f"{pool.address}: `{BLOCK}.{setting.attribute}` has an unexpected literal type; edit it manually.")
            if compliant:
                return self.compliant(
                    (finding,), target, pool.nested(BLOCK)[0], setting.attribute,
                    message=f"{pool.address} already declares a compliant `{BLOCK}.{setting.attribute}`; "
                    "apply it or check drift.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, setting.reason,
            f"Sets {BLOCK}.{setting.attribute} of {pool.address} to {setting.value} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(pool, (BLOCK, setting.attribute), setting.value),),
            notes=(
                "The policy applies only when a password is set or changed later; existing passwords stay valid.",
            ),
        )
