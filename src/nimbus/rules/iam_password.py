# SPDX-License-Identifier: Apache-2.0
"""IAM-PWD: one account password policy satisfying all seven Prowler password checks.

Every `iam_password_policy_*` FAIL points at the same account singleton, so the
rule merges all of them into one outcome: a new compliant policy when Terraform
declares none, or in-place updates of the failing attributes on the one that
exists. A stricter literal is never weakened.
"""
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    account_singleton,
    flag,
    number,
    resolved_note,
    target_of,
)
from nimbus.terraform_reader import Resource, literal_value
from nimbus.tf_eval import NOT_LITERAL, Scalar

POLICY_TYPE = "aws_iam_account_password_policy"
LABEL = "nimbus"
FILENAME = "nimbus_iam_password_policy.tf"


@dataclass(frozen=True)
class _Setting:
    attribute: str
    value: str  # compliant HCL literal
    compliant: Callable[[Scalar], bool | None]  # None: literal of an unusable type


def _at_least(minimum: int) -> Callable[[Scalar], bool | None]:
    def check(value: Scalar) -> bool | None:
        found = number(value)
        return None if found is None else found >= minimum
    return check


def _max_age(value: Scalar) -> bool | None:
    found = number(value)
    return None if found is None else 0 < found <= 90


SETTINGS: dict[str, _Setting] = {
    "iam_password_policy_minimum_length_14": _Setting("minimum_password_length", "14", _at_least(14)),
    "iam_password_policy_lowercase": _Setting("require_lowercase_characters", "true", flag),
    "iam_password_policy_uppercase": _Setting("require_uppercase_characters", "true", flag),
    "iam_password_policy_number": _Setting("require_numbers", "true", flag),
    "iam_password_policy_symbol": _Setting("require_symbols", "true", flag),
    "iam_password_policy_reuse_24": _Setting("password_reuse_prevention", "24", _at_least(24)),
    "iam_password_policy_expires_passwords_within_90_days_or_less": _Setting("max_password_age", "90", _max_age),
}

_NEW_VALUES = [(s.attribute, s.value) for s in SETTINGS.values()] + [("allow_users_to_change_password", "true")]
_WIDTH = max(len(name) for name, _ in _NEW_VALUES)
NEW_POLICY_HCL = (
    f'resource "{POLICY_TYPE}" "{LABEL}" {{\n'
    + "".join(f"  {name.ljust(_WIDTH)} = {value}\n" for name, value in _NEW_VALUES)
    + "}\n"
)

OVERWRITE_NOTE = (
    "UpdateAccountPasswordPolicy replaces the whole account password policy; "
    "every field Terraform does not declare resets to its AWS default."
)
IMPORT_NOTE = (
    "If the account already has a password policy set outside Terraform, first add "
    f'`import {{ to = {POLICY_TYPE}.{LABEL} id = "iam-account-password-policy" }}` '
    "(one argument per line) and keep any stricter current values in the generated resource."
)
EXPIRY_NOTE = (
    "With `max_password_age = 90`, IAM users whose console password is older than 90 days "
    "must choose a new one at their next sign-in."
)


def _current(resource: Resource, setting: _Setting) -> bool:
    """Whether the declared literal already satisfies the check (absent counts as not)."""
    tree = resource.attributes.get(setting.attribute)
    if tree is None:
        return False
    value = literal_value(tree)
    if value is NOT_LITERAL:
        raise NimbusError("NON_LITERAL_ATTRIBUTE",
                            f"{resource.address}: `{setting.attribute}` is an expression; change it manually.")
    if value is None:  # explicit null means "unset"
        return False
    compliant = setting.compliant(value)
    if compliant is None:
        raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                            f"{resource.address}: `{setting.attribute}` has an unexpected literal type; edit it manually.")
    return compliant


class IamPasswordPolicy(PerFindingRule):
    rule_id = "IAM-PWD"
    title = "IAM account password policy"
    check_ids = frozenset(SETTINGS)
    match_basis = (MatchBasis.SINGLETON,)
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)
    disruptions = (Disruption.NONE, Disruption.CLIENT_IMPACT)

    def plan(self, findings: Sequence[NormalizedFinding], ctx: RuleContext) -> list[Outcome]:
        if not findings:
            return []
        group = tuple(findings)
        try:
            return [self._merged(group, ctx)]
        except NimbusError as error:
            return [self.refused(group, error)]

    def _merged(self, findings: tuple[NormalizedFinding, ...], ctx: RuleContext) -> Outcome:
        if len({f.account_id or f.resource_name for f in findings}) > 1:
            raise NimbusError("MULTIPLE_ACCOUNTS",
                                "Password policy findings come from more than one AWS account; analyze one account per run.")
        existing = account_singleton(ctx, POLICY_TYPE)
        if existing is None:
            return self._new_policy(findings, ctx)
        failing = sorted({f.check_id for f in findings}, key=list(SETTINGS).index)
        settings = [SETTINGS[check] for check in failing]
        needed = [s for s in settings if not _current(existing, s)]
        target = target_of(existing, MatchBasis.SINGLETON)
        if not needed:
            return self.no_change(
                findings, "CONFIG_ALREADY_COMPLIANT",
                "Terraform already declares compliant password policy values; apply it or check drift.", target,
                resolved=any(resolved_note(existing, s.attribute) for s in settings))
        skipped = [s.attribute for s in settings if s not in needed]
        expiring = any(s.attribute == "max_password_age" for s in needed)
        notes = [OVERWRITE_NOTE] + ([EXPIRY_NOTE] if expiring else [])
        if skipped:
            notes.append("Already compliant in Terraform, left unchanged (check drift): "
                         + ", ".join(f"`{a}`" for a in skipped) + ".")
        return self.proposed(
            findings, target, Impact.IN_PLACE, "PASSWORD_POLICY_WEAK",
            "Tightens the failing attributes of the existing password policy in place; no cloud change was applied.",
            edits=tuple(SetAttribute(existing, (s.attribute,), s.value) for s in needed),
            disruption=Disruption.CLIENT_IMPACT if expiring else Disruption.NONE,
            notes=tuple(notes),
        )

    def _new_policy(self, findings: tuple[NormalizedFinding, ...], ctx: RuleContext) -> Outcome:
        return self.new_singleton(
            findings, ctx, NewResource(POLICY_TYPE, LABEL, NEW_POLICY_HCL, FILENAME), "PASSWORD_POLICY_MISSING",
            "Adds a compliant account password policy as a new resource; no cloud change was applied.",
            disruption=Disruption.CLIENT_IMPACT, notes=(OVERWRITE_NOTE, IMPORT_NOTE, EXPIRY_NOTE),
        )
