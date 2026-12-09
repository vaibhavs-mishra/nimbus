# SPDX-License-Identifier: Apache-2.0
"""KMS-ROT: enable automatic rotation on a customer managed symmetric key (in place)."""
from nimbus.errors import NimbusError
from nimbus.models import Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    target_of,
)
from nimbus.terraform_reader import Resource, literal_value
from nimbus.tf_eval import NOT_LITERAL

KEY_TYPE = "aws_kms_key"
# Attribute -> the only value (or absence) for which automatic rotation is supported.
_ROTATABLE = {"customer_master_key_spec": "SYMMETRIC_DEFAULT", "key_usage": "ENCRYPT_DECRYPT"}
_KEY_STORES = ("custom_key_store_id", "xks_key_id")


def _check_rotatable(key: Resource) -> None:
    for name, wanted in _ROTATABLE.items():
        if name in key.attributes:
            value = literal_value(key.attributes[name])
            if value is NOT_LITERAL or value != wanted:
                raise NimbusError(
                    "UNSUPPORTED_KEY_SPEC",
                    f"{key.address}: automatic rotation needs a literal `{name} = \"{wanted}\"` (or none); "
                    "asymmetric, HMAC and computed key specs are not patched.",
                )
    for name in _KEY_STORES:
        if name in key.attributes:
            raise NimbusError(
                "UNSUPPORTED_KEY_SPEC",
                f"{key.address}: keys in a custom or external key store (`{name}`) cannot rotate automatically.",
            )


class KmsKeyRotation(PerFindingRule):
    rule_id = "KMS-ROT"
    title = "KMS customer managed key rotation"
    check_ids = frozenset({"kms_cmk_rotation_enabled"})
    match_basis = (MatchBasis.STATE_ID,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        key, basis = match_resource(ctx, finding, KEY_TYPE, None)
        _check_rotatable(key)
        return self.proposed(
            (finding,), target_of(key, basis), Impact.IN_PLACE, "KMS_KEY_ROTATION_DISABLED",
            "Enables automatic key rotation in place (EnableKeyRotation); no cloud change was applied.",
            edits=(SetAttribute(key, ("enable_key_rotation",), "true"),),
            notes=(
                "Previous key material is retained, so existing ciphertext still decrypts.",
                "Existing data is not re-encrypted; only new encryption operations use the new material.",
                "Rotation happens every 365 days unless `rotation_period_in_days` (90-2560) is set.",
                "Cost: the first and the second rotation each add the monthly key storage price again "
                "(USD 1 per month at the AWS KMS list price); later rotations are not billed.",
            ),
        )
