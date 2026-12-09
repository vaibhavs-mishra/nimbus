# SPDX-License-Identifier: Apache-2.0
"""DDB-PITR, DDB-DEL and DDB-KMS: DynamoDB recovery, deletion protection and CMK encryption, in place."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    attr_literal,
    match_resource,
    target_of,
)
from nimbus.tf_eval import NOT_LITERAL


class DynamoDbPitr(PerFindingRule):
    rule_id = "DDB-PITR"
    title = "DynamoDB point-in-time recovery"
    check_ids = frozenset({"dynamodb_tables_pitr_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        table, basis = match_resource(ctx, finding, "aws_dynamodb_table", "name")
        notes: tuple[str, ...] = (
            "Point-in-time recovery does not affect table performance or API latency.",
            "PITR is billed on the size of the table plus its local secondary indexes.",
        )
        if table.nested("replica") or table.has_dynamic("replica"):
            notes += ("This is a global table: each replica needs `replica { point_in_time_recovery = true }` "
                      "separately; Nimbus only changes the table in this Region.",)
        return self.proposed(
            (finding,), target_of(table, basis), Impact.IN_PLACE, "DYNAMODB_PITR_DISABLED",
            f"Enables point_in_time_recovery on {table.address} in place; no cloud change was applied.",
            edits=(SetAttribute(table, ("point_in_time_recovery", "enabled"), "true"),),
            notes=notes,
        )


class DynamoDbDeletionProtection(PerFindingRule):
    rule_id = "DDB-DEL"
    title = "DynamoDB deletion protection"
    check_ids = frozenset({"dynamodb_table_deletion_protection_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        table, basis = match_resource(ctx, finding, "aws_dynamodb_table", "name")
        return self.proposed(
            (finding,), target_of(table, basis), Impact.IN_PLACE, "DYNAMODB_DELETION_PROTECTION_DISABLED",
            f"Sets deletion_protection_enabled = true on {table.address} in place; no cloud change was applied.",
            edits=(SetAttribute(table, ("deletion_protection_enabled",), "true"),),
            notes=(
                "DeleteTable, and therefore `terraform destroy`, is refused until the flag is set back to false.",
            ),
        )


class DynamoDbKms(PerFindingRule):
    rule_id = "DDB-KMS"
    title = "DynamoDB table encrypted with a customer-managed KMS key"
    check_ids = frozenset({"dynamodb_tables_kms_cmk_encryption_enabled"})
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"
    parameter_required = True

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        table, basis = match_resource(ctx, finding, "aws_dynamodb_table", "name")
        target = target_of(table, basis)
        if table.nested("replica") or table.has_dynamic("replica"):
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                f"{table.address} is a global table; replicas need a replica-aware change.")
        if table.has_dynamic("server_side_encryption"):
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                f"{table.address} builds `server_side_encryption` dynamically; edit it manually.")
        blocks = table.nested("server_side_encryption")
        if len(blocks) > 1:
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                f"{table.address} has several `server_side_encryption` blocks.")
        enabled, key = (None, None)
        if blocks:
            enabled, key = attr_literal(blocks[0], "enabled"), attr_literal(blocks[0], "kms_key_arn")
            if NOT_LITERAL in (enabled, key):
                raise NimbusError("NON_LITERAL_ATTRIBUTE",
                                    f"{table.address}: `server_side_encryption` holds an expression; edit it manually.")
            if enabled is True and isinstance(key, str) and key:
                return self.compliant((finding,), target, blocks[0], "enabled", "kms_key_arn",
                                      message=f"{table.address} already sets a KMS key; apply it or check drift.")
        arn = ctx.kms_key_arn(self.rule_id)
        edits = []
        if enabled is not True:
            edits.append(SetAttribute(table, ("server_side_encryption", "enabled"), "true"))
        edits.append(SetAttribute(table, ("server_side_encryption", "kms_key_arn"), f'"{arn}"'))
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "DYNAMODB_TABLE_NOT_CMK_ENCRYPTED",
            f"Encrypts {table.address} with the key configured in nimbus.toml in place; "
            "no cloud change was applied.",
            edits=tuple(edits), disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "The key policy must allow DynamoDB to use the key: kms:CreateGrant, kms:Encrypt, kms:Decrypt, "
                "kms:ReEncrypt*, kms:GenerateDataKey* and kms:DescribeKey.",
                "Keep the previous key enabled and usable until the table has finished switching keys.",
                "If the key is disabled or scheduled for deletion, the table becomes Inaccessible; after more than "
                "seven days without access to the key DynamoDB archives the table.",
                "Prowler passes this check for any KMS key, including the AWS-managed key; this change only "
                "guarantees the customer-managed key you chose.",
            ),
        )
