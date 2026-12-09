# SPDX-License-Identifier: Apache-2.0
"""SQS-SSE: enable SQS-managed server-side encryption in place.

Prowler reports the queue URL as `resources[0].name` (real scan, v5.51.0), which is not the Terraform `name`;
the queue is therefore matched through `--state` only (the URL is the state `id`, the ARN the state `arn`).
"""
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    target_of,
)


class SqsEncryption(PerFindingRule):
    rule_id = "SQS-SSE"
    title = "SQS queue server-side encryption"
    check_ids = frozenset({"sqs_queues_server_side_encryption_enabled"})
    match_basis = (MatchBasis.STATE_ID,)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        queue, basis = match_resource(ctx, finding, "aws_sqs_queue", None)
        target = target_of(queue, basis)
        done = self.key_already_set(finding, queue, "kms_master_key_id", target)
        if done is not None:
            return done
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "SQS_SSE_DISABLED",
            f"Enables sqs_managed_sse_enabled on {queue.address} in place; no cloud change was applied.",
            edits=(SetAttribute(queue, ("sqs_managed_sse_enabled",), "true"),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "Anonymous SendMessage/ReceiveMessage requests are rejected once encryption is enabled.",
                "Messages sent before the change are not encrypted retroactively.",
                "`sqs_managed_sse_enabled` conflicts with `kms_master_key_id` (provider ConflictsWith); "
                "use a KMS key instead if you need your own key.",
            ),
        )
