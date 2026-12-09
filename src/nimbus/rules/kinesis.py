# SPDX-License-Identifier: Apache-2.0
"""KIN-ENC: enable server-side encryption on a Kinesis stream with the AWS-managed key, in place."""
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    literal_attr,
    match_resource,
    target_of,
)

STREAM = "aws_kinesis_stream"
AWS_MANAGED_KEY = "alias/aws/kinesis"


class KinesisEncryption(PerFindingRule):
    rule_id = "KIN-ENC"
    title = "Kinesis stream encrypted at rest"
    check_ids = frozenset({"kinesis_stream_encrypted_at_rest"})
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        stream, basis = match_resource(ctx, finding, STREAM, "name")
        encryption = literal_attr(stream, "encryption_type")
        target = target_of(stream, basis)
        if encryption == "KMS":
            return self.compliant((finding,), target, stream, "encryption_type")
        key = literal_attr(stream, "kms_key_id")
        edits = [SetAttribute(stream, ("encryption_type",), '"KMS"')]
        arn = ctx.optional_kms_key_arn(self.rule_id)
        if key is None or key == "":
            edits.append(SetAttribute(stream, ("kms_key_id",), f'"{arn or AWS_MANAGED_KEY}"'))
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "KINESIS_STREAM_UNENCRYPTED",
            f"Enables KMS server-side encryption on {stream.address} in place; no cloud change was applied.",
            edits=tuple(edits), disruption=Disruption.CLIENT_IMPACT,
            notes=(
                (f"Without a declared `kms_key_id` the AWS-managed key `{AWS_MANAGED_KEY}` is used (no key-policy "
                 "control); declare a customer-managed `kms_key_id` yourself if you need one.") if arn is None else
                ("The key policy must allow the stream's producers and consumers (kms:GenerateDataKey and "
                 "kms:Decrypt); the key comes from nimbus.toml."),
                "The stream is `UPDATING` while encryption is applied (normally a few seconds, it can take minutes); "
                "reads and writes continue during the update.",
                "Encryption applies to records written once the stream is `ACTIVE`; it can take up to 5 seconds "
                "after that before all records written to the stream are encrypted.",
                "AWS allows applying a new KMS key to a stream 25 times in a rolling 24-hour period.",
            ),
        )
