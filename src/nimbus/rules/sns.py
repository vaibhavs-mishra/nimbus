# SPDX-License-Identifier: Apache-2.0
"""SNS-ENC: encrypt an SNS topic in place, with the configured key or the AWS-managed key `alias/aws/sns`.

Prowler reports the topic name (`.fifo` suffix included) as `resources[0].name`, which is the Terraform `name`
literal, so `--state` is optional. AWS service publishers cannot use `alias/aws/sns` (its key policy cannot grant
them access), so the AWS-managed fallback is refused when the configuration wires the topic to one of them.
"""
import re

from nimbus.errors import NimbusError
from nimbus.hcl_tree import HclTree
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    target_of,
)
from nimbus.terraform_reader import Block, Resource, literal_string, traversal
from nimbus.tf_eval import Resolved

TOPIC = "aws_sns_topic"
# AWS service publishers Nimbus can see in the configuration: resource type -> attributes holding topic ARNs
# (a nested block attribute as a path).
SERVICE_PUBLISHERS: dict[str, tuple[tuple[str, ...], ...]] = {
    "aws_cloudwatch_metric_alarm": (("alarm_actions",), ("ok_actions",), ("insufficient_data_actions",)),
    "aws_s3_bucket_notification": (("topic", "topic_arn"),),
    "aws_cloudwatch_event_target": (("arn",),),
}
_TOPIC_ARN = re.compile(r"arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:(?P<name>[A-Za-z0-9_.-]+)\Z", re.ASCII)


def _is_topic_arn(value: str | None, name: str | None) -> bool:
    arn = _TOPIC_ARN.match(value) if value is not None and name is not None else None
    return arn is not None and arn["name"] == name


def _names_topic(tree: HclTree, label: str | None, name: str | None) -> bool:
    """True when the expression references `aws_sns_topic.<label>` or holds the literal ARN of topic `name`."""
    for node in tree.iter_subtrees():
        if isinstance(node, Resolved) and isinstance(node.value, str) and _is_topic_arn(node.value, name):
            return True
        if node.data != "expr_term":
            continue
        ref = traversal(node)
        if label is not None and ref is not None and ref[:2] == (TOPIC, label):
            return True
        if _is_topic_arn(literal_string(node), name):
            return True
    return False


def _values(holder: Resource | Block, path: tuple[str, ...]) -> list[HclTree]:
    if len(path) == 1:
        return [holder.attributes[path[0]]] if path[0] in holder.attributes else []
    return [tree for block in holder.nested(path[0]) for tree in _values(block, path[1:])]


def service_publishers(ctx: RuleContext, topic: Resource, name: str | None) -> list[str]:
    """Addresses of the alarms, S3 notifications and EventBridge targets that provably publish to `topic`.

    `name` is the topic name (the literal `name`, else the finding's), used to recognize a literal topic ARN.
    """
    found = []
    for resource_type, paths in SERVICE_PUBLISHERS.items():
        for publisher in ctx.index.of_type(resource_type):
            # A reference resolves only inside its own module; a literal ARN names the topic anywhere.
            label = topic.label if publisher.module_path == topic.module_path else None
            if any(_names_topic(tree, label, name) for path in paths for tree in _values(publisher, path)):
                found.append(publisher.address)
    return sorted(found)


class SnsEncryption(PerFindingRule):
    rule_id = "SNS-ENC"
    title = "SNS topic encryption at rest"
    check_ids = frozenset({"sns_topics_kms_encryption_at_rest_enabled"})
    disruptions = (Disruption.CLIENT_IMPACT,)
    parameter = "kms_key_arn"

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        topic, basis = match_resource(ctx, finding, TOPIC, "name")
        target = target_of(topic, basis)
        done = self.key_already_set(finding, topic, "kms_master_key_id", target)
        if done is not None:
            return done
        arn = ctx.optional_kms_key_arn(self.rule_id)
        if arn is not None:
            return self.proposed(
                (finding,), target, Impact.IN_PLACE, "SNS_TOPIC_UNENCRYPTED",
                f"Sets kms_master_key_id of {topic.address} to the key configured in nimbus.toml in place; "
                "no cloud change was applied.",
                edits=(SetAttribute(topic, ("kms_master_key_id",), f'"{arn}"'),),
                disruption=Disruption.CLIENT_IMPACT,
                notes=(
                    "The key policy must allow the topic's publishers (kms:GenerateDataKey* and kms:Decrypt); AWS "
                    "services such as CloudWatch alarms, EventBridge or S3 event notifications need an explicit "
                    "statement for their service principal.",
                    "Subscribers need no change.",
                    "Messages published before the change are not re-encrypted.",
                ),
            )
        literal_name = literal_string(topic.attributes["name"]) if "name" in topic.attributes else None
        publishers = service_publishers(ctx, topic, literal_name or finding.resource_name)
        if publishers:
            raise NimbusError(
                "PARAMETER_REQUIRED",
                f"{topic.address} receives messages from AWS services ({', '.join(publishers)}), which cannot "
                "publish to a topic encrypted with alias/aws/sns. Set [parameters.kms_key_arn] SNS-ENC (or default) "
                "in nimbus.toml to a customer-managed key whose policy allows them.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "SNS_TOPIC_UNENCRYPTED",
            f"Sets kms_master_key_id of {topic.address} to the AWS-managed key alias/aws/sns in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(topic, ("kms_master_key_id",), '"alias/aws/sns"'),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "AWS service publishers (CloudWatch alarms, EventBridge, S3 event notifications, RDS, ...) cannot "
                "publish to a topic encrypted with the AWS-managed key alias/aws/sns, because its key policy "
                "cannot be edited; such alerts can stop silently. Use a customer-managed key for those topics.",
                "Publishers need kms:GenerateDataKey* and kms:Decrypt on the key; subscribers need no change.",
                "Messages published before the change are not re-encrypted.",
            ),
        )
