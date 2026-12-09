# SPDX-License-Identifier: Apache-2.0
"""CB-S3ENC: re-enable encryption of CodeBuild S3 logs in place.

The edit is `logs_config.s3_logs.encryption_disabled = false`, reachable only through existing `logs_config` and
`s3_logs` blocks (Prowler evaluates only projects whose S3 logs are enabled). Prowler reports the project name as
`resources[0].name`, which is the Terraform `name` literal.
"""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    match_resource,
    refuse_drift,
    resolved_note,
    target_of,
)
from nimbus.terraform_reader import Block, Resource, literal_value
from nimbus.tf_eval import NOT_LITERAL

PROJECT = "aws_codebuild_project"
PATH = ("logs_config", "s3_logs", "encryption_disabled")


def _single(parent: Resource | Block, name: str, address: str) -> Block:
    found = parent.nested(name)
    if len(found) != 1 or parent.has_dynamic(name):
        raise NimbusError(
            "UNSUPPORTED_TERRAFORM_STRUCTURE",
            f"{address}: needs exactly one literal `{name}` block to patch `encryption_disabled`; edit it manually.",
        )
    return found[0]


class CodeBuildS3LogsEncryption(PerFindingRule):
    rule_id = "CB-S3ENC"
    title = "CodeBuild S3 log encryption"
    check_ids = frozenset({"codebuild_project_s3_logs_encrypted"})
    disruptions = (Disruption.NONE, Disruption.CLIENT_IMPACT)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        project, basis = match_resource(ctx, finding, PROJECT, "name")
        target = target_of(project, basis)
        s3_logs = _single(_single(project, "logs_config", project.address), "s3_logs", project.address)
        if "encryption_disabled" not in s3_logs.attributes:
            refuse_drift(project, "logs_config.s3_logs.encryption_disabled", "false")
        value = literal_value(s3_logs.attributes["encryption_disabled"])
        if value is NOT_LITERAL or not isinstance(value, bool):
            raise NimbusError("NON_LITERAL_ATTRIBUTE",
                                f"{project.address}: `encryption_disabled` is not a boolean literal; "
                                "change it manually.")
        if not value:
            return self.no_change((finding,), "CONFIG_ALREADY_COMPLIANT",
                                  f"{project.address} already keeps S3 log encryption enabled; apply it or check "
                                  "drift.", target, resolved=resolved_note(s3_logs, "encryption_disabled"))
        custom_key = "encryption_key" in project.attributes
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "CODEBUILD_S3_LOGS_UNENCRYPTED",
            f"Sets logs_config.s3_logs.encryption_disabled of {project.address} to false in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(project, PATH, "false"),),
            disruption=Disruption.CLIENT_IMPACT if custom_key else Disruption.NONE,
            notes=(
                ("The project declares `encryption_key`: the CodeBuild service role needs access to that key "
                 "(kms:GenerateDataKey*, kms:Encrypt) or log uploads fail.",)
                if custom_key else
                ("Without `encryption_key` the logs are encrypted with the AWS-managed S3 key; no key access is "
                 "needed.",)
            ),
        )
