# SPDX-License-Identifier: Apache-2.0
"""ECR-SCAN and ECR-IMM: ECR repository scan-on-push and tag immutability, in place."""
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

REPOSITORY = "aws_ecr_repository"


class EcrScanOnPush(PerFindingRule):
    rule_id = "ECR-SCAN"
    title = "ECR image scan on push"
    check_ids = frozenset({"ecr_repositories_scan_images_on_push_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        repo, basis = match_resource(ctx, finding, REPOSITORY, "name")
        return self.proposed(
            (finding,), target_of(repo, basis), Impact.IN_PLACE, "ECR_SCAN_ON_PUSH_DISABLED",
            f"Enables image_scanning_configuration.scan_on_push on {repo.address} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(repo, ("image_scanning_configuration", "scan_on_push"), "true"),),
            notes=(
                "Prowler marks this check deprecated in favour of registry-level scanning.",
            ),
        )


class EcrTagImmutability(PerFindingRule):
    rule_id = "ECR-IMM"
    title = "ECR image tag immutability"
    check_ids = frozenset({"ecr_repositories_tag_immutability"})
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        repo, basis = match_resource(ctx, finding, REPOSITORY, "name")
        target = target_of(repo, basis)
        if literal_attr(repo, "image_tag_mutability") not in (None, "MUTABLE"):
            return self.compliant((finding,), target, repo, "image_tag_mutability",
                                  message=f"{repo.address} already makes image tags immutable; apply it or check "
                                  "drift.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "ECR_TAGS_MUTABLE",
            f"Sets image_tag_mutability of {repo.address} to IMMUTABLE in place; no cloud change was applied.",
            edits=(SetAttribute(repo, ("image_tag_mutability",), '"IMMUTABLE"'),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "Re-pushing an existing tag (including `latest`) fails with ImageTagAlreadyExistsException; "
                "pipelines that retag break.",
            ),
        )
