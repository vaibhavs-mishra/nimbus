# SPDX-License-Identifier: Apache-2.0
"""NEP-BAK, NEP-DEL and NEP-TAG: Neptune cluster backup retention, deletion protection and snapshot tag copying, in place."""
from nimbus.models import Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    MINIMUM_RETENTION_DAYS,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    declared_retention,
    match_resource,
    target_of,
)

CLUSTER = "aws_neptune_cluster"


class NeptuneBackup(PerFindingRule):
    rule_id = "NEP-BAK"
    title = "Neptune cluster backup retention"
    check_ids = frozenset({"neptune_cluster_backup_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        target = target_of(cluster, basis)
        days = declared_retention(cluster, "backup_retention_period")
        if days is not None and days >= MINIMUM_RETENTION_DAYS:
            return self.compliant(
                (finding,), target, cluster, "backup_retention_period",
                message=f"{cluster.address} already declares a compliant backup_retention_period; "
                "apply the configuration or check drift.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "NEPTUNE_BACKUP_RETENTION_SHORT",
            f"Sets backup_retention_period = {MINIMUM_RETENTION_DAYS} on {cluster.address} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(cluster, ("backup_retention_period",), str(MINIMUM_RETENTION_DAYS)),),
            notes=(
                "Retention is only lengthened, to 7 days; an already longer declared value is never shortened.",
                "Backup storage beyond the cluster size is billed.",
            ),
        )


class NeptuneDeletionProtection(PerFindingRule):
    rule_id = "NEP-DEL"
    title = "Neptune cluster deletion protection"
    check_ids = frozenset({"neptune_cluster_deletion_protection"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "NEPTUNE_DELETION_PROTECTION_DISABLED",
            f"Sets deletion_protection = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("deletion_protection",), "true"),),
            notes=(
                "Any later Terraform destroy or replacement of this cluster fails until deletion_protection "
                "is set back to false.",
            ),
        )


class NeptuneCopyTags(PerFindingRule):
    rule_id = "NEP-TAG"
    title = "Neptune copy tags to snapshots"
    check_ids = frozenset({"neptune_cluster_copy_tags_to_snapshots"})
    match_basis = (MatchBasis.STATE_ID,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        # Prowler reports the cluster resource id (`cluster-XXXX`) as the name for this check. The state `values.id`
        # of an aws_neptune_cluster is its cluster identifier, so only the finding's ARN (`uid`, equal to the state
        # `values.arn`) matches: state-only matching.
        cluster, basis = match_resource(ctx, finding, CLUSTER, None)
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "NEPTUNE_COPY_TAGS_DISABLED",
            f"Sets copy_tags_to_snapshot = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("copy_tags_to_snapshot",), "true"),),
            notes=(
                "Only snapshots created after the change inherit the cluster tags; existing snapshots keep "
                "their tags.",
                "Neptune applies the change immediately without downtime.",
            ),
        )
