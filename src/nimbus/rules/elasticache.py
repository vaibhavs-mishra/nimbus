# SPDX-License-Identifier: Apache-2.0
"""EC-BAK and EC-MINOR: ElastiCache replication group snapshot retention and minor upgrades, in place."""
from nimbus.models import Disruption, Impact, NormalizedFinding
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

GROUP = "aws_elasticache_replication_group"


class ElasticacheBackup(PerFindingRule):
    rule_id = "EC-BAK"
    title = "ElastiCache snapshot retention"
    check_ids = frozenset({"elasticache_redis_cluster_backup_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        group, basis = match_resource(ctx, finding, GROUP, "replication_group_id")
        target = target_of(group, basis)
        days = declared_retention(group, "snapshot_retention_limit")
        if days is not None and days >= MINIMUM_RETENTION_DAYS:
            return self.compliant(
                (finding,), target, group, "snapshot_retention_limit",
                message=f"{group.address} already declares a compliant snapshot_retention_limit; "
                "apply the configuration or check drift.")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "ELASTICACHE_BACKUP_DISABLED",
            f"Sets snapshot_retention_limit = {MINIMUM_RETENTION_DAYS} on {group.address} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(group, ("snapshot_retention_limit",), str(MINIMUM_RETENTION_DAYS)),),
            notes=(
                "Snapshot storage beyond the free allowance is billed.",
                "A standalone aws_elasticache_cluster is not reported by this check.",
            ),
        )


class ElasticacheMinorUpgrade(PerFindingRule):
    rule_id = "EC-MINOR"
    title = "ElastiCache automatic minor version upgrades"
    check_ids = frozenset({"elasticache_redis_cluster_auto_minor_version_upgrades"})
    disruptions = (Disruption.MAINTENANCE_WINDOW,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        group, basis = match_resource(ctx, finding, GROUP, "replication_group_id")
        return self.proposed(
            (finding,), target_of(group, basis), Impact.IN_PLACE, "ELASTICACHE_MINOR_UPGRADE_DISABLED",
            f"Sets auto_minor_version_upgrade = true on {group.address} in place; no cloud change was applied.",
            edits=(SetAttribute(group, ("auto_minor_version_upgrade",), "true"),),
            disruption=Disruption.MAINTENANCE_WINDOW,
            notes=("AWS applies minor engine upgrades in the maintenance window.",),
        )
