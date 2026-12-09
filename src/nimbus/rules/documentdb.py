# SPDX-License-Identifier: Apache-2.0
"""DOC-BAK and DOC-DEL: DocumentDB cluster backup retention and deletion protection, in place."""
from nimbus.models import Impact, NormalizedFinding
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

CLUSTER = "aws_docdb_cluster"


class DocDbBackup(PerFindingRule):
    rule_id = "DOC-BAK"
    title = "DocumentDB cluster backup retention"
    check_ids = frozenset({"documentdb_cluster_backup_enabled"})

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
            (finding,), target, Impact.IN_PLACE, "DOCDB_BACKUP_RETENTION_SHORT",
            f"Sets backup_retention_period = {MINIMUM_RETENTION_DAYS} on {cluster.address} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(cluster, ("backup_retention_period",), str(MINIMUM_RETENTION_DAYS)),),
            notes=(
                "Retention is only lengthened, to 7 days; an already longer declared value is never shortened.",
                "Backup storage beyond the cluster size is billed.",
            ),
        )


class DocDbDeletionProtection(PerFindingRule):
    rule_id = "DOC-DEL"
    title = "DocumentDB cluster deletion protection"
    check_ids = frozenset({"documentdb_cluster_deletion_protection"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "DOCDB_DELETION_PROTECTION_DISABLED",
            f"Sets deletion_protection = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("deletion_protection",), "true"),),
            notes=(
                "Any later Terraform destroy or replacement of this cluster fails until deletion_protection "
                "is set back to false.",
            ),
        )
