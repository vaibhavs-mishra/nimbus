# SPDX-License-Identifier: Apache-2.0
"""RS-PUB and RS-UPG: Redshift cluster public access and automatic version upgrades, in place."""
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    attr_literal,
    match_resource,
    refuse_drift,
    target_of,
)

CLUSTER = "aws_redshift_cluster"


class RedshiftNoPublicAccess(PerFindingRule):
    rule_id = "RS-PUB"
    title = "Redshift cluster not publicly accessible"
    check_ids = frozenset({"redshift_cluster_public_access"})
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        # Always written, also when absent: the provider default is false only from v6.0.0 (true on v5), so an
        # absent attribute proves nothing about the deployed value.
        notes: tuple[str, ...] = (
            "Clients outside the VPC lose connectivity to the cluster endpoint.",
            "Prowler reports this check as FAIL only when the flag, a public subnet and an open security "
            "group coincide; setting the flag to false makes it PASS.",
        )
        if attr_literal(cluster, "publicly_accessible") is None:
            notes += ("`publicly_accessible` was not declared: its provider default is true on AWS provider v5 and "
                      "false from v6.0.0, so the value is now explicit.",)
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "REDSHIFT_PUBLICLY_ACCESSIBLE",
            f"Sets publicly_accessible = false on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("publicly_accessible",), "false"),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=notes,
        )


class RedshiftVersionUpgrade(PerFindingRule):
    rule_id = "RS-UPG"
    title = "Redshift automatic version upgrades"
    check_ids = frozenset({"redshift_cluster_automatic_upgrades"})
    disruptions = (Disruption.MAINTENANCE_WINDOW,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        if attr_literal(cluster, "allow_version_upgrade") is None:
            refuse_drift(cluster, "allow_version_upgrade", "true")
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "REDSHIFT_VERSION_UPGRADE_DISABLED",
            f"Sets allow_version_upgrade = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("allow_version_upgrade",), "true"),),
            disruption=Disruption.MAINTENANCE_WINDOW,
            notes=("AWS applies version upgrades in the cluster's maintenance window.",),
        )
