# SPDX-License-Identifier: Apache-2.0
"""ELB-CZ, ELB-DRAIN and ELB-DESYNC: classic load balancer attributes, edited in place."""
from nimbus.models import Impact, NormalizedFinding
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

ELB = "aws_elb"
DESYNC_PASSING = ("strictest", "defensive")


class ElbCrossZone(PerFindingRule):
    rule_id = "ELB-CZ"
    title = "Classic load balancer cross-zone load balancing"
    check_ids = frozenset({"elb_cross_zone_load_balancing_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        elb, basis = match_resource(ctx, finding, ELB, "name")
        if attr_literal(elb, "cross_zone_load_balancing") is None:
            refuse_drift(elb, "cross_zone_load_balancing", "true")
        return self.proposed(
            (finding,), target_of(elb, basis), Impact.IN_PLACE, "ELB_CROSS_ZONE_DISABLED",
            f"Enables cross_zone_load_balancing on {elb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(elb, ("cross_zone_load_balancing",), "true"),),
            notes=("Traffic is distributed across the registered instances of all enabled Availability Zones.",),
        )


class ElbConnectionDraining(PerFindingRule):
    rule_id = "ELB-DRAIN"
    title = "Classic load balancer connection draining"
    check_ids = frozenset({"elb_connection_draining_enabled"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        elb, basis = match_resource(ctx, finding, ELB, "name")
        return self.proposed(
            (finding,), target_of(elb, basis), Impact.IN_PLACE, "ELB_CONNECTION_DRAINING_DISABLED",
            f"Enables connection_draining on {elb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(elb, ("connection_draining",), "true"),),
            notes=(
                "Deregistration waits up to `connection_draining_timeout` (default 300 s) for in-flight requests.",
            ),
        )


class ElbDesyncMode(PerFindingRule):
    rule_id = "ELB-DESYNC"
    title = "Classic load balancer desync mitigation mode"
    check_ids = frozenset({"elb_desync_mitigation_mode"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        elb, basis = match_resource(ctx, finding, ELB, "name")
        mode = attr_literal(elb, "desync_mitigation_mode")
        target = target_of(elb, basis)
        if mode is None:
            refuse_drift(elb, "desync_mitigation_mode", "defensive")
        if mode in DESYNC_PASSING:
            return self.compliant((finding,), target, elb, "desync_mitigation_mode")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "ELB_DESYNC_MODE_MONITOR",
            f"Sets desync_mitigation_mode = \"defensive\" on {elb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(elb, ("desync_mitigation_mode",), '"defensive"'),),
            notes=("`defensive` is AWS's default; non-compliant requests are blocked per the mode.",),
        )
