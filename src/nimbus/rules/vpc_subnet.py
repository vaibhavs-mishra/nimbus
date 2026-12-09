# SPDX-License-Identifier: Apache-2.0
"""SUB-PUB: stop a declared subnet from auto-assigning public IPv4 addresses (in place, state-only match)."""
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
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

SUBNET = "aws_subnet"


class SubnetPublicIp(PerFindingRule):
    rule_id = "SUB-PUB"
    title = "Subnet does not auto-assign public IPs"
    check_ids = frozenset({"vpc_subnet_no_public_ip_by_default"})
    match_basis = (MatchBasis.STATE_ID,)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        # Prowler names the subnet by its id, which the configuration never holds: state-only matching.
        subnet, basis = match_resource(ctx, finding, SUBNET, None)
        if attr_literal(subnet, "map_public_ip_on_launch") is None:
            refuse_drift(subnet, "map_public_ip_on_launch", "false")
        return self.proposed(
            (finding,), target_of(subnet, basis), Impact.IN_PLACE, "SUBNET_AUTO_PUBLIC_IP",
            f"Sets map_public_ip_on_launch = false on {subnet.address} in place; no cloud change was applied.",
            edits=(SetAttribute(subnet, ("map_public_ip_on_launch",), "false"),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "A subnet that assigns public IPs is usually an intentional public subnet; confirm it is a mistake.",
                "Instances launched afterwards (Auto Scaling replacements, new instances) get no public IPv4 address "
                "unless the launch sets `associate_public_ip_address = true`; workloads relying on that lose "
                "internet reachability.",
                "Running instances keep their addresses.",
            ),
        )
