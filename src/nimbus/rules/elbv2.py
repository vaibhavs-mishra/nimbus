# SPDX-License-Identifier: Apache-2.0
"""ELB-DEL, ELB-HDR and ELBV2-DESYNC: load balancer deletion protection, invalid-header dropping and desync mode."""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, NormalizedFinding
from nimbus.rules.base import (
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    attr_literal,
    literal_attr,
    match_resource,
    refuse_drift,
    target_of,
)
from nimbus.terraform_reader import Resource

LB = "aws_lb"


def _require_alb(lb: Resource) -> None:
    """Refuse a load balancer that is not an Application Load Balancer (absent type: the default, application)."""
    if literal_attr(lb, "load_balancer_type") not in (None, "application"):
        raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", f"{lb.address} is not an Application Load Balancer.")


class LbDeletionProtection(PerFindingRule):
    rule_id = "ELB-DEL"
    title = "Load balancer deletion protection"
    check_ids = frozenset({"elbv2_deletion_protection"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        lb, basis = match_resource(ctx, finding, LB, "name")
        return self.proposed(
            (finding,), target_of(lb, basis), Impact.IN_PLACE, "ELBV2_DELETION_PROTECTION_DISABLED",
            f"Enables enable_deletion_protection on {lb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(lb, ("enable_deletion_protection",), "true"),),
            notes=(
                "Deletion protection blocks `terraform destroy` and console deletion until it is set back to false.",
            ),
        )


class AlbDropInvalidHeaders(PerFindingRule):
    rule_id = "ELB-HDR"
    title = "ALB drops invalid header fields"
    check_ids = frozenset({"elbv2_alb_drop_invalid_header_fields_enabled"})
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        lb, basis = match_resource(ctx, finding, LB, "name")
        _require_alb(lb)
        return self.proposed(
            (finding,), target_of(lb, basis), Impact.IN_PLACE, "ELBV2_DROP_INVALID_HEADERS_DISABLED",
            f"Enables drop_invalid_header_fields on {lb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(lb, ("drop_invalid_header_fields",), "true"),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "Requests with non-RFC-compliant header fields are dropped; backends relying on them break.",
            ),
        )


class AlbDesyncMode(PerFindingRule):
    rule_id = "ELBV2-DESYNC"
    title = "ALB desync mitigation mode"
    check_ids = frozenset({"elbv2_desync_mitigation_mode"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        lb, basis = match_resource(ctx, finding, LB, "name")
        _require_alb(lb)
        mode = attr_literal(lb, "desync_mitigation_mode")
        target = target_of(lb, basis)
        if mode is None:
            refuse_drift(lb, "desync_mitigation_mode", "defensive")
        if mode in ("strictest", "defensive"):
            return self.compliant((finding,), target, lb, "desync_mitigation_mode")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "ELBV2_DESYNC_MODE_MONITOR",
            f"Sets desync_mitigation_mode = \"defensive\" on {lb.address} in place; no cloud change was applied.",
            edits=(SetAttribute(lb, ("desync_mitigation_mode",), '"defensive"'),),
            notes=(
                "Prowler fails this check only when the mode is not `defensive`/`strictest` and "
                "`drop_invalid_header_fields` is false; this fix does not touch `drop_invalid_header_fields`.",
            ),
        )
