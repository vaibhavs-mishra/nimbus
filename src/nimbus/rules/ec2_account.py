# SPDX-License-Identifier: Apache-2.0
"""EC2-IMDSD, EBS-SNAP and AMI-BPA: per-region EC2 account settings declared as singleton resources.

`aws_ec2_instance_metadata_defaults`, `aws_ebs_snapshot_block_public_access` and
`aws_ec2_image_block_public_access` are per-region
singletons whose region comes from their provider. Like EBS-DEF, Nimbus only acts when the
root's default `provider "aws"` declares a literal `region` equal to the finding's region;
anything else could silently target another region.
"""
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    NewResource,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    account_singleton,
    region_gate,
    target_of,
)

IMDS_TYPE = "aws_ec2_instance_metadata_defaults"
SNAPSHOT_TYPE = "aws_ebs_snapshot_block_public_access"
IMAGE_TYPE = "aws_ec2_image_block_public_access"
LABEL = "nimbus"
IMDS_FILENAME = "nimbus_ec2_imds_defaults.tf"
SNAPSHOT_FILENAME = "nimbus_ebs_snapshot_block.tf"
IMAGE_FILENAME = "nimbus_ec2_ami_bpa.tf"
IMDS_HCL = f'resource "{IMDS_TYPE}" "{LABEL}" {{\n  http_tokens = "required"\n}}\n'
SNAPSHOT_HCL = f'resource "{SNAPSHOT_TYPE}" "{LABEL}" {{\n  state = "block-all-sharing"\n}}\n'
IMAGE_HCL = f'resource "{IMAGE_TYPE}" "{LABEL}" {{\n  state = "block-new-sharing"\n}}\n'


class _RegionSetting(PerFindingRule):
    """Create the singleton when undeclared, else set its one attribute in place."""
    match_basis = (MatchBasis.SINGLETON,)
    impacts = (Impact.ADDITIVE, Impact.IN_PLACE)
    disruptions = (Disruption.CLIENT_IMPACT,)
    resource_type: str
    label: str
    hcl: str
    filename: str
    attribute: str
    value: str  # HCL literal
    reason_code: str
    what: str  # human phrase for the summary
    notes: tuple[str, ...]

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        region = region_gate(ctx, finding, self.resource_type)
        existing = account_singleton(ctx, self.resource_type)
        if existing is None:
            return self.new_singleton(
                (finding,), ctx, NewResource(self.resource_type, self.label, self.hcl, self.filename),
                self.reason_code, f"Adds {self.what} for {region} as a new resource; no cloud change was applied.",
                disruption=Disruption.CLIENT_IMPACT, notes=self.notes)
        return self.proposed(
            (finding,), target_of(existing, MatchBasis.SINGLETON), Impact.IN_PLACE, self.reason_code,
            f"Sets {self.attribute} = {self.value} on the existing {self.resource_type} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(existing, (self.attribute,), self.value),),
            disruption=Disruption.CLIENT_IMPACT, notes=self.notes,
        )


class Ec2ImdsDefault(_RegionSetting):
    rule_id = "EC2-IMDSD"
    title = "EC2 account default requires IMDSv2"
    check_ids = frozenset({"ec2_instance_account_imdsv2_enabled"})
    resource_type = IMDS_TYPE
    label = LABEL
    hcl = IMDS_HCL
    filename = IMDS_FILENAME
    attribute = "http_tokens"
    value = '"required"'
    reason_code = "IMDS_ACCOUNT_DEFAULT_NOT_REQUIRED"
    what = "the account-level IMDSv2 default"
    notes = (
        "Only instances launched afterwards use the new default; existing instances keep their setting (see EC2-IMDS).",
        "Clients that use IMDSv1 on newly launched instances stop working.",
        "Destroying this resource later resets the regional default to no-preference.",
    )


class EbsSnapshotBlockPublic(_RegionSetting):
    rule_id = "EBS-SNAP"
    title = "EBS snapshot public sharing blocked"
    check_ids = frozenset({"ec2_ebs_snapshot_account_block_public_access"})
    resource_type = SNAPSHOT_TYPE
    label = LABEL
    hcl = SNAPSHOT_HCL
    filename = SNAPSHOT_FILENAME
    attribute = "state"
    value = '"block-all-sharing"'
    reason_code = "EBS_SNAPSHOT_PUBLIC_SHARING_ALLOWED"
    what = "EBS snapshot block public access"
    notes = (
        "Public sharing of EBS snapshots stops working and existing public snapshots become private.",
        "Destroying this resource later disables the block; Prowler fails block-new-sharing and unblocked, "
        "only block-all-sharing passes.",
    )


class AmiBlockPublicAccess(_RegionSetting):
    rule_id = "AMI-BPA"
    title = "AMI public sharing blocked"
    check_ids = frozenset({"ec2_ami_account_block_public_access"})
    resource_type = IMAGE_TYPE
    label = LABEL
    hcl = IMAGE_HCL
    filename = IMAGE_FILENAME
    attribute = "state"
    value = '"block-new-sharing"'
    reason_code = "AMI_PUBLIC_SHARING_ALLOWED"
    what = "AMI block public access"
    notes = (
        "Only new public sharing of AMIs is blocked; AMIs that are already public stay public.",
        "Pipelines that publish AMIs publicly fail afterwards.",
        "Destroying this resource does not unblock sharing: the provider's delete is a no-op.",
        "AWS can take up to 10 minutes to apply the setting.",
    )
