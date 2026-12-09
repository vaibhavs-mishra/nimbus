# SPDX-License-Identifier: Apache-2.0
"""EBS-ENC: encrypting an existing volume forces replacement, so only a migration guide is given.

`aws_ebs_volume.encrypted` and `kms_key_id` are ForceNew (provider
ec2/ebs_volume.go L71-76, L87-92); `aws_volume_attachment.volume_id` is ForceNew
too (ec2/ebs_volume_attachment.go L74-78). The guide moves data through a
snapshot into a new encrypted volume and retires the old one with
`removed { lifecycle { destroy = false } }`.
"""
from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    MigrationGuide,
    Outcome,
    PerFindingRule,
    RuleContext,
    match_resource,
    migration_guide,
    target_of,
)
from nimbus.terraform_reader import Resource, TerraformIndex, literal_value, traversal

VOLUME_TYPE = "aws_ebs_volume"
ATTACHMENT_TYPE = "aws_volume_attachment"
SNAPSHOT_TYPE = "aws_ebs_snapshot"
# Settings copied verbatim from the old volume so the new one matches it.
_COPIED = ("availability_zone", "size", "type", "iops", "throughput")


def _source(index: TerraformIndex, resource: Resource, name: str) -> str | None:
    tree = resource.attributes.get(name)
    text = index.sources.get(resource.source_file)
    if tree is None or text is None or getattr(tree.meta, "empty", True):
        return None
    return text[tree.meta.start_pos:tree.meta.end_pos].replace("\r\n", "\n").strip()


def _block(kind: str, label: str, rows: list[tuple[str, str]], extra: tuple[str, ...] = ()) -> str:
    width = max(len(k) for k, _ in rows)
    lines = [f'resource "{kind}" "{label}" {{']
    lines += [f"  {k.ljust(width)} = {v}" for k, v in rows]
    lines += [f"  {line}" for line in extra]
    return "\n".join(lines + ["}"]) + "\n"


def _attachments(index: TerraformIndex, volume: Resource, volume_id: str | None) -> tuple[list[Resource], list[Resource]]:
    """(attachments that reference the volume, attachments whose `volume_id` cannot be resolved)."""
    found, unknown = [], []
    for attachment in index.of_type(ATTACHMENT_TYPE):
        if attachment.module_path != volume.module_path or "volume_id" not in attachment.attributes:
            continue
        tree = attachment.attributes["volume_id"]
        ref, literal = traversal(tree), literal_value(tree)
        if ref is not None:
            if ref == (VOLUME_TYPE, volume.label, "id"):
                found.append(attachment)
            elif ref[0] != VOLUME_TYPE:
                unknown.append(attachment)
        elif isinstance(literal, str):
            if volume_id is not None and literal == volume_id:
                found.append(attachment)
        else:
            unknown.append(attachment)
    return found, unknown


class EbsVolumeEncryption(PerFindingRule):
    rule_id = "EBS-ENC"
    title = "EBS volume encryption (migration)"
    check_ids = frozenset({"ec2_ebs_volume_encryption"})
    match_basis = (MatchBasis.STATE_ID,)
    impacts = (Impact.MIGRATION,)
    disruptions = (Disruption.MAINTENANCE_WINDOW,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        keys = [v for v in (finding.resource_uid, finding.resource_name) if v]
        hits = [] if ctx.state is None else [h for k in keys for h in ctx.state.find(VOLUME_TYPE, k)]
        if ctx.state is not None and not hits:
            raise NimbusError(
                "INLINE_BLOCK_DEVICE",
                "No aws_ebs_volume in state carries this volume id: it is an instance root or inline block "
                "device (not a separate state resource) or is not managed here. Use the EC2 Replace Root Volume "
                "task with an encrypted snapshot (root volume) or the snapshot, encrypted copy and swap procedure, "
                "then align the block device settings and confirm `terraform plan` shows no replacement.",
            )
        volume, basis = match_resource(ctx, finding, VOLUME_TYPE, None)
        if volume.multi_instance:
            raise NimbusError("MULTI_INSTANCE_RESOURCE", f"{volume.address} uses count/for_each; migrate it manually.")
        if ctx.index.instances(volume.directory) != 1:
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                f"{volume.address} is declared in a module used more than once; migrate it manually.")
        if "encrypted" in volume.attributes and literal_value(volume.attributes["encrypted"]) is True:
            raise NimbusError("DRIFT_DETECTED",
                                f"{volume.address} already declares `encrypted = true` but the volume is unencrypted; "
                                "the next plan would replace it. Resolve the drift manually.")
        label = volume.label
        snapshot_label, new_label = f"{label}_pre_encryption", f"{label}_encrypted"
        prefix = "".join(f"module.{name}." for name in volume.module_path)
        for kind, new in ((SNAPSHOT_TYPE, snapshot_label), (VOLUME_TYPE, new_label)):
            if ctx.index.by_address(f"{prefix}{kind}.{new}") is not None:
                raise NimbusError("ADDRESS_COLLISION", f"{prefix}{kind}.{new} already exists; migrate manually.")
        volume_id = next((h.id for h in hits if h.address == volume.address and h.id), None)
        attached, unresolved = _attachments(ctx.index, volume, volume_id)
        return self.proposed(
            (finding,), target_of(volume, basis), Impact.MIGRATION, "EBS_VOLUME_UNENCRYPTED",
            "Encryption forces volume replacement; follow the migration guide (no patch).",
            guide=self._guide(volume, volume_id, prefix, snapshot_label, new_label, attached, unresolved, ctx.index),
            disruption=Disruption.MAINTENANCE_WINDOW,
            notes=(
                "`encrypted` and `kms_key_id` force replacement of aws_ebs_volume; no drop-in patch exists.",
                "Repointing an aws_volume_attachment replaces the attachment (association only).",
            ),
        )

    def _guide(self, volume: Resource, volume_id: str | None, prefix: str, snapshot_label: str, new_label: str,
               attached: list[Resource], unresolved: list[Resource], index: TerraformIndex) -> MigrationGuide:
        old = volume.local_address
        where = f"`{volume.directory}`" if volume.directory else "the root module"
        snapshot = _block(SNAPSHOT_TYPE, snapshot_label, [
            ("volume_id", f'"{volume_id}"' if volume_id else f"{old}.id"),
        ])
        rows = [(name, text) for name in _COPIED if (text := _source(index, volume, name)) is not None]
        rows += [("snapshot_id", f"{SNAPSHOT_TYPE}.{snapshot_label}.id"), ("encrypted", "true")]
        encrypted = _block(VOLUME_TYPE, new_label, rows,
                           ("# kms_key_id = \"<customer managed key ARN>\" # optional; default is aws/ebs",))
        if attached:
            names = ", ".join(f"`{a.address}`" for a in attached)
            repoint = (f"Maintenance window: stop the workload (or instance), then in {names} set "
                       f"`volume_id = {VOLUME_TYPE}.{new_label}.id` and `stop_instance_before_detaching = true`. "
                       "`volume_id` is ForceNew on aws_volume_attachment, so the plan replaces each attachment "
                       "(association only; no volume is deleted). Apply, start the workload and validate.")
        else:
            repoint = (f"Maintenance window: no aws_volume_attachment in the configuration references `{volume.address}`. "
                       "Stop the instance, detach the old volume and attach "
                       f"`{prefix}{VOLUME_TYPE}.{new_label}` with the same device name outside Terraform "
                       "(or add an aws_volume_attachment), then validate the workload.")
        steps = [
            "Stop writes to the volume (or stop the instance): writes made after the snapshot are lost.",
            f"In {where}, add `{prefix}{SNAPSHOT_TYPE}.{snapshot_label}` and `{prefix}{VOLUME_TYPE}.{new_label}` "
            "(snippets below). `terraform plan` must show only `create` for both; apply.",
            repoint,
            f"Delete the `resource \"{VOLUME_TYPE}\" \"{volume.label}\"` block from `{volume.source_file}` and add the "
            "`removed` block below (Terraform >= 1.7). The plan must show `forget` for "
            f"`{volume.address}`, never `delete`; apply.",
            f"After validation, delete the old volume{f' `{volume_id}`' if volume_id else ''} manually in AWS, "
            "and the snapshot once it is no longer needed.",
            f"Optional, in a later apply once `{volume.address}` is gone from state: rename the new block to "
            f"`{volume.label}` with the `moved` block below.",
        ]
        snippets = [
            ("Snapshot of the current volume", snapshot),
            ("New encrypted volume (same AZ, size and type)", encrypted),
            ("Retire the old volume without deleting it",
             f"removed {{\n  from = {old}\n\n  lifecycle {{\n    destroy = false\n  }}\n}}\n"),
            ("Optional later rename",
             f"moved {{\n  from = {VOLUME_TYPE}.{new_label}\n  to   = {old}\n}}\n"),
        ]
        caveats = [
            "An encrypted volume cannot be decrypted later; consumers of a customer managed key need kms:CreateGrant "
            "and kms:Decrypt.",
            "Copy any other settings of the old volume (tags, multi_attach_enabled) to the new block.",
        ]
        if unresolved:
            caveats.append("These attachments use a computed `volume_id` and may also reference the volume: "
                           + ", ".join(f"`{a.address}`" for a in unresolved) + ".")
        return migration_guide(
            self.rule_id, volume.address, title=f"EBS-ENC: encrypt {volume.address}",
            why="`encrypted` and `kms_key_id` are ForceNew on aws_ebs_volume; setting them would destroy the volume "
                "and create an empty one.",
            steps=steps, snippets=snippets, caveats=caveats,
        )
