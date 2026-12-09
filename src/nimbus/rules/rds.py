# SPDX-License-Identifier: Apache-2.0
"""RDS-DEL, RDS-BAK, RDS-ENC, RDS-PUB, RDS-MINOR, RDS-TAGS, RDS-IAM, RDS-CDEL, RDS-CTAG: RDS DB instance and cluster findings.

Prowler reports Aurora members as DB instances, but deletion protection,
backup retention and storage encryption belong to the `aws_rds_cluster`, so
members are resolved to their cluster through `cluster_identifier`.
RDS-PUB is the exception: `publicly_accessible` is a per-instance setting, so
it edits the matched instance or Aurora member itself, and so does RDS-MINOR
(`auto_minor_version_upgrade` is per instance). RDS-IAM resolves an Aurora member
to its cluster (`iam_database_authentication_enabled` is a cluster setting).
RDS-TAGS only matches `aws_db_instance`: Prowler never reports Aurora for it.
RDS-CDEL, RDS-CTAG and the cluster check of RDS-ENC match the `aws_rds_cluster` directly.
"""
import re
from dataclasses import dataclass

from nimbus.errors import NimbusError
from nimbus.models import Disruption, Impact, MatchBasis, NormalizedFinding
from nimbus.rules.base import (
    MigrationGuide,
    Outcome,
    PerFindingRule,
    RuleContext,
    SetAttribute,
    apply_timing,
    attr_literal,
    declared_retention,
    match_resource,
    migration_guide,
    target_of,
)
from nimbus.terraform_reader import (
    Resource,
    TerraformIndex,
    literal_string,
    traversal,
)

INSTANCE = "aws_db_instance"
MEMBER = "aws_rds_cluster_instance"
CLUSTER = "aws_rds_cluster"
KMS_PLACEHOLDER = '"<KMS key ARN>"'
# RDS DB instance/cluster identifiers: a letter, then letters, digits or hyphens (max 63).
_DB_ID = r"[A-Za-z][A-Za-z0-9-]{0,62}"
SAFE_ID = re.compile(_DB_ID + r"\Z", re.ASCII)
SAFE_ARN = re.compile(r"arn:aws(?:-[a-z]+)*:rds:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:db:" + _DB_ID + r"\Z", re.ASCII)


@dataclass(frozen=True)
class DbTarget:
    resource: Resource  # the resource that owns the setting (instance or cluster)
    basis: MatchBasis
    member: Resource | None = None  # the Aurora member the finding names, if any

    @property
    def is_cluster(self) -> bool:
        return self.resource.resource_type == CLUSTER


def _state_types(ctx: RuleContext, finding: NormalizedFinding) -> list[str]:
    if ctx.state is None:
        return []
    values = [v for v in (finding.resource_uid, finding.resource_name) if v]
    return [t for t in (INSTANCE, MEMBER) if any(ctx.state.find(t, v) for v in values)]


def _attempt(ctx: RuleContext, finding: NormalizedFinding, resource_type: str
             ) -> tuple[tuple[Resource, MatchBasis] | None, NimbusError | None]:
    try:
        return match_resource(ctx, finding, resource_type, "identifier"), None
    except NimbusError as error:
        return None, error


def _match_db(ctx: RuleContext, finding: NormalizedFinding) -> tuple[Resource, MatchBasis]:
    """The single `aws_db_instance` or `aws_rds_cluster_instance` the finding names."""
    in_state = _state_types(ctx, finding)
    if len(in_state) > 1:
        raise NimbusError("AMBIGUOUS_RESOURCE", "Both a DB instance and an Aurora member carry the finding's identifier.")
    if in_state:
        return match_resource(ctx, finding, in_state[0], "identifier")
    attempts = [_attempt(ctx, finding, t) for t in (INSTANCE, MEMBER)]
    found = [hit for hit, _ in attempts if hit is not None]
    if len(found) > 1:
        raise NimbusError(
            "AMBIGUOUS_RESOURCE",
            "An aws_db_instance and an aws_rds_cluster_instance both declare the finding's identifier.",
        )
    # Errors other than "no match here" mean the other type could also be the finding's DB.
    blocking = [e for _, e in attempts if e is not None and e.code not in ("NO_MATCHING_RESOURCE", "REMOTE_MODULE")]
    if blocking:
        raise blocking[0]
    if found:
        return found[0]
    errors = [e for _, e in attempts if e is not None]
    remote = next((e for e in errors if e.code == "REMOTE_MODULE"), None)
    if remote is not None:
        raise remote
    raise NimbusError(
        "NO_MATCHING_RESOURCE",
        "No aws_db_instance or aws_rds_cluster_instance has the exact literal identifier from the finding.",
    )


def _unresolved(message: str) -> NimbusError:
    return NimbusError("UNRESOLVED_CLUSTER", message)


def _cluster_of(member: Resource, index: TerraformIndex) -> Resource:
    """The `aws_rds_cluster` an Aurora member belongs to, resolved without evaluation."""
    if "cluster_identifier" not in member.attributes:
        raise _unresolved(f"{member.address} has no cluster_identifier.")
    tree = member.attributes["cluster_identifier"]
    ref = traversal(tree)
    if ref is not None:
        if len(ref) != 3 or ref[0] != CLUSTER or ref[2] not in ("id", "cluster_identifier"):
            raise _unresolved(f"{member.address}: cluster_identifier is not a plain aws_rds_cluster reference.")
        hits = [c for c in index.of_type(CLUSTER) if c.module_path == member.module_path and c.label == ref[1]]
        if len(hits) != 1:
            raise _unresolved(f"{member.address}: the referenced aws_rds_cluster is not declared in its module.")
        return hits[0]
    wanted = literal_string(tree)
    if wanted is None:
        raise _unresolved(f"{member.address}: cluster_identifier is an expression; pass the cluster through a reference.")
    matches, unknown = [], []
    for cluster in index.of_type(CLUSTER):
        attrs = cluster.attributes
        name = literal_string(attrs["cluster_identifier"]) if "cluster_identifier" in attrs else None
        if name is None or cluster.multi_instance or "provider" in attrs or "region" in attrs:
            unknown.append(cluster)
        elif name == wanted:
            matches.append(cluster)
    if len(matches) > 1:
        raise NimbusError("AMBIGUOUS_RESOURCE", f"{member.address}: several aws_rds_cluster resources declare "
                            "its literal cluster_identifier.")
    if unknown or not matches:
        raise _unresolved(f"{member.address}: no unique aws_rds_cluster declares its literal cluster_identifier.")
    return matches[0]


def resolve(ctx: RuleContext, finding: NormalizedFinding) -> DbTarget:
    resource, basis = _match_db(ctx, finding)
    if resource.resource_type == MEMBER:
        return DbTarget(_cluster_of(resource, ctx.index), basis, resource)
    return DbTarget(resource, basis)


def _member_note(db: DbTarget) -> tuple[str, ...]:
    if db.member is None:
        return ()
    return (f"Aurora member {db.member.address} resolves to {db.resource.address}; "
            "the setting is managed on the cluster.",)


class RdsDeletionProtection(PerFindingRule):
    rule_id = "RDS-DEL"
    title = "RDS deletion protection"
    check_ids = frozenset({"rds_instance_deletion_protection"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        db = resolve(ctx, finding)
        return self.proposed(
            (finding,), target_of(db.resource, db.basis), Impact.IN_PLACE, "RDS_DELETION_PROTECTION_DISABLED",
            f"Sets deletion_protection = true on {db.resource.address} in place; no cloud change was applied.",
            edits=(SetAttribute(db.resource, ("deletion_protection",), "true"),),
            notes=_member_note(db) + (
                "The change takes effect immediately without downtime (AWS ignores apply_immediately for it).",
                "Any later Terraform destroy or replacement of this database fails until deletion_protection "
                "is set back to false.",
            ),
        )


class RdsBackupEnabled(PerFindingRule):
    rule_id = "RDS-BAK"
    title = "RDS automated backups"
    check_ids = frozenset({"rds_instance_backup_enabled"})
    disruptions = (Disruption.MAINTENANCE_WINDOW, Disruption.CLIENT_IMPACT)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        db = resolve(ctx, finding)
        target = target_of(db.resource, db.basis)
        current = declared_retention(db.resource, "backup_retention_period")
        if current is not None and current >= 1:
            return self.compliant(
                (finding,), target, db.resource, "backup_retention_period",
                message=f"{db.resource.address} already declares a compliant backup_retention_period; "
                "apply the configuration or check drift.")
        disruption, timing = apply_timing(db.resource, immediate=Disruption.CLIENT_IMPACT,
                                          effect="the downtime happens during terraform apply")
        return self.proposed(
            (finding,), target, Impact.IN_PLACE, "RDS_BACKUP_DISABLED",
            f"Sets backup_retention_period = 7 on {db.resource.address} in place; no cloud change was applied.",
            edits=(SetAttribute(db.resource, ("backup_retention_period",), "7"),),
            disruption=disruption,
            notes=_member_note(db) + (
                "Changing backup_retention_period from 0 to a nonzero value causes downtime (Single-AZ and Multi-AZ).",
                timing,
                "Consider a backup_window in a quiet period.",
            ),
        )


class RdsNoPublicAccess(PerFindingRule):
    rule_id = "RDS-PUB"
    title = "RDS no public access"
    check_ids = frozenset({"rds_instance_no_public_access"})
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        resource, basis = _match_db(ctx, finding)
        return self.proposed(
            (finding,), target_of(resource, basis), Impact.IN_PLACE, "RDS_PUBLICLY_ACCESSIBLE",
            f"Sets publicly_accessible = false on {resource.address} in place; no cloud change was applied.",
            edits=(SetAttribute(resource, ("publicly_accessible",), "false"),),
            disruption=Disruption.CLIENT_IMPACT,
            notes=(
                "AWS applies the change immediately without downtime.",
                "Clients outside the VPC lose connectivity to this database.",
                "Prowler fails this check only when the public flag, an open security group and a public subnet "
                "all apply; false makes Prowler pass because it returns before checking them.",
                "A Multi-AZ aws_rds_cluster is out of scope (the setting forces a new cluster).",
            ),
        )


class RdsMinorVersionUpgrade(PerFindingRule):
    rule_id = "RDS-MINOR"
    title = "RDS automatic minor version upgrade"
    check_ids = frozenset({"rds_instance_minor_version_upgrade_enabled"})
    disruptions = (Disruption.MAINTENANCE_WINDOW,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        db, basis = _match_db(ctx, finding)
        notes: tuple[str, ...] = (
            "AWS may apply minor engine upgrades during the maintenance window, which can restart the instance.",)
        if db.resource_type == MEMBER:
            notes += (f"Aurora member {db.address} is edited itself: "
                      "auto_minor_version_upgrade is a per-instance setting.",)
        return self.proposed(
            (finding,), target_of(db, basis), Impact.IN_PLACE, "RDS_MINOR_UPGRADE_DISABLED",
            f"Sets auto_minor_version_upgrade = true on {db.address} in place; no cloud change was applied.",
            edits=(SetAttribute(db, ("auto_minor_version_upgrade",), "true"),),
            disruption=Disruption.MAINTENANCE_WINDOW,
            notes=notes,
        )


class RdsCopyTags(PerFindingRule):
    rule_id = "RDS-TAGS"
    title = "RDS copy tags to snapshots"
    check_ids = frozenset({"rds_instance_copy_tags_to_snapshots"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        db, basis = match_resource(ctx, finding, INSTANCE, "identifier")
        return self.proposed(
            (finding,), target_of(db, basis), Impact.IN_PLACE, "RDS_COPY_TAGS_DISABLED",
            f"Sets copy_tags_to_snapshot = true on {db.address} in place; no cloud change was applied.",
            edits=(SetAttribute(db, ("copy_tags_to_snapshot",), "true"),),
            notes=(
                "Only snapshots created after the change inherit the instance tags.",
                "Prowler does not evaluate Aurora engines for this check; an Aurora cluster's "
                "copy_tags_to_snapshot is configured on the aws_rds_cluster.",
            ),
        )


class RdsIamAuth(PerFindingRule):
    rule_id = "RDS-IAM"
    title = "RDS IAM database authentication"
    check_ids = frozenset({"rds_instance_iam_authentication_enabled"})
    disruptions = (Disruption.NONE, Disruption.MAINTENANCE_WINDOW)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        db = resolve(ctx, finding)
        disruption, timing = apply_timing(
            db.resource, immediate=Disruption.NONE,
            effect="AWS applies the change during terraform apply, without an outage",
            waiting="Nimbus never sets apply_immediately, so the change waits for the next maintenance window; "
                    "until then terraform plan keeps reporting the difference and the live setting stays disabled.")
        return self.proposed(
            (finding,), target_of(db.resource, db.basis), Impact.IN_PLACE, "RDS_IAM_AUTH_DISABLED",
            f"Sets iam_database_authentication_enabled = true on {db.resource.address} in place; "
            "no cloud change was applied.",
            edits=(SetAttribute(db.resource, ("iam_database_authentication_enabled",), "true"),),
            disruption=disruption,
            notes=(
                "IAM tokens are accepted in addition to passwords; existing password logins keep working.",
                timing,
                *_member_note(db),
            ),
        )


class RdsClusterDeletionProtection(PerFindingRule):
    rule_id = "RDS-CDEL"
    title = "RDS cluster deletion protection"
    check_ids = frozenset({"rds_cluster_deletion_protection"})

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "RDS_CLUSTER_DELETION_PROTECTION_DISABLED",
            f"Sets deletion_protection = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("deletion_protection",), "true"),),
            notes=(
                "The change takes effect immediately without downtime (AWS ignores apply_immediately for it).",
                "Any later Terraform destroy or replacement of this database fails until deletion_protection "
                "is set back to false.",
            ),
        )


class RdsClusterCopyTags(PerFindingRule):
    rule_id = "RDS-CTAG"
    title = "RDS cluster copy tags to snapshots"
    check_ids = frozenset({"rds_cluster_copy_tags_to_snapshots"})
    disruptions = (Disruption.NONE, Disruption.MAINTENANCE_WINDOW)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        # Prowler lists every non-DocumentDB cluster, Neptune ones included; those are declared as
        # `aws_neptune_cluster`, never match `aws_rds_cluster` and are refused as NO_MATCHING_RESOURCE.
        cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
        disruption, timing = apply_timing(
            cluster, immediate=Disruption.NONE, effect="AWS applies the change during terraform apply",
            waiting="Nimbus never sets apply_immediately, so the change waits for the next maintenance window; "
                    "until then terraform plan may keep reporting the difference and the live setting stays "
                    "disabled.")
        return self.proposed(
            (finding,), target_of(cluster, basis), Impact.IN_PLACE, "RDS_CLUSTER_COPY_TAGS_DISABLED",
            f"Sets copy_tags_to_snapshot = true on {cluster.address} in place; no cloud change was applied.",
            edits=(SetAttribute(cluster, ("copy_tags_to_snapshot",), "true"),),
            disruption=disruption,
            notes=(
                "Only snapshots created after the change inherit the cluster tags; existing snapshots keep "
                "their tags.",
                f"AWS documents no outage for this change. {timing}",
                "A Neptune cluster is declared as aws_neptune_cluster and is never edited by this rule.",
            ),
        )


def _safe_identifier(resource: Resource, attribute: str, *fallbacks: str | None, placeholder: str) -> str:
    """The config literal (or a fallback) only if it is a plain RDS identifier; never raw input text."""
    literal = literal_string(resource.attributes[attribute]) if attribute in resource.attributes else None
    return next((c for c in (literal, *fallbacks) if c is not None and SAFE_ID.match(c)), placeholder)


def _removed(address: str) -> str:
    return f"removed {{\n  from = {address}\n\n  lifecycle {{\n    destroy = false\n  }}\n}}\n"


def _where(resource: Resource) -> str:
    return f"the module directory `{resource.directory}`" if resource.directory else "the root module"


def _instance_guide(rule_id: str, db: Resource, identifier: str, arn: str | None) -> MigrationGuide:
    label, local = db.label, db.local_address
    source = f"`{arn}`" if arn is not None and SAFE_ARN.match(arn) else f"the DB instance `{identifier}`"
    snapshot = (
        f'resource "aws_db_snapshot" "{label}_pre_encryption" {{\n'
        f"  db_instance_identifier = {local}.identifier\n"
        f'  db_snapshot_identifier = "{identifier}-pre-encryption"\n'
        "}\n"
        "\n"
        f'resource "aws_db_snapshot_copy" "{label}_encrypted" {{\n'
        f"  source_db_snapshot_identifier = aws_db_snapshot.{label}_pre_encryption.db_snapshot_arn\n"
        f'  target_db_snapshot_identifier = "{identifier}-encrypted"\n'
        f"  kms_key_id                    = {KMS_PLACEHOLDER}\n"
        "}\n"
    )
    restored = (
        f'resource "aws_db_instance" "{label}_encrypted" {{\n'
        f'  identifier             = "{identifier}-encrypted"\n'
        f"  snapshot_identifier    = aws_db_snapshot_copy.{label}_encrypted.id\n"
        f"  instance_class         = {local}.instance_class\n"
        f"  db_subnet_group_name   = {local}.db_subnet_group_name\n"
        f"  vpc_security_group_ids = {local}.vpc_security_group_ids\n"
        "  storage_encrypted      = true\n"
        f"  kms_key_id             = {KMS_PLACEHOLDER}\n"
        "  deletion_protection    = true\n"
        "}\n"
    )
    adopted = (
        f'resource "aws_db_instance" "{label}" {{\n'
        "  # ... existing arguments unchanged ...\n"
        "  storage_encrypted = true\n"
        f"  kms_key_id        = {KMS_PLACEHOLDER}\n"
        "}\n"
    )
    guard = (
        f'resource "aws_db_instance" "{label}" {{\n'
        "  # ... existing arguments unchanged ...\n"
        "  deletion_protection = true\n"
        "\n"
        "  lifecycle {\n"
        "    prevent_destroy = true\n"
        "  }\n"
        "}\n"
    )
    return migration_guide(
        rule_id, db.address,
        title=f"Encrypt RDS DB instance `{identifier}` without a Terraform replacement",
        why=("`storage_encrypted` and `kms_key_id` are ForceNew on aws_db_instance (provider rds/instance.go "
             "L375-380, L680-684); changing them in Terraform destroys and recreates the database."),
        steps=[
            "Choose a customer managed KMS key and replace every `<KMS key ARN>` placeholder below with its ARN.",
            f"Option A (keeps the identifier, lowest downtime): make sure automated backups are enabled on "
            f"`{identifier}` and that the engine supports blue/green deployments (MySQL, MariaDB, PostgreSQL).",
            f"Option A: outside Terraform, create an RDS blue/green deployment for {source} with `TargetKmsKeyId` "
            "set to the KMS key (console or the CreateBlueGreenDeployment API; check the current AWS CLI reference "
            "for the exact flag). Unencrypted read replicas need a `TargetKmsKeyId` too.",
            f"Option A: wait until the green environment is ready, validate it, then switch over. The identifier "
            f"`{identifier}` moves to the encrypted instance; the old one is renamed `{identifier}-old1`.",
            f"Option A: add `storage_encrypted = true` and `kms_key_id` to `{db.address}` (snippet). Terraform "
            "should re-adopt the new instance by its identifier [INFERENCE from provider rds/instance.go "
            "L2015-2045, not tested]: run `terraform plan` and `nimbus verify-plan`; the plan must show no "
            f"replacement of `{db.address}`.",
            f"Option A: after validation, delete `{identifier}-old1` manually (it was never in Terraform state).",
            f"Option B (any engine, downtime from write freeze to cutover): stop writes to `{identifier}`, then "
            f"add the snapshot and the encrypted copy in {_where(db)} and apply (only `create` actions).",
            f"Option B: add `aws_db_instance.{label}_encrypted`, restored from the encrypted copy, and apply. "
            "Copy any further settings (parameter group, backups, monitoring) from the original.",
            f"Option B: cut clients over to the endpoint of `aws_db_instance.{label}_encrypted` (DNS or "
            "connection strings).",
            f"Option B: until cutover is complete, keep `deletion_protection = true` and "
            f"`lifecycle {{ prevent_destroy = true }}` on `{db.address}`.",
            f"Option B: replace the references to `{local}` in the new resource with literal values, delete the "
            f"`{local}` block and add the `removed` block (Terraform >= 1.7); the plan must show `forget`, "
            f"never `delete`, for `{db.address}`.",
            f"Option B: after validation, delete the old instance `{identifier}` manually with a final snapshot.",
        ],
        snippets=[
            (f"Option A: declare encryption on `{db.address}` after switchover", adopted),
            ("Option B: snapshot and encrypted copy", snapshot),
            ("Option B: new encrypted instance", restored),
            (f"Option B: guard `{db.address}` until cutover", guard),
            (f"Option B: retire `{db.address}` without destroying it", _removed(db.address)),
        ],
        caveats=[
            "Writes made after the snapshot are lost unless writes were stopped first (Option B).",
            "Option B gives the database a new identifier and endpoint.",
            "Never set storage_encrypted or kms_key_id on the existing block before the data is on an "
            "encrypted instance: the plan would replace (destroy) the database.",
        ],
    )


def _cluster_guide(rule_id: str, cluster: Resource, members: list[Resource]) -> MigrationGuide:
    label, local = cluster.label, cluster.local_address
    identifier = _safe_identifier(cluster, "cluster_identifier", placeholder="<cluster identifier>")
    member_class = f"{members[0].local_address}.instance_class" if members else '"<instance class>"'
    snapshot = (
        f'resource "aws_db_cluster_snapshot" "{label}_pre_encryption" {{\n'
        f"  db_cluster_identifier          = {local}.id\n"
        f'  db_cluster_snapshot_identifier = "{identifier}-pre-encryption"\n'
        "}\n"
    )
    restored = (
        f'resource "aws_rds_cluster" "{label}_encrypted" {{\n'
        f'  cluster_identifier     = "{identifier}-encrypted"\n'
        f"  engine                 = {local}.engine\n"
        f"  engine_version         = {local}.engine_version\n"
        f"  snapshot_identifier    = aws_db_cluster_snapshot.{label}_pre_encryption.id\n"
        f"  db_subnet_group_name   = {local}.db_subnet_group_name\n"
        f"  vpc_security_group_ids = {local}.vpc_security_group_ids\n"
        "  storage_encrypted      = true\n"
        f"  kms_key_id             = {KMS_PLACEHOLDER}\n"
        "  deletion_protection    = true\n"
        "}\n"
        "\n"
        f'resource "aws_rds_cluster_instance" "{label}_encrypted_1" {{\n'
        f'  identifier         = "{identifier}-encrypted-1"\n'
        f"  cluster_identifier = aws_rds_cluster.{label}_encrypted.id\n"
        f"  engine             = aws_rds_cluster.{label}_encrypted.engine\n"
        f"  instance_class     = {member_class}\n"
        "}\n"
    )
    adopted = (
        f'resource "aws_rds_cluster" "{label}" {{\n'
        "  # ... existing arguments unchanged ...\n"
        "  storage_encrypted = true\n"
        f"  kms_key_id        = {KMS_PLACEHOLDER}\n"
        "}\n"
    )
    retired = "\n".join(_removed(r.address) for r in [cluster, *members])
    member_list = ", ".join(f"`{m.address}`" for m in members) or "its instances"
    return migration_guide(
        rule_id, cluster.address,
        title=f"Encrypt Aurora cluster `{identifier}` without a Terraform replacement",
        why=("`storage_encrypted` and `kms_key_id` are ForceNew on aws_rds_cluster (provider rds/cluster.go "
             "L344-350, L704-); an unencrypted Aurora cluster cannot be converted in place."),
        steps=[
            "Choose a customer managed KMS key and replace every `<KMS key ARN>` placeholder below with its ARN.",
            f"Option A (keeps the identifiers): outside Terraform, create a blue/green deployment for cluster "
            f"`{identifier}` with `TargetKmsKeyId` set to the KMS key, validate the green cluster and switch over.",
            f"Option A: add `storage_encrypted = true` and `kms_key_id` to `{cluster.address}`. Re-adoption by "
            "identifier is an [INFERENCE] (the provider's cluster read path was not inspected): run "
            f"`terraform plan` and `nimbus verify-plan`; the plan must show no replacement of `{cluster.address}`.",
            "Option A: after validation, delete the old blue cluster and instances manually.",
            f"Option B: stop writes, then add the cluster snapshot in {_where(cluster)} and apply (only `create`).",
            "Option B: add the encrypted cluster restored from that snapshot (with kms_key_id) and at least one "
            "instance, and apply. AWS cannot encrypt an Aurora cluster snapshot by copying it; the restore "
            "itself encrypts.",
            f"Option B: cut clients over to the endpoint of `aws_rds_cluster.{label}_encrypted`.",
            f"Option B: until cutover is complete, keep `deletion_protection = true` and "
            f"`lifecycle {{ prevent_destroy = true }}` on `{cluster.address}`.",
            f"Option B: replace references to `{local}` with literal values, delete the blocks of "
            f"`{cluster.address}` and {member_list}, and add the `removed` blocks (Terraform >= 1.7); the plan "
            "must show `forget`, never `delete`.",
            f"Option B: after validation, delete the old cluster `{identifier}` manually with a final snapshot.",
        ],
        snippets=[
            (f"Option A: declare encryption on `{cluster.address}` after switchover", adopted),
            ("Option B: cluster snapshot", snapshot),
            ("Option B: encrypted cluster and instance", restored),
            ("Option B: retire the old cluster without destroying it", retired),
        ],
        caveats=[
            "Writes made after the snapshot are lost unless writes were stopped first (Option B).",
            "Option B gives the cluster new identifiers and endpoints.",
            "Never set storage_encrypted or kms_key_id on the existing cluster block before the data is on an "
            "encrypted cluster: the plan would replace (destroy) it.",
        ],
    )


def _members(cluster: Resource, index: TerraformIndex) -> list[Resource]:
    found = []
    for member in index.of_type(MEMBER):
        try:
            if _cluster_of(member, index) is cluster:
                found.append(member)
        except NimbusError:
            continue
    return sorted(found, key=lambda r: r.address)


class RdsStorageEncrypted(PerFindingRule):
    rule_id = "RDS-ENC"
    title = "RDS storage encryption (migration guide)"
    check_ids = frozenset({"rds_instance_storage_encrypted", "rds_cluster_storage_encrypted"})
    impacts = (Impact.MIGRATION,)
    disruptions = (Disruption.CLIENT_IMPACT,)

    def remediate(self, finding: NormalizedFinding, ctx: RuleContext) -> Outcome:
        if finding.check_id == "rds_cluster_storage_encrypted":
            cluster, basis = match_resource(ctx, finding, CLUSTER, "cluster_identifier")
            db = DbTarget(cluster, basis)
        else:
            db = resolve(ctx, finding)
        target = target_of(db.resource, db.basis)
        if attr_literal(db.resource, "storage_encrypted") is True:
            return self.compliant(
                (finding,), target, db.resource, "storage_encrypted",
                message=f"{db.resource.address} already declares storage_encrypted = true. If the live database is "
                "unencrypted, the next terraform plan replaces it; do not apply before reviewing that plan.")
        if db.is_cluster:
            guide = _cluster_guide(self.rule_id, db.resource, _members(db.resource, ctx.index))
        else:
            identifier = _safe_identifier(db.resource, "identifier", finding.resource_name,
                                          placeholder="<DB identifier>")
            guide = _instance_guide(self.rule_id, db.resource, identifier, finding.resource_uid)
        return self.proposed(
            (finding,), target, Impact.MIGRATION, "RDS_STORAGE_UNENCRYPTED",
            "Storage encryption forces replacement; follow the migration guide (no patch).",
            guide=guide, disruption=Disruption.CLIENT_IMPACT,
            notes=_member_note(db) + (
                "No drop-in fix exists: storage_encrypted and kms_key_id force a new database.",
            ),
        )
