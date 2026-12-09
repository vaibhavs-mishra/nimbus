# SPDX-License-Identifier: Apache-2.0
"""Batch orchestration: findings -> rules -> validated edits -> one patch + guides.

No UI, cloud dependency or Terraform executable. Every drop-in edit is checked
against `nimbus.impact`, applied in memory with a re-parse proof, and merged
with conflict detection before anything is rendered.
"""
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from nimbus.config import SEVERITIES, Policy
from nimbus.errors import NimbusError
from nimbus.hcl_patch import AttributeEdit, patch_text, resolved_noop
from nimbus.impact import CREATABLE, in_place_allowed
from nimbus.inputs import load_findings_any
from nimbus.models import (
    DISRUPTION_RANK,
    Bundle,
    Disruption,
    FindingRef,
    Impact,
    NormalizedFinding,
    PlannedAction,
    Remediation,
    RemediationReport,
    Result,
    State,
    Summary,
    Validation,
)
from nimbus.ocsf_adapter import actionable, parse_findings
from nimbus.render import (
    MIGRATIONS_DIR,
    PATCH_FILENAME,
    SUMMARY_FILENAME,
    render_patch,
    render_summary,
    validate_output,
    write_artifacts,
)
from nimbus.rules.base import (
    NEW_FILE_HEADER,
    RESOLVED_SENTENCE,
    NewResource,
    Outcome,
    RuleContext,
    SetAttribute,
    migration_guide,
)
from nimbus.rules.registry import RULES, SUPPORTED_CHECKS
from nimbus.state_reader import StateIndex, load_state, parse_state
from nimbus.terraform_reader import (
    IDENTIFIER,
    ParsedFile,
    TerraformIndex,
    index_root,
    parse_file,
)
from nimbus.validation import check_format

_NEW_FILENAME = re.compile(r"nimbus_[a-z0-9_]+\.tf\Z", re.ASCII)
NO_PROPOSAL = "Terraform CLI not invoked; no HCL proposal generated."
EXCLUDED_MESSAGE = "Excluded by the policy filters (nimbus.toml or command line)."
# Findings as OCSF bytes (bytes are always OCSF JSON), one path, several paths, or already parsed findings.
FindingsInput = str | Path | bytes | Sequence[NormalizedFinding] | Sequence[str | Path]


def refused(error: NimbusError, summary: Summary | None = None) -> RemediationReport:
    return RemediationReport(
        status=State.REFUSED, reason_code=error.code, message=error.message,
        summary=summary or Summary(), exit_code=error.exit_code,
        validation=Validation(details=NO_PROPOSAL),
    )


def internal_error() -> RemediationReport:
    return refused(NimbusError("INTERNAL_ERROR", "An internal error prevented safe analysis.", 3))


def _fail(outcome: Outcome, error: NimbusError) -> Outcome:
    return replace(outcome, status=State.REFUSED, reason_code=error.code, message=error.message,
                   impact=None, edits=(), guide=None, notes=(), remote_overwrite=False,
                   exit_code=error.exit_code)


def _path(directory: str, filename: str) -> str:
    return f"{directory}/{filename}" if directory else filename


@lru_cache(maxsize=4096)
def _parse_new(hcl: str, filename: str) -> ParsedFile:
    """Parsing generated HCL is pure; the same block is validated once per tier and again on convergence."""
    return parse_file(hcl, filename)


def _check_new(edit: NewResource, index: TerraformIndex) -> None:
    def internal(message: str) -> NimbusError:
        return NimbusError("INTERNAL_ERROR", message, 3)

    if edit.resource_type not in CREATABLE or not IDENTIFIER.fullmatch(edit.label):
        raise internal("A rule proposed a resource type outside the drop-in catalog.")
    if not _NEW_FILENAME.fullmatch(edit.filename) or index.instances(edit.directory) < 1:
        raise internal("A rule proposed an unsafe generated file location.")
    if "\r" in edit.hcl or not edit.hcl.endswith("\n"):
        raise internal("Generated HCL must use LF line endings.")
    parsed = _parse_new(edit.hcl, edit.filename)
    if parsed.providers or parsed.module_calls or len(parsed.resources) != 1 or \
            parsed.resources[0].local_address != f"{edit.resource_type}.{edit.label}":
        raise internal("Generated HCL must declare exactly the announced resource.")
    if index.by_address(edit.address) is not None:
        raise NimbusError("ADDRESS_COLLISION", f"{edit.address} already exists; reconcile manually.")
    if _path(edit.directory, edit.filename) in index.sources:
        raise NimbusError("GENERATED_FILE_EXISTS",
                            f"{_path(edit.directory, edit.filename)} already exists; apply or remove the earlier proposal first.")


def _apply(index: TerraformIndex, outcomes: Sequence[Outcome]) -> dict[str, tuple[str, str]]:
    """Root-relative path -> (old, new) text for every edited or created file."""
    by_file: dict[str, dict[tuple[str, tuple[str, ...]], AttributeEdit]] = {}
    new: dict[str, dict[str, str]] = {}
    for outcome in outcomes:
        for edit in outcome.edits:
            if isinstance(edit, SetAttribute):
                key = (edit.resource.address, edit.path)
                edits = by_file.setdefault(edit.resource.source_file, {})
                if key in edits and edits[key].value != edit.value:
                    raise NimbusError("CONFLICTING_EDITS", "Two remediations set different values for one attribute.")
                edits[key] = AttributeEdit(edit.resource, edit.path, edit.value)
            else:
                blocks = new.setdefault(_path(edit.directory, edit.filename), {})
                if blocks.get(edit.address, edit.hcl) != edit.hcl:
                    raise NimbusError("CONFLICTING_EDITS", "Two remediations generate different blocks for one address.")
                blocks[edit.address] = edit.hcl
    changes = {}
    for path, edits in sorted(by_file.items()):
        old = index.sources[path]
        changes[path] = (old, patch_text(old, path, list(edits.values())))
    for path, blocks in sorted(new.items()):
        changes[path] = ("", NEW_FILE_HEADER + "\n".join(blocks[a] for a in sorted(blocks)))
    return changes


def _shared_module(outcome: Outcome, index: TerraformIndex, directories: list[str]) -> Outcome:
    changes = []
    snippets = []
    for edit in outcome.edits:
        if isinstance(edit, SetAttribute):
            changes.append(f"`{edit.resource.local_address}`: `{'.'.join(edit.path)} = {edit.value}`")
        else:
            changes.append(f"new `{edit.resource_type}.{edit.label}` (snippet below)")
            snippets.append((f"New resource for `{edit.directory}`", edit.hcl))
    where = ", ".join(f"`{d}` ({index.instances(d)} instances)" for d in directories)
    owner = outcome.target.module_path if outcome.target else None
    guide = migration_guide(
        outcome.rule_id, outcome.target.terraform_address if outcome.target else "-",
        title=f"{outcome.rule_id}: change a shared module through an input",
        why=f"the module directory {where} is shared, so a patch would change every instance at once.",
        steps=[
            "Intended change, per instance: " + "; ".join(changes) + ".",
            ("In the module, add one input variable per setting whose default keeps today's behaviour "
             "(for example `variable \"nimbus_deletion_protection\" { default = false }`) and use it "
             "in place of the literal."),
            f"Set the compliant value only on the module call that owns the finding's resource (`{owner}`).",
            ("Run `terraform plan -out=tfplan`, `terraform show -json tfplan > plan.json`, and "
             "`nimbus verify-plan`; expect only `update`/`create` actions."),
        ],
        snippets=snippets,
    )
    return replace(outcome, impact=Impact.MIGRATION, edits=(), guide=guide, reason_code="SHARED_MODULE",
                   message="The target is in a module used more than once; follow the migration guide.")


def _validate(outcome: Outcome, index: TerraformIndex) -> Outcome:
    if outcome.status != State.PROPOSED:
        return outcome
    if outcome.impact == Impact.MIGRATION:
        directory = outcome.target.source_file.rpartition("/")[0] if outcome.target else ""
        if index.instances(directory) != 1:
            return _fail(outcome, NimbusError(
                "SHARED_MODULE_MIGRATION",
                f"The target is declared in a module directory that {index.instances(directory)} module instances "
                "evaluate; a migration there would change every instance. Migrate this instance manually.",
            ))
        return outcome
    try:
        for edit in outcome.edits:
            if isinstance(edit, SetAttribute):
                if not in_place_allowed(edit.resource.resource_type, edit.path):
                    raise NimbusError("INTERNAL_ERROR", "A rule proposed an attribute outside the in-place allowlist.", 3)
            else:
                _check_new(edit, index)
        directories = sorted({e.resource.directory if isinstance(e, SetAttribute) else e.directory
                              for e in outcome.edits} - {d for d in index.directory_instances if index.instances(d) == 1})
        if directories:
            return _shared_module(outcome, index, directories)
        changes = _apply(index, [outcome])
    except NimbusError as error:
        return _fail(outcome, error)
    if all(old == new for old, new in changes.values()):
        message = "Terraform already declares the compliant value; apply it or check drift."
        if any(isinstance(e, SetAttribute) and resolved_noop(AttributeEdit(e.resource, e.path, e.value))
               for e in outcome.edits):
            message = f"{message} {RESOLVED_SENTENCE}"
        return replace(outcome, status=State.NO_CHANGE, reason_code="CONFIG_ALREADY_COMPLIANT", impact=None,
                       edits=(), notes=(), remote_overwrite=False, message=message)
    return outcome


def _merge(outcomes: list[Outcome], index: TerraformIndex) -> tuple[list[Outcome], dict[str, tuple[str, str]]]:
    """Refuse every outcome in a value conflict; patch the rest together."""
    drop_in = [o for o in outcomes if o.status == State.PROPOSED and o.impact != Impact.MIGRATION]
    values: dict[object, set[str]] = {}
    for outcome in drop_in:
        for edit in outcome.edits:
            key, value = ((edit.resource.address, edit.path), edit.value) if isinstance(edit, SetAttribute) \
                else (edit.address, edit.hcl)
            values.setdefault(key, set()).add(value)
    conflict = NimbusError("CONFLICTING_EDITS", "Another remediation sets a different value for the same attribute.")
    clashing = {id(o) for o in drop_in for e in o.edits
                if len(values[(e.resource.address, e.path) if isinstance(e, SetAttribute) else e.address]) > 1}
    outcomes = [_fail(o, conflict) if id(o) in clashing else o for o in outcomes]
    survivors = [o for o in outcomes if o.status == State.PROPOSED and o.impact != Impact.MIGRATION]
    try:
        return outcomes, _apply(index, survivors)
    except NimbusError as error:
        failed = {id(o) for o in survivors}
        return [_fail(o, error) if id(o) in failed else o for o in outcomes], {}


def _expected(outcome: Outcome) -> list[PlannedAction]:
    actions: dict[str, list[str]] = {}
    for edit in outcome.edits:
        if isinstance(edit, SetAttribute):
            actions.setdefault(edit.resource.address, ["update"])
        else:
            actions[edit.address] = ["create"]
    return [PlannedAction(address=a, actions=v) for a, v in sorted(actions.items())]


def _uniform(results: list[Result], fallback: str) -> str:
    codes = {r.reason_code for r in results}
    return codes.pop() if len(codes) == 1 else fallback


def _guide_name(guides: Mapping[str, str], name: str, markdown: str) -> str:
    """`name`, else `name-2`, `name-3`, … : the first that is free or already holds the same guide."""
    candidate, counter = name, 1
    while guides.get(candidate, markdown) != markdown:
        counter += 1
        candidate = f"{name}-{counter}"
    return candidate


def _report(findings: list[NormalizedFinding], eligible: list[NormalizedFinding], outcomes: list[Outcome],
            changes: dict[str, tuple[str, str]], sources: Mapping[str, str]) -> RemediationReport:
    order = {id(f): n for n, f in enumerate(eligible)}
    files: dict[str, str] = {}
    guides: dict[str, str] = {}
    rows: list[tuple[int, Result, int]] = []
    if changes:
        files[PATCH_FILENAME] = render_patch(changes)
        files.update({p: new for p, (old, new) in changes.items() if not old})
    for outcome in outcomes:
        remediation, artifacts = None, []
        if outcome.status == State.PROPOSED:
            assert outcome.impact is not None
            remediation = Remediation(
                impact=outcome.impact, redeploy_required=outcome.impact == Impact.MIGRATION,
                disruption=outcome.disruption, remote_overwrite=outcome.remote_overwrite,
                notes=list(outcome.notes), expected_plan=_expected(outcome),
            )
            if outcome.guide is not None:
                name = _guide_name(guides, outcome.guide.name, outcome.guide.markdown)
                guides[name] = outcome.guide.markdown
                artifacts = [f"{MIGRATIONS_DIR}/{name}.md"]
            else:
                artifacts = [PATCH_FILENAME] + sorted({_path(e.directory, e.filename) for e in outcome.edits
                                                       if isinstance(e, NewResource)})
        for finding in outcome.findings:
            rows.append((order[id(finding)], Result(
                finding=FindingRef.of(finding), rule_id=None if outcome.rule_id == _POLICY else outcome.rule_id,
                status=outcome.status,
                reason_code=outcome.reason_code, message=outcome.message, target=outcome.target,
                remediation=remediation, artifacts=artifacts,
            ), outcome.exit_code))
    rows.sort(key=lambda row: row[0])
    results = [row[1] for row in rows]
    files.update({f"{MIGRATIONS_DIR}/{n}.md": md for n, md in guides.items()})
    proposed = [r for r in results if r.status == State.PROPOSED]
    refusals = [r for r in results if r.status == State.REFUSED]
    summary = Summary(
        findings_total=len(findings), eligible=len(eligible),
        proposed=sum(r.remediation is not None and r.remediation.impact != Impact.MIGRATION for r in proposed),
        migration=sum(r.remediation is not None and r.remediation.impact == Impact.MIGRATION for r in proposed),
        no_change=sum(r.status == State.NO_CHANGE for r in results), refused=len(refusals),
        skipped_unsupported=sum(actionable(f) for f in findings) - len(eligible),
    )
    if proposed:
        status = State.PROPOSED
        reason = _uniform(proposed, "REMEDIATIONS_PROPOSED") if not refusals else "PARTIALLY_REFUSED"
        message = "Generated reviewable Terraform proposals; no cloud change was applied."
        if refusals:
            message = "Generated proposals for some findings; others were refused (see results)."
    elif refusals:
        status, reason = State.REFUSED, _uniform(refusals, "MULTIPLE_REFUSALS")
        message = refusals[0].message if reason != "MULTIPLE_REFUSALS" else "Every eligible finding was refused."
    else:
        status, reason = State.NO_CHANGE, _uniform(results, "NO_CHANGE_REQUIRED")
        message = "No change is required for the eligible findings."
    artifacts = ([PATCH_FILENAME] if PATCH_FILENAME in files else []) + sorted(
        p for p in files if p != PATCH_FILENAME)
    if proposed:
        artifacts.append(SUMMARY_FILENAME)
    exit_code = max((row[2] for row in rows if row[2] == 3), default=2 if refusals else 0)
    report = RemediationReport(
        status=status, reason_code=reason, message=message, summary=summary, results=results,
        artifacts=artifacts, exit_code=exit_code,
        validation=Validation() if changes else Validation(details=NO_PROPOSAL),
    )
    if proposed:
        files[SUMMARY_FILENAME] = render_summary(report)
    report.bundle = Bundle(files=files, new_files={p: new for p, (old, new) in changes.items() if not old},
                           changes=dict(changes), sources=dict(sources))
    return report


def _limit(outcome: Outcome, ceiling: Disruption) -> Outcome:
    """Defer a drop-in change above the caller's disruption ceiling; guides are never patches."""
    if (outcome.status != State.PROPOSED or outcome.impact == Impact.MIGRATION
            or DISRUPTION_RANK[outcome.disruption] <= DISRUPTION_RANK[ceiling]):
        return outcome
    return _fail(outcome, NimbusError(
        "DISRUPTION_ABOVE_LIMIT",
        f"Disruption {outcome.disruption.value} exceeds the requested maximum {ceiling.value}; "
        "a patch for it is in the next tier."))


@dataclass(frozen=True)
class Prepared:
    """Parsed inputs shared by several analyses of one run (the tier runs reuse them)."""
    findings: list[NormalizedFinding]
    eligible: list[NormalizedFinding]
    index: TerraformIndex | None  # None when nothing is eligible: Terraform is then never read
    state: StateIndex | None


def load_inputs(findings: FindingsInput, workspace: str | Path | None) -> list[NormalizedFinding]:
    """OCSF bytes, a path (file or directory, any supported format), several paths, or parsed findings.

    Bytes are always parsed as OCSF JSON. An empty sequence is refused like `load_findings_any([])`.
    """
    if isinstance(findings, bytes):
        return parse_findings(findings)
    if isinstance(findings, (str, Path)):
        return load_findings_any([findings], workspace=workspace)
    paths = [item for item in findings if isinstance(item, (str, Path))]
    if len(paths) == len(findings):
        return load_findings_any(paths, workspace=workspace)
    parsed = [item for item in findings if isinstance(item, NormalizedFinding)]
    if len(parsed) != len(findings):
        raise TypeError("findings must be all paths or all parsed findings")
    return parsed


def prepare(
    findings: FindingsInput,
    root: str | Path,
    *,
    state: str | Path | bytes | None = None,
    workspace: str | Path | None = None,
    policy: Policy | None = None,
    overlay: Mapping[str, str] | None = None,
) -> Prepared:
    """Parse findings, Terraform and state once; raises `NimbusError` for refusals.

    `overlay` replaces or adds root-relative `.tf` files (the delivery self-check indexes patched text).
    """
    normalized = load_inputs(findings, workspace)
    eligible = [f for f in normalized if actionable(f) and f.check_id in SUPPORTED_CHECKS]
    if not eligible:
        return Prepared(normalized, eligible, None, None)
    index = index_root(root, workspace=workspace, var_files=policy.var_files if policy else (),
                       overlay=overlay)
    state_index: StateIndex | None = None
    if isinstance(state, bytes):
        state_index = parse_state(state)
    elif state is not None:
        state_index = load_state(state, workspace=workspace)
    return Prepared(normalized, eligible, index, state_index)


_POLICY = "POLICY"


def _excluded(finding: NormalizedFinding, policy: Policy) -> bool:
    severity = (finding.severity or "").lower()
    if policy.min_severity is not None and severity in SEVERITIES \
            and SEVERITIES.index(severity) < SEVERITIES.index(policy.min_severity):
        return True
    if policy.include_checks and finding.check_id not in policy.include_checks:
        return True
    if finding.check_id in policy.exclude_checks:
        return True
    if policy.regions and finding.region not in policy.regions:
        return True
    return bool(policy.accounts) and finding.account_id not in policy.accounts


def _apply_policy(eligible: list[NormalizedFinding], policy: Policy,
                  ) -> tuple[list[Outcome], list[NormalizedFinding], list[str]]:
    """Exceptions and filters become visible NO_CHANGE results; the rest go to the rules.

    Only an exception's validated `reason` is echoed; its `resource` never is.
    """
    today = policy.today if policy.today is not None else datetime.now(UTC).date()
    outcomes: list[Outcome] = []
    remaining: list[NormalizedFinding] = []
    caveats: list[str] = []
    for finding in eligible:
        names = ("*", finding.resource_name, finding.resource_uid)
        matching = [e for e in policy.exemptions if e.check == finding.check_id and e.resource in names]
        active = [e for e in matching if e.expires >= today]
        for expired in (e for e in matching if e.expires < today):
            caveats.append(f"Exception for {expired.check} expired on {expired.expires}; the finding was processed.")
        if active:
            chosen = min(active, key=lambda e: (e.expires, e.reason))
            outcomes.append(Outcome((finding,), _POLICY, State.NO_CHANGE, "ACCEPTED_BY_EXCEPTION",
                                    f"Accepted until {chosen.expires}: {chosen.reason}"))
        elif _excluded(finding, policy):
            outcomes.append(Outcome((finding,), _POLICY, State.NO_CHANGE, "EXCLUDED_BY_FILTER", EXCLUDED_MESSAGE))
        else:
            remaining.append(finding)
    return outcomes, remaining, sorted(set(caveats))


def analyze(
    findings: FindingsInput,
    root: str | Path,
    *,
    state: str | Path | bytes | None = None,
    workspace: str | Path | None = None,
    max_disruption: Disruption = Disruption.CLIENT_IMPACT,
    policy: Policy | None = None,
    prepared: Prepared | None = None,
) -> RemediationReport:
    """Build an in-memory report and bundle, without persisting any artifacts.

    Drop-in changes above `max_disruption` are refused as `DISRUPTION_ABOVE_LIMIT`
    so the patch, the report and the expected plan always describe the same set.
    `prepared` reuses the parsed inputs of an earlier `prepare` call.
    """
    summary = None
    policy = policy if policy is not None else Policy()
    try:
        prep = prepared if prepared is not None else prepare(findings, root, state=state, workspace=workspace,
                                                             policy=policy)
        normalized, eligible = prep.findings, prep.eligible
        summary = Summary(findings_total=len(normalized), eligible=len(eligible),
                          skipped_unsupported=sum(actionable(f) for f in normalized) - len(eligible))
        if prep.index is None:
            return RemediationReport(
                status=State.NO_CHANGE, reason_code="NO_ELIGIBLE_FINDINGS",
                message="No supported, non-suppressed FAIL finding; no proposal generated.",
                summary=summary, validation=Validation(details=NO_PROPOSAL),
            )
        index = prep.index
        outcomes, remaining, caveats = _apply_policy(eligible, policy)
        ctx = RuleContext(index, prep.state, policy.params())
        for rule in RULES:
            group = [f for f in remaining if f.check_id in rule.check_ids]
            bad = [f for f in group if f.resource_count != 1]
            outcomes += [Outcome((f,), rule.rule_id, State.REFUSED, "INVALID_OCSF_PROFILE",
                                 "An eligible finding must name exactly one resource.", exit_code=2) for f in bad]
            if len(bad) < len(group):
                outcomes += rule.plan([f for f in group if f.resource_count == 1], ctx)
        covered = sorted(id(f) for o in outcomes for f in o.findings)
        if covered != sorted(id(f) for f in eligible):
            raise RuntimeError("Rules must cover every eligible finding exactly once.")
        outcomes, changes = _merge([_limit(_validate(o, index), max_disruption) for o in outcomes], index)
        report = _report(normalized, eligible, outcomes, changes, index.sources)
        report.caveats += caveats
        return report
    except NimbusError as error:
        return refused(error, summary)
    except Exception:
        # Never expose parser tracebacks or raw source values to CLI/UI consumers.
        return internal_error()


def format_gate(report: RemediationReport) -> RemediationReport:
    """Run the optional `terraform fmt -check` once over all generated files; a syntax failure replaces the report."""
    if report.bundle is None or not report.bundle.new_files:
        return report
    report.validation = check_format(report.bundle.new_files)
    if report.validation.syntax != "FAIL":
        return report
    failed = refused(NimbusError(
        "VALIDATION_FAILED", "Generated HCL failed the optional formatting check; no proposal emitted."),
        report.summary)
    failed.validation = report.validation
    return failed


def run_analysis(
    findings: FindingsInput, root: str | Path, output: str | Path,
    *, state: str | Path | bytes | None = None, workspace: str | Path | None = None, format_check: bool = False,
    policy: Policy | None = None,
) -> RemediationReport:
    """Analyze, optionally check generated formatting, and safely persist results."""
    try:
        validate_output(root, output, workspace=workspace)
        report = analyze(findings, root, state=state, workspace=workspace, policy=policy)
        if format_check:
            report = format_gate(report)
        write_artifacts(report, root, output, workspace=workspace)
        return report
    except NimbusError as error:
        return refused(error)
    except Exception:
        return internal_error()
