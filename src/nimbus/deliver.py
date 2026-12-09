# SPDX-License-Identifier: Apache-2.0
"""`nimbus fix`: from findings to a patch, the PR text and next steps, in one run.

Pure orchestration over `engine.analyze`. It never runs git, GitHub, Terraform or
AWS: the "recipes" it renders are text for the user to run. Before anything is
written, every emitted patch is re-applied to the original sources by a small
strict applier (no subprocess) and the full patch is re-analyzed to prove that
it converges to `NO_CHANGE`.
"""
import os
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from nimbus.config import Policy
from nimbus.engine import (
    analyze,
    format_gate,
    internal_error,
    load_inputs,
    prepare,
    refused,
)
from nimbus.errors import NimbusError
from nimbus.models import (
    Disruption,
    Impact,
    NormalizedFinding,
    RemediationReport,
    Result,
    State,
)
from nimbus.render import (
    HTML_FILENAME,
    MIGRATIONS_DIR,
    NEXT_STEPS_FILENAME,
    PATCH_FILENAME,
    PR_FILENAME,
    REPORT_FILENAME,
    SUMMARY_FILENAME,
    TIERS_DIR,
    render_summary,
    validate_output,
    write_artifacts,
)
from nimbus.report_html import render_html
from nimbus.safe_io import read_bytes, safe_path, scrub
from nimbus.state_reader import MAX_STATE_BYTES

_LINES = re.compile(r"[^\n]*\n|[^\n]+\Z")
_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@\n\Z")
_NO_NEWLINE = "\\ No newline at end of file\n"
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}\Z", re.ASCII)

# (tier name, disruption ceiling), smallest first; `nimbus.patch` is the chosen one.
TIERS = (("safe", Disruption.NONE), ("maintenance", Disruption.MAINTENANCE_WINDOW),
         ("all", Disruption.CLIENT_IMPACT))
CEILINGS = {"none": Disruption.NONE, "maintenance": Disruption.MAINTENANCE_WINDOW,
            "client": Disruption.CLIENT_IMPACT}
_MEANING = {
    Disruption.NONE: "no runtime effect expected",
    Disruption.MAINTENANCE_WINDOW: "a change or brief downtime that is normally deferred to a maintenance window",
    Disruption.CLIENT_IMPACT: "clients or users may notice (denied requests, key access, IMDSv1 breakage, resets)",
}
DEFAULT_BRANCH = "nimbus/fixes"
DEFAULT_BASE = "main"


class PatchError(ValueError):
    """The patch does not apply cleanly to the given sources."""


def apply_patch(sources: Mapping[str, str], patch: str) -> dict[str, str]:
    """Apply Nimbus's own unified diff to in-memory sources; context must match exactly.

    Returns the new text of every touched file. Lines split on LF only; a patch
    that needs fuzz, offsets, renames, deletions or CRLF handling is rejected.
    """
    lines = _LINES.findall(patch)
    result: dict[str, str] = {}
    pos = 0
    while pos < len(lines):
        if pos + 1 >= len(lines) or not lines[pos].startswith("--- ") or not lines[pos + 1].startswith("+++ "):
            raise PatchError("malformed file header")
        old_name, new_name = lines[pos][4:-1], lines[pos + 1][4:-1]
        pos += 2
        created = old_name == "/dev/null"
        if not new_name.startswith("b/") or (not created and old_name != "a/" + new_name[2:]):
            raise PatchError("unexpected file names")
        path = new_name[2:]
        if path in result or (path in sources) == created:
            raise PatchError("file is repeated, missing, or already exists")
        text = [] if created else _LINES.findall(sources[path])
        rebuilt: list[str] = []
        cursor = hunks = 0
        while pos < len(lines) and lines[pos].startswith("@@ "):
            match = _HUNK.fullmatch(lines[pos])
            if match is None:
                raise PatchError("malformed hunk header")
            pos += 1
            old_start = int(match[1])
            old_len = 1 if match[2] is None else int(match[2])
            new_len = 1 if match[4] is None else int(match[4])
            index = old_start - 1 if old_len else old_start
            if index < cursor:
                raise PatchError("hunks overlap or are out of order")
            removed: list[str] = []
            added: list[str] = []
            while len(removed) < old_len or len(added) < new_len:
                if pos >= len(lines) or not lines[pos].endswith("\n"):
                    raise PatchError("truncated hunk")
                tag, body = lines[pos][0], lines[pos][1:]
                pos += 1
                if tag not in " -+":
                    raise PatchError("unexpected line in hunk")
                trimmed = body
                if pos < len(lines) and lines[pos] == _NO_NEWLINE:
                    pos += 1
                    trimmed = body[:-1]
                if tag != "+":
                    removed.append(trimmed)
                if tag != "-":
                    added.append(trimmed)
                if len(removed) > old_len or len(added) > new_len:
                    raise PatchError("hunk longer than its header")
            if text[index:index + old_len] != removed:
                raise PatchError("context does not match the source")
            rebuilt += text[cursor:index] + added
            cursor = index + old_len
            hunks += 1
        if hunks == 0:
            raise PatchError("file without hunks")
        result[path] = "".join(rebuilt + text[cursor:])
    return result


def valid_ref(value: str) -> bool:
    """A conservative git ref name: no `..`, no leading `-`, no component that git would reject."""
    if _REF.fullmatch(value) is None or ".." in value or "//" in value or value.endswith(("/", ".")):
        return False
    return all(part and not part.startswith(".") and not part.endswith(".lock") for part in value.split("/"))


@dataclass(frozen=True)
class TierPatch:
    name: str
    disruption: Disruption
    path: str  # output-relative
    fixes: int


@dataclass(frozen=True)
class Delivery:
    terraform: str  # workspace-relative
    output: str  # workspace-relative
    branch: str
    base: str
    ceiling: str
    tiers: tuple[TierPatch, ...]
    changed: tuple[str, ...]  # Terraform-root-relative files the chosen patch touches
    drop_in: int
    migrations: int
    has_patch: bool


def _drop_in(report: RemediationReport) -> list[Result]:
    return [r for r in report.results if r.status == State.PROPOSED and r.remediation is not None
            and r.remediation.impact != Impact.MIGRATION]


def _keys(report: RemediationReport) -> set[str]:
    return {r.finding.model_dump_json() for r in _drop_in(report)}


def _check_patch(report: RemediationReport) -> None:
    """The emitted patch must reproduce the engine's file contents exactly when re-applied."""
    bundle = report.bundle
    assert bundle is not None
    patch = bundle.files.get(PATCH_FILENAME)
    if not bundle.changes:
        if patch is not None:
            raise PatchError("patch without changes")
        return
    if patch is None:
        raise PatchError("changes without patch")
    applied = apply_patch({p: old for p, (old, _) in bundle.changes.items() if old}, patch)
    if applied != {p: new for p, (_, new) in bundle.changes.items()}:
        raise PatchError("re-applied patch differs from the engine's result")


def _converges(report: RemediationReport, findings: list[NormalizedFinding], state: bytes | None,
               root: Path, workspace: Path | None, policy: Policy) -> bool:
    """Re-analyze the fully patched tree: every drop-in finding must now be `NO_CHANGE`."""
    bundle = report.bundle
    assert bundle is not None
    overlay = {path: new for path, (_, new) in bundle.changes.items()}
    for path in overlay:
        if ".." in Path(path).parts or Path(path).is_absolute():
            raise PatchError("unsafe source path")
    again = analyze(findings, root, state=state, workspace=workspace, policy=policy,
                    prepared=prepare(findings, root, state=state, workspace=workspace, policy=policy,
                                     overlay=overlay))
    done = {r.finding.model_dump_json() for r in again.results if r.status == State.NO_CHANGE}
    return _keys(report) <= done


def _q(path: str) -> str:
    return shlex.quote(path)


def _here(path: str) -> str:
    """A workspace-relative path as a shell word that does not depend on the caller's later cwd."""
    return f'"$PWD"/{_q(path)}'


def _apply_lines(delivery: Delivery, patch: str) -> list[str]:
    tf = _q(delivery.terraform)
    return [f"git -C {tf} apply --check {_here(patch)}", f"git -C {tf} apply {_here(patch)}"]


def _plan_lines(delivery: Delivery) -> list[str]:
    tf, out = _q(delivery.terraform), delivery.output
    plan = _here(f"{out}/tfplan")
    return [
        f"terraform -chdir={tf} plan -out={plan}",
        f"terraform -chdir={tf} show -json {plan} > {_q(out + '/plan.json')}",
        f"nimbus verify-plan --report {_q(out + '/' + REPORT_FILENAME)} --plan {_q(out + '/plan.json')}",
    ]


def _fixes(n: int) -> str:
    return f"{n} drop-in Terraform fix" + ("" if n == 1 else "es")


def _title(delivery: Delivery) -> str:
    extra = f" (+{delivery.migrations} migration guide{'' if delivery.migrations == 1 else 's'})" if delivery.migrations else ""
    return f"Nimbus: {_fixes(delivery.drop_in)}{extra}"


def recipe_a(delivery: Delivery) -> list[str]:
    init = f"# once, if the root is not initialized yet: terraform -chdir={_q(delivery.terraform)} init"
    return [init] + _apply_lines(delivery, f"{delivery.output}/{PATCH_FILENAME}") + _plan_lines(delivery)


def recipe_b(delivery: Delivery) -> list[str]:
    tf = _q(delivery.terraform)
    files = " ".join(_q(f) for f in delivery.changed)
    return ([f"git -C {tf} switch -c {shlex.quote(delivery.branch)}"] + recipe_a(delivery)
            + [f"git -C {tf} add -- {files}", f"git -C {tf} commit -m {shlex.quote(_title(delivery))}"])


def recipe_c(delivery: Delivery) -> list[str]:
    tf = _q(delivery.terraform)
    body = f'"$OLDPWD"/{_q(delivery.output + "/" + PR_FILENAME)}'
    return recipe_b(delivery) + [
        f"git -C {tf} push -u origin {shlex.quote(delivery.branch)}",
        f"(cd {tf} && gh pr create --base {shlex.quote(delivery.base)} --title {shlex.quote(_title(delivery))} "
        f"--body-file {body})",
    ]


def _block(lines: list[str]) -> list[str]:
    return ["```sh", *lines, "```", ""]


def render_next_steps(report: RemediationReport, delivery: Delivery) -> str:
    out = delivery.output
    lines = [
        "# Nimbus next steps", "",
        "Nimbus generated these files offline. It does not run git, GitHub, Terraform or AWS commands;",
        "every command below is for you to run, from the directory where you ran `nimbus fix`.",
        "**Nothing has been applied to AWS.**", "",
        "## Generated files", "",
    ]
    if delivery.has_patch:
        lines.append(f"- `{out}/{PATCH_FILENAME}`: the patch for `--max-disruption {delivery.ceiling}`.")
    lines += [f"- `{out}/{PR_FILENAME}`: a pull request description (`gh pr create --body-file`).",
              f"- `{out}/{SUMMARY_FILENAME}` and `{out}/{REPORT_FILENAME}`: the table and the full report.", ""]
    migrations = [a for a in report.artifacts if a.startswith(MIGRATIONS_DIR + "/")]
    if migrations:
        lines += ["Migration guides (no drop-in patch exists for these; follow them by hand):", ""]
        lines += [f"- `{out}/{m}`" for m in migrations] + [""]
    if delivery.tiers:
        lines += ["## Pick one patch", "",
                  "Each tier patch applies to your original sources on its own (tiers are cumulative: apply **one**).", "",
                  "| Patch | Fixes | Includes disruption up to |", "|---|---|---|"]
        lines += [f"| `{out}/{t.path}` | {t.fixes} | {t.disruption.value} |" for t in delivery.tiers]
        lines += ["", "Start with the first one if you want zero-risk changes first. After you apply it and rescan,",
                  "run `nimbus fix` on the rescan to get the remaining fixes.",
                  f"The recipes below use `{out}/{PATCH_FILENAME}` (`--max-disruption {delivery.ceiling}`); "
                  "substitute the tier patch you picked, or rerun with another `--max-disruption`.", ""]
    if delivery.has_patch:
        lines += ["## Recipe A: apply the patch and check the plan", "",
                  "Works in or outside a git repository. `tfplan` and `plan.json` can contain secrets: do not commit",
                  f"them. They are written to `{out}`, whose `.gitignore` makes git ignore everything in it.", ""]
        lines += _block(recipe_a(delivery))
        lines += ["## Recipe B: the same on a local branch, committed", ""]
        lines += _block(recipe_b(delivery))
        lines += ["## Recipe C: branch, commit, push and open a pull request", "",
                  "Needs `git` access to `origin` and an authenticated `gh`; the base branch is a flag of `nimbus fix`.", ""]
        lines += _block(recipe_c(delivery))
    lines += ["## After you apply: confirm with a rescan", "",
              "Apply with your usual Terraform workflow, run the same Prowler scan again (OCSF JSON, CSV, ASFF or",
              "the Prowler output directory), then point `RESCAN_JSON` at it:", ""]
    lines += _block(["RESCAN_JSON=path/to/rescan.json",
                     f'nimbus confirm --report {_q(out + "/" + REPORT_FILENAME)} --rescan "$RESCAN_JSON"'])
    lines += ["`confirm` compares two files you produced. It is not a cloud verification.", ""]
    return "\n".join(lines)


def render_pr(report: RemediationReport, delivery: Delivery) -> str:
    counts: dict[Disruption, int] = {}
    for result in _drop_in(report):
        assert result.remediation is not None
        counts[result.remediation.disruption] = counts.get(result.remediation.disruption, 0) + 1
    first = {t.disruption: t.path for t in reversed(delivery.tiers)}
    lines = [
        f"# {_title(delivery)}", "",
        "Terraform fixes for Prowler findings, generated offline by Nimbus.",
        "**Nothing has been applied to AWS**; this is a proposal for human review.", "",
        "## Risk and rollout", "", "| Disruption | Fixes | First in patch | Expected effect |", "|---|---|---|---|",
    ]
    for disruption in Disruption:
        if disruption in counts:
            patch = first.get(disruption, PATCH_FILENAME)
            lines.append(f"| {disruption.value} | {counts[disruption]} | `{patch}` | {_MEANING[disruption]} |")
    if not counts:
        lines.append("| - | 0 | - | no Terraform change; see the migration guides |")
    report_path, plan_path = _q(f"{delivery.output}/{REPORT_FILENAME}"), _q(f"{delivery.output}/plan.json")
    lines += ["", "## Test plan", "",
              "- [ ] `git apply --check` the patch, then apply it",
              "- [ ] `terraform plan`: only `create` of new resources or in-place `update`",
              f"- [ ] `nimbus verify-plan --report {report_path} --plan {plan_path}` is PASS",
              "- [ ] apply with your normal workflow, then rescan with Prowler",
              f"- [ ] `nimbus confirm --report {report_path} --rescan path/to/rescan.json`", ""]
    body = render_summary(report).splitlines()[2:]
    lines += ["## Details", ""] + [f"#{line}" if line.startswith("## ") else line for line in body]
    return "\n".join(lines).rstrip("\n") + "\n"


def _tier_patches(reports: dict[str, RemediationReport]) -> list[tuple[str, Disruption, str]]:
    """Tier files worth writing: only when at least two distinct non-empty patches exist."""
    out: list[tuple[str, Disruption, str]] = []
    previous = ""
    for name, ceiling in TIERS:
        bundle = reports[name].bundle
        patch = bundle.files.get(PATCH_FILENAME, "") if bundle is not None else ""
        if patch and patch != previous:
            out.append((name, ceiling, patch))
        previous = patch or previous
    return out if len(out) >= 2 else []


def default_output(boundary: Path) -> Path:
    """A fresh workspace-relative `.nimbus-<UTC timestamp>`; `-2`, `-3`, … when two runs share the same second."""
    stamp = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    name, counter = f".nimbus-{stamp}", 1
    while os.path.lexists(boundary / name):
        counter += 1
        name = f".nimbus-{stamp}-{counter}"
    return Path(name)


def _relative(path: Path, workspace: Path) -> str:
    return path.relative_to(workspace).as_posix()


def _add_html(report: RemediationReport, report_path: str) -> None:
    """Embed the report and every text artifact in one self-contained `report.html`."""
    bundle = report.bundle
    assert bundle is not None
    report.artifacts.append(HTML_FILENAME)
    bundle.files[HTML_FILENAME] = render_html(report.json_text().encode("utf-8"), dict(bundle.files),
                                              report_path=report_path)


def _plain_delivery(root: Path, destination: Path, workspace: Path | None, boundary: Path, *, branch: str,
                    base: str, ceiling: str) -> Delivery:
    """Where a run without a patch or PR text wrote its files (so the output directory is always reported)."""
    return Delivery(terraform=_relative(safe_path(root, workspace), boundary),
                    output=_relative(destination, boundary), branch=branch, base=base, ceiling=ceiling, tiers=(),
                    changed=(), drop_in=0, migrations=0, has_patch=False)


def _fix(
    findings: Path | Sequence[Path], root: Path, output: Path | None, *, state: Path | None,
    workspace: Path | None, ceiling: str, branch: str, base: str, format_check: bool, policy: Policy, html: bool,
) -> tuple[RemediationReport, Delivery | None]:
    boundary = Path(os.path.realpath(workspace if workspace is not None else Path.cwd()))
    if output is None:
        output = default_output(boundary)
        if safe_path(output, workspace).is_relative_to(safe_path(root, workspace)):
            raise NimbusError(
                "UNSAFE_PATH", "The default output directory would be inside the Terraform root; run nimbus from "
                "a parent directory of the Terraform root.")
    destination = validate_output(root, output, workspace=workspace)
    plain = _plain_delivery(root, destination, workspace, boundary, branch=branch, base=base, ceiling=ceiling)
    normalized = load_inputs(findings, workspace)
    state_bytes = read_bytes(state, MAX_STATE_BYTES, workspace) if state is not None else None
    prepared = prepare(normalized, root, state=state_bytes, workspace=workspace, policy=policy)
    reports = {name: analyze(normalized, root, state=state_bytes, workspace=workspace, max_disruption=limit,
                             policy=policy, prepared=prepared)
               for name, limit in TIERS}
    if format_check:
        reports = {name: format_gate(tier) for name, tier in reports.items()}
    full = reports["all"]
    report = reports[next(name for name, limit in TIERS if limit == CEILINGS[ceiling])]
    if full.bundle is None or report.bundle is None:
        final = full if full.bundle is None else report
        write_artifacts(final, root, destination, workspace=workspace)
        return final, plain
    try:
        if not _keys(reports["safe"]) <= _keys(reports["maintenance"]) <= _keys(full):
            raise PatchError("a lower tier proposes a fix the full run does not")
        for tier in reports.values():
            if tier.bundle is None:
                raise PatchError("missing tier bundle")
            _check_patch(tier)
        if full.bundle.changes and not _converges(full, normalized, state_bytes, root, workspace, policy):
            raise PatchError("the patched sources do not converge to NO_CHANGE")
    except PatchError:
        failed = internal_error()
        failed.message = "Self-check failed: the generated patch did not reproduce or converge; no patch was written."
        write_artifacts(failed, root, destination, workspace=workspace)
        return failed, plain
    proposed = [r for r in report.results if r.status == State.PROPOSED]
    if not proposed:
        if html:
            _add_html(report, f"{_relative(destination, boundary)}/report.json")
        write_artifacts(report, root, destination, workspace=workspace)
        return report, plain
    bundle = report.bundle
    tiers = _tier_patches(reports)
    tier_rows = tuple(TierPatch(name, limit, f"{TIERS_DIR}/{name}.patch", len(_keys(reports[name])))
                      for name, limit, _ in tiers)
    for name, _, patch in tiers:
        bundle.files[f"{TIERS_DIR}/{name}.patch"] = patch
    delivery = Delivery(
        terraform=_relative(safe_path(root, workspace), boundary), output=_relative(destination, boundary),
        branch=branch, base=base, ceiling=ceiling, tiers=tier_rows,
        changed=tuple(sorted(bundle.changes)), drop_in=len(_drop_in(report)),
        migrations=sum(1 for r in proposed if r.remediation and r.remediation.impact == Impact.MIGRATION),
        has_patch=PATCH_FILENAME in bundle.files,
    )
    bundle.files[PR_FILENAME] = render_pr(report, delivery)
    bundle.files[NEXT_STEPS_FILENAME] = render_next_steps(report, delivery)
    report.artifacts += [t.path for t in tier_rows] + [PR_FILENAME, NEXT_STEPS_FILENAME]
    if html:
        _add_html(report, f"{_relative(destination, boundary)}/report.json")
    write_artifacts(report, root, destination, workspace=workspace)
    return report, delivery


def run_fix(
    findings: Path | Sequence[Path], root: Path, output: Path | None, *, state: Path | None = None,
    workspace: Path | None = None, ceiling: str = "client", branch: str = DEFAULT_BRANCH,
    base: str = DEFAULT_BASE, format_check: bool = False, policy: Policy | None = None, html: bool = False,
) -> tuple[RemediationReport, Delivery | None]:
    """Analyze, self-check, render the delivery files and persist them; never touches git or the cloud.

    The delivery is None only when nothing was written (the output directory was refused or the write failed).
    """
    try:
        return _fix(findings, root, output, state=state, workspace=workspace, ceiling=ceiling,
                    branch=branch, base=base, format_check=format_check,
                    policy=policy if policy is not None else Policy(), html=html)
    except NimbusError as error:
        return refused(error), None
    except Exception:
        return internal_error(), None


def run_analyze(
    findings: Path | Sequence[Path], root: Path, output: Path, *, state: Path | None = None,
    workspace: Path | None = None, format_check: bool = False, policy: Policy | None = None, html: bool = False,
) -> RemediationReport:
    """`nimbus analyze`: one analysis over every disruption tier, persisted; `html` adds report.html as `fix` does."""
    try:
        boundary = Path(os.path.realpath(workspace if workspace is not None else Path.cwd()))
        destination = validate_output(root, output, workspace=workspace)
        report = analyze(findings, root, state=state, workspace=workspace, policy=policy)
        if format_check:
            report = format_gate(report)
        if html and report.bundle is not None:
            _add_html(report, f"{_relative(destination, boundary)}/report.json")
        write_artifacts(report, root, output, workspace=workspace)
        return report
    except NimbusError as error:
        return refused(error)
    except Exception:
        return internal_error()


def terminal_safe(text: str) -> str:
    """`text` with control and format characters (C0 except tab, DEL, C1, bidi, Cf) replaced by `?`, so untrusted
    text cannot drive or reorder a terminal."""
    return "\t".join(scrub(part) for part in text.split("\t"))


def console_text(report: RemediationReport, delivery: Delivery | None, *, quiet: bool) -> str:
    """Human summary for the terminal; only counts, stable codes, addresses and our own paths."""
    s = report.summary
    head = f"Nimbus fix: {report.status.value} ({report.reason_code})"
    counts = (f"  findings {s.findings_total} · eligible {s.eligible} · drop-in {s.proposed} · "
              f"migration {s.migration} · no change {s.no_change} · refused {s.refused} · "
              f"unsupported {s.skipped_unsupported}")
    lines = [head, counts]
    refusals: dict[str, int] = {}
    for result in report.results:
        if result.status == State.REFUSED:
            refusals[result.reason_code] = refusals.get(result.reason_code, 0) + 1
    if refusals:
        lines.append("  refused: " + ", ".join(f"{code} ×{n}" for code, n in sorted(refusals.items())))
    if delivery is None:
        return "\n".join(lines) + "\n"
    out = delivery.output
    lines.append(f"  output directory: {out}")
    if delivery.has_patch:
        lines.append(f"  patch (--max-disruption {delivery.ceiling}): {out}/{PATCH_FILENAME}")
    for tier in delivery.tiers:
        lines.append(f"  tier {tier.name}: {tier.fixes} fix{'' if tier.fixes == 1 else 'es'} -> {out}/{tier.path}")
    for artifact in report.artifacts:
        if artifact.startswith(MIGRATIONS_DIR + "/"):
            lines.append(f"  migration guide: {out}/{artifact}")
    if PR_FILENAME in report.artifacts:
        lines.append(f"  PR text: {out}/{PR_FILENAME} · all steps: {out}/{NEXT_STEPS_FILENAME}")
    if HTML_FILENAME in report.artifacts:
        lines.append(f"  HTML report: {out}/{HTML_FILENAME}")
    if not quiet and delivery.has_patch:
        lines += ["", "Next (nothing below was run; copy what you need):"] + [f"  {c}" for c in recipe_a(delivery)]
        lines.append(f"Branch, commit and PR recipes: {out}/{NEXT_STEPS_FILENAME}")
    return "\n".join(lines) + "\n"
