# SPDX-License-Identifier: Apache-2.0
import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from nimbus import __version__
from nimbus.config import Policy, load_policy, override
from nimbus.deliver import console_text, run_analyze, run_fix, terminal_safe, valid_ref
from nimbus.engine import refused
from nimbus.errors import NimbusError
from nimbus.hints import HINTS
from nimbus.models import RemediationReport, State
from nimbus.plan_verify import MAX_REPORT_BYTES
from nimbus.plan_verify import verify_plan as check_plan
from nimbus.render import html_target, write_new_file
from nimbus.report_html import read_run_files, render_html
from nimbus.rescan import confirm as compare_rescan
from nimbus.rules.registry import catalog, catalog_markdown
from nimbus.safe_io import parse_json, read_bytes
from nimbus.schemas import schema_text

app = typer.Typer(no_args_is_help=True, add_completion=False)

FINDINGS_HELP = "Prowler findings (OCSF JSON, CSV or ASFF) or a Prowler output directory; repeatable."
FORMAT_CHECK_HELP = ("Also run `terraform fmt -check` on the generated HCL in a temporary directory "
                     "(the only Terraform command Nimbus runs).")
JSON_NOOP_HELP = "Print JSON (the default; accepted for uniformity)."


class Ceiling(StrEnum):
    none = "none"
    maintenance = "maintenance"
    client = "client"


class Severity(StrEnum):
    informational = "informational"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"nimbus {__version__}")
        raise typer.Exit()


def _ref(value: str) -> str:
    if not valid_ref(value):
        raise typer.BadParameter("use 1-64 characters from A-Z a-z 0-9 . _ / -, starting with a letter or digit, "
                                 "with no `..`, `//`, `.lock` or leading-dot parts")
    return value


def _optional_ref(value: str | None) -> str | None:
    return value if value is None else _ref(value)


def _print_json(text: str) -> None:
    """Plain JSON on stdout, ASCII-escaped: no Rich markup, and no raw control, bidi or format character."""
    typer.echo(json.dumps(json.loads(text), indent=2, ensure_ascii=True))


def _error(code: str, message: str) -> None:
    """The one error format of every command: `CODE: message` on stderr."""
    typer.echo(f"{code}: {terminal_safe(message)}", err=True)


def _report_error(report: RemediationReport) -> None:
    """A whole-run refusal (no per-finding results) is also reported as an error line."""
    if report.status == State.REFUSED and not report.results:
        _error(report.reason_code, report.message)


@app.callback()
def main(
    version: Annotated[bool, typer.Option(
        "--version", callback=_version, is_eager=True, help="Print the version and exit.")] = False,
) -> None:
    """Nimbus: local Terraform proposals for human review; no cloud changes."""


def _policy(config: Path | None, *, max_disruption: str | None = None, branch: str | None = None,
            base: str | None = None, min_severity: Severity | None = None, include_checks: list[str] | None = None,
            exclude_checks: list[str] | None = None, regions: list[str] | None = None,
            accounts: list[str] | None = None, var_files: list[Path] | None = None) -> Policy:
    """`nimbus.toml` (or the one in the workspace), then command-line overrides."""
    policy = override(
        load_policy(config), max_disruption=max_disruption, branch=branch, base=base,
        min_severity=min_severity.value if min_severity else None,
        include_checks=include_checks, exclude_checks=exclude_checks, regions=regions, accounts=accounts,
        var_files=[p.as_posix() for p in var_files] if var_files else None)
    for ref in (policy.branch, policy.base):
        if not valid_ref(ref):
            raise NimbusError("INVALID_CONFIG", "branch and base must be plain git ref names.")
    return policy


def _one_or_many(findings: list[Path]) -> Path | list[Path]:
    return findings[0] if len(findings) == 1 else findings


@app.command()
def analyze(
    findings: Annotated[list[Path], typer.Option(help=FINDINGS_HELP)],
    terraform_dir: Annotated[Path, typer.Option(help="Root Terraform directory; read only.")],
    output_dir: Annotated[Path, typer.Option(
        help="Output directory within the current workspace: missing, empty or holding only Nimbus files.")],
    state: Annotated[Path | None, typer.Option(
        help="Optional `terraform show -json` state output; only addresses, ids and ARNs are read.")] = None,
    config: Annotated[Path | None, typer.Option(
        help="nimbus.toml; default `./nimbus.toml` when it exists. Its [defaults] (max_disruption, branch, base) "
             "are not used by analyze, which reports every disruption tier; they apply to `nimbus fix`.")] = None,
    min_severity: Annotated[Severity | None, typer.Option(help="Skip findings below this severity.")] = None,
    include_check: Annotated[list[str] | None, typer.Option(
        help="Only these Prowler check ids; repeatable.")] = None,
    exclude_check: Annotated[list[str] | None, typer.Option(
        help="Skip these Prowler check ids; repeatable.")] = None,
    region: Annotated[list[str] | None, typer.Option(help="Only findings in these regions; repeatable.")] = None,
    account: Annotated[list[str] | None, typer.Option(help="Only findings in these account ids; repeatable.")] = None,
    var_file: Annotated[list[Path] | None, typer.Option(
        help="Terraform .tfvars/.tfvars.json read (never changed) to resolve variables; repeatable.")] = None,
    format_check: Annotated[bool, typer.Option(help=FORMAT_CHECK_HELP)] = False,
    html: Annotated[bool, typer.Option(help="Also write one self-contained report.html.")] = False,
    json_output: Annotated[bool, typer.Option("--json", help=JSON_NOOP_HELP)] = False,
) -> None:
    """Generate a deterministic proposal, diff and report (JSON on stdout); never deploy."""
    try:
        policy = _policy(config, min_severity=min_severity, include_checks=include_check,
                         exclude_checks=exclude_check, regions=region, accounts=account, var_files=var_file)
        report = run_analyze(_one_or_many(findings), terraform_dir, output_dir, state=state,
                             format_check=format_check, policy=policy, html=html)
    except NimbusError as error:
        report = refused(error)
    _print_json(report.json_text())
    _report_error(report)
    raise typer.Exit(report.exit_code)


@app.command()
def fix(
    findings: Annotated[list[Path], typer.Option(help=FINDINGS_HELP)],
    terraform_dir: Annotated[Path, typer.Option(help="Root Terraform directory; read only.")],
    state: Annotated[Path | None, typer.Option(
        help="Optional `terraform show -json` state output; only addresses, ids and ARNs are read.")] = None,
    output_dir: Annotated[Path | None, typer.Option(
        help="Directory within the workspace (missing, empty or holding only Nimbus files); "
             "default a fresh `.nimbus-<UTC timestamp>`.")] = None,
    config: Annotated[Path | None, typer.Option(
        help="nimbus.toml; default `./nimbus.toml` when it exists.")] = None,
    max_disruption: Annotated[Ceiling | None, typer.Option(
        help="Highest disruption `nimbus.patch` may contain (default client); tier patches are written alongside.",
    )] = None,
    branch: Annotated[str | None, typer.Option(
        callback=_optional_ref, help="Branch name used in the printed git recipes.")] = None,
    base: Annotated[str | None, typer.Option(
        callback=_optional_ref, help="Base branch used in the printed `gh pr create` recipe.")] = None,
    min_severity: Annotated[Severity | None, typer.Option(help="Skip findings below this severity.")] = None,
    include_check: Annotated[list[str] | None, typer.Option(
        help="Only these Prowler check ids; repeatable.")] = None,
    exclude_check: Annotated[list[str] | None, typer.Option(
        help="Skip these Prowler check ids; repeatable.")] = None,
    region: Annotated[list[str] | None, typer.Option(help="Only findings in these regions; repeatable.")] = None,
    account: Annotated[list[str] | None, typer.Option(help="Only findings in these account ids; repeatable.")] = None,
    var_file: Annotated[list[Path] | None, typer.Option(
        help="Terraform .tfvars/.tfvars.json read (never changed) to resolve variables; repeatable.")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the JSON report instead of the summary.")] = False,
    quiet: Annotated[bool, typer.Option(help="Omit the printed commands.")] = False,
    format_check: Annotated[bool, typer.Option(help=FORMAT_CHECK_HELP)] = False,
    html: Annotated[bool, typer.Option(help="Also write one self-contained report.html.")] = False,
) -> None:
    """Finding to deliverable: patch, per-disruption tiers, PR text and next steps. Prints commands; runs none."""
    try:
        policy = _policy(
            config, max_disruption=max_disruption.value if max_disruption else None, branch=branch, base=base,
            min_severity=min_severity, include_checks=include_check, exclude_checks=exclude_check, regions=region,
            accounts=account, var_files=var_file)
        report, delivery = run_fix(_one_or_many(findings), terraform_dir, output_dir, state=state,
                                   ceiling=policy.max_disruption, branch=policy.branch, base=policy.base,
                                   format_check=format_check, policy=policy, html=html)
    except NimbusError as error:
        report, delivery = refused(error), None
    if json_output:
        _print_json(report.json_text())
    else:
        typer.echo(console_text(report, delivery, quiet=quiet), nl=False)
    _report_error(report)
    raise typer.Exit(report.exit_code)


@app.command("verify-plan")
def verify_plan(
    report: Annotated[Path, typer.Option(help="Nimbus report.json (schema 1.0.0).")],
    plan: Annotated[Path, typer.Option(help="Output of `terraform show -json <planfile>` that you produced.")],
    json_output: Annotated[bool, typer.Option("--json", help=JSON_NOOP_HELP)] = False,
) -> None:
    """Check your plan JSON for drop-in safety: no delete/replace/forget; exit 0 PASS/WARN, 2 FAIL/REFUSED."""
    verdict = check_plan(report, plan)
    _print_json(verdict.json_text())
    if verdict.status == "REFUSED":
        _error(verdict.reason_code, verdict.message)
    raise typer.Exit(verdict.exit_code)


@app.command("report")
def report_html(
    report: Annotated[Path, typer.Option(help="Nimbus report.json (schema 1.0.0); its artifacts are read from the same directory.")],
    output: Annotated[Path, typer.Option(
        help="New .html file within the workspace, outside any directory holding .tf files; never overwritten.")],
) -> None:
    """Write one self-contained, offline report.html (no network, strict CSP) for review or audit."""
    try:
        target = html_target(output)
        raw = read_bytes(report, MAX_REPORT_BYTES)
        parsed = parse_json(raw)
        if not isinstance(parsed, dict):
            raise NimbusError("INVALID_REPORT", "The report must be a JSON object.")
        files = read_run_files(report.parent, parsed, None)
        write_new_file(target, render_html(raw, files, report_path=report.as_posix()).encode("utf-8"))
    except NimbusError as error:
        _error(error.code, error.message)
        raise typer.Exit(error.exit_code) from None
    typer.echo(f"Wrote {target.relative_to(Path.cwd().absolute()).as_posix()}")


@app.command()
def confirm(
    report: Annotated[Path, typer.Option(help="Nimbus report.json (schema 1.0.0).")],
    rescan: Annotated[Path, typer.Option(
        help="Prowler findings (OCSF JSON, CSV or ASFF) or a Prowler output directory from a rescan that you ran "
             "after applying.")],
    json_output: Annotated[bool, typer.Option("--json", help=JSON_NOOP_HELP)] = False,
) -> None:
    """Compare your rescan with the report by exact finding uid; not a cloud verification. Exit 0 PASS/WARN, 2 FAIL/REFUSED."""
    verdict = compare_rescan(report, rescan)
    _print_json(verdict.json_text())
    if verdict.status == "REFUSED":
        _error(verdict.reason_code, verdict.message)
    raise typer.Exit(verdict.exit_code)


@app.command()
def rules(
    output_format: Annotated[str, typer.Option(
        "--format", help="`json` (default) or `markdown` (the README catalog table).")] = "json",
) -> None:
    """Print the rule catalog: id, title, Prowler checks, match basis, impact, disruption and parameter."""
    if output_format == "markdown":
        typer.echo(catalog_markdown())
        return
    if output_format != "json":
        raise typer.BadParameter("must be `json` or `markdown`", param_hint="--format")
    typer.echo(json.dumps(catalog(), indent=2, ensure_ascii=True))


@app.command()
def hints(
    json_output: Annotated[bool, typer.Option("--json", help="Print one JSON object {reason_code: advice}.")] = False,
) -> None:
    """Print what to do about each reason code (`CODE  advice` lines; `--json` for one JSON object)."""
    if json_output:
        typer.echo(json.dumps(HINTS, sort_keys=True, ensure_ascii=True))
        return
    width = max(len(code) for code in HINTS)
    typer.echo("\n".join(f"{code.ljust(width)}  {HINTS[code]}" for code in sorted(HINTS)))


@app.command()
def schema(
    name: Annotated[str, typer.Option(help="`report` (default), `plan-verdict` or `confirm`.")] = "report",
) -> None:
    """Print a JSON Schema of the report, the verify-plan verdict or the confirm verdict."""
    try:
        typer.echo(schema_text(name), nl=False)
    except ValueError:
        raise typer.BadParameter("must be `report`, `plan-verdict` or `confirm`", param_hint="--name") from None


if __name__ == "__main__":
    app()
