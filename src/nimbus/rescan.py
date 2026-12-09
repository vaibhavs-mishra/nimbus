# SPDX-License-Identifier: Apache-2.0
"""`nimbus confirm`: compare a Nimbus report with a Prowler rescan the user produced.

This only compares two files. It never scans, calls AWS or runs Terraform, and it
is **not** a cloud verification: a `RESCAN_PASS` says that the rescan file you
supplied reports PASS for the same finding uid, nothing more. Findings are matched
by exact `finding_uid` only (Prowler keeps it stable per check, account, region and
resource); there is no fuzzy matching and an ambiguous uid is never guessed.
"""
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from nimbus.errors import NimbusError
from nimbus.inputs import load_findings_any
from nimbus.json_fields import bounded_string
from nimbus.models import SCHEMA_VERSION
from nimbus.ocsf_adapter import parse_findings
from nimbus.plan_verify import MAX_REPORT_BYTES
from nimbus.safe_io import parse_json, read_bytes

_MAX_TEXT = 2048
SCOPE = "Compares two files you produced (this report and your rescan); it is not a cloud verification."

Verdict = Literal["RESCAN_PASS", "RESCAN_FAIL", "NOT_IN_RESCAN", "RESCAN_OTHER", "MIGRATION_GUIDE", "NOT_EVALUATED"]
POLICY_CODES = ("ACCEPTED_BY_EXCEPTION", "EXCLUDED_BY_FILTER")


class ConfirmItem(BaseModel):
    check_id: str
    resource_name: str
    finding_uid: str | None = None
    rule_id: str | None = None
    report_status: Literal["PROPOSED", "NO_CHANGE"]
    disruption: str | None = None
    verdict: Verdict
    note: str


class ConfirmVerdict(BaseModel):
    status: Literal["PASS", "WARN", "FAIL", "REFUSED"]
    reason_code: str
    message: str
    scope: str = SCOPE
    items: list[ConfirmItem] = Field(default_factory=list)
    exit_code: int = Field(default=0, exclude=True)

    def json_text(self) -> str:
        return self.model_dump_json(indent=2) + "\n"


def _refused(error: NimbusError) -> ConfirmVerdict:
    return ConfirmVerdict(status="REFUSED", reason_code=error.code, message=error.message,
                          exit_code=3 if error.exit_code == 3 else 2)


def _text(value: object, what: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    text = bounded_string(value, _MAX_TEXT)
    if text is None:
        raise NimbusError("INVALID_REPORT", f"{what} must be a short single-line string without control characters.")
    return text


def _load_report(source: str | Path | bytes, workspace: str | Path | None) -> list[dict[str, Any]]:
    if isinstance(source, bytes):
        if len(source) > MAX_REPORT_BYTES:
            raise NimbusError("INPUT_TOO_LARGE", "The report exceeds the 50 MiB limit.")
        data = parse_json(source)
    else:
        data = parse_json(read_bytes(source, MAX_REPORT_BYTES, workspace))
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise NimbusError("INVALID_REPORT",
                            f"The report must be a Nimbus report.json with schema_version {SCHEMA_VERSION}.")
    results = data.get("results")
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise NimbusError("INVALID_REPORT", "The report has no valid results list.")
    return results


def _item(result: dict[str, Any], rescan: dict[str, list[str]]) -> ConfirmItem | None:
    """One report result -> its comparison; None for results that were not proposals (refusals)."""
    status = result.get("status")
    finding = result.get("finding")
    if not isinstance(finding, dict) or status not in ("PROPOSED", "NO_CHANGE", "REFUSED"):
        raise NimbusError("INVALID_REPORT", "Every result needs a finding object and a known status.")
    if status == "REFUSED":
        return None
    remediation = result.get("remediation")
    if remediation is not None and not isinstance(remediation, dict):
        raise NimbusError("INVALID_REPORT", "remediation must be an object or null.")
    uid = _text(finding.get("finding_uid"), "finding_uid", optional=True)
    common = {
        "check_id": _text(finding.get("check_id"), "check_id"), "resource_name": _text(finding.get("resource_name"), "resource_name"),
        "finding_uid": uid, "rule_id": _text(result.get("rule_id"), "rule_id", optional=True), "report_status": status,
        "disruption": _text(remediation.get("disruption"), "disruption", optional=True) if remediation else None,
    }
    if status == "NO_CHANGE" and result.get("reason_code") in POLICY_CODES:
        return ConfirmItem(**common, verdict="NOT_EVALUATED",
                           note="excluded by your nimbus.toml policy; not compared with the rescan")
    if remediation is not None and remediation.get("impact") == "MIGRATION":
        return ConfirmItem(**common, verdict="MIGRATION_GUIDE",
                           note="no drop-in patch exists; follow the migration guide, then rescan (not evaluated here)")
    seen = rescan.get(uid, []) if uid is not None else []
    if uid is None:
        return ConfirmItem(**common, verdict="NOT_IN_RESCAN", note="the report has no finding_uid to match on")
    if not seen:
        return ConfirmItem(**common, verdict="NOT_IN_RESCAN",
                           note="no rescan event has this finding_uid (check not run, region not scanned, "
                                "or the resource is gone)")
    if len(seen) > 1:
        return ConfirmItem(**common, verdict="RESCAN_OTHER",
                           note=f"{len(seen)} rescan events share this finding_uid; not guessing which applies")
    outcome = seen[0]
    if outcome == "PASS":
        return ConfirmItem(**common, verdict="RESCAN_PASS", note="the rescan reports PASS for this finding")
    if outcome == "FAIL":
        if common["disruption"] == "MAINTENANCE_WINDOW":
            note = "the rescan still reports FAIL; the change may be pending until the maintenance window"
        elif status == "NO_CHANGE":
            note = ("the Terraform source already looked compliant, yet the rescan reports FAIL: "
                    "apply your Terraform, or the live resource drifted")
        else:
            note = "the rescan still reports FAIL; was the patch applied to the live account?"
        return ConfirmItem(**common, verdict="RESCAN_FAIL", note=note)
    return ConfirmItem(**common, verdict="RESCAN_OTHER", note=f"the rescan reports {outcome}, not PASS or FAIL")


def _rescan_index(source: str | Path | bytes, workspace: str | Path | None) -> dict[str, list[str]]:
    """Bytes stay OCSF-only; a path may be a file or directory in any format `inputs` supports."""
    events = parse_findings(source) if isinstance(source, bytes) else load_findings_any([source], workspace=workspace)
    index: dict[str, list[str]] = {}
    for event in events:
        if event.finding_uid is None:
            continue
        outcome = event.check_result
        if outcome == "FAIL" and event.workflow_status == "Suppressed":
            outcome = "SUPPRESSED"
        index.setdefault(event.finding_uid, []).append(outcome)
    return index


def confirm(report: str | Path | bytes, rescan: str | Path | bytes, *,
            workspace: str | Path | None = None) -> ConfirmVerdict:
    """Never raises: refusals and internal errors become REFUSED verdicts."""
    try:
        results = _load_report(report, workspace)
        index = _rescan_index(rescan, workspace)
        items = [item for item in (_item(r, index) for r in results) if item is not None]
        evaluated = [i for i in items if i.verdict not in ("MIGRATION_GUIDE", "NOT_EVALUATED")]
        if any(i.verdict == "RESCAN_FAIL" for i in evaluated):
            return ConfirmVerdict(
                status="FAIL", reason_code="RESCAN_STILL_FAILING", items=items, exit_code=2,
                message="At least one finding still reports FAIL in the rescan.")
        if any(i.verdict in ("NOT_IN_RESCAN", "RESCAN_OTHER") for i in evaluated):
            return ConfirmVerdict(
                status="WARN", reason_code="RESCAN_INCOMPLETE", items=items,
                message="No finding still fails, but some could not be matched to a PASS in the rescan.")
        if not evaluated:
            return ConfirmVerdict(
                status="WARN", reason_code="NOTHING_TO_CONFIRM", items=items,
                message="The report has no drop-in result to compare with a rescan.")
        return ConfirmVerdict(
            status="PASS", reason_code="RESCAN_CONFIRMED", items=items,
            message="Every proposed finding reports PASS in the rescan you provided.")
    except NimbusError as error:
        return _refused(error)
    except Exception:
        return _refused(NimbusError("INTERNAL_ERROR", "An internal error prevented the rescan comparison.", 3))
