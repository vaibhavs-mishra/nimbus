# SPDX-License-Identifier: Apache-2.0
"""Check a user-produced `terraform show -json <planfile>` against a Nimbus report.

Nimbus never runs Terraform. This module only reads the plan JSON the user
generated and confirms the drop-in invariant: no `delete`/`forget` anywhere,
every expected Nimbus address present with exactly the expected action.
Only `address`, `previous_address`, `mode`, `type`, `action_reason` and
`change.actions`/`change.replace_paths`/`change.importing` are read; planned
values (`before`/`after`), which can hold secrets, are never inspected or echoed.
"""
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from nimbus.errors import NimbusError
from nimbus.json_fields import bounded_string
from nimbus.models import SCHEMA_VERSION
from nimbus.safe_io import parse_json, read_bytes

MAX_PLAN_BYTES = 50 * 1024 * 1024
MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_RESOURCE_CHANGES = 100_000
KNOWN_ACTIONS = frozenset({"no-op", "create", "read", "update", "delete", "forget"})
DESTRUCTIVE = frozenset({"delete", "forget"})
DROP_IN_ACTIONS = (["create"], ["update"])
_PLAN_FORMAT = re.compile(r"1\.[0-9]{1,4}\Z", re.ASCII)
_MAX_TEXT = 2048

Verdict = Literal["PASS", "WARN", "FAIL"]


class PlanCheck(BaseModel):
    address: str
    actions: list[str]
    expected: list[str] | None = None  # None when Nimbus did not touch the address
    verdict: Verdict
    note: str
    previous_address: str | None = None
    replace_paths: list[list[str | int]] = Field(default_factory=list)
    action_reason: str | None = None
    importing: bool = False


class PlanVerdict(BaseModel):
    status: Literal["PASS", "WARN", "FAIL", "REFUSED"]
    reason_code: str
    message: str
    checks: list[PlanCheck] = Field(default_factory=list)
    exit_code: int = Field(default=0, exclude=True)

    def json_text(self) -> str:
        return self.model_dump_json(indent=2) + "\n"


def _refused(error: NimbusError) -> PlanVerdict:
    return PlanVerdict(status="REFUSED", reason_code=error.code, message=error.message,
                       exit_code=3 if error.exit_code == 3 else 2)


def _load(source: str | Path | bytes, limit: int, workspace: str | Path | None, what: str) -> object:
    if isinstance(source, bytes):
        if len(source) > limit:
            raise NimbusError("INPUT_TOO_LARGE", f"The {what} exceeds the {limit // (1024 * 1024)} MiB limit.")
        return parse_json(source)
    return parse_json(read_bytes(source, limit, workspace))


def _text(value: object, code: str, what: str) -> str:
    text = bounded_string(value, _MAX_TEXT)
    if text is None:
        raise NimbusError(code, f"{what} must be a short single-line string without control characters.")
    return text


def _expected(report: object) -> dict[str, list[str]]:
    """Address -> expected actions of every PROPOSED drop-in (non-MIGRATION) result."""
    code = "INVALID_REPORT"
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise NimbusError(code, f"The report must be a Nimbus report.json with schema_version {SCHEMA_VERSION}.")
    results = report.get("results")
    if not isinstance(results, list):
        raise NimbusError(code, "The report has no results list.")
    expected: dict[str, list[str]] = {}
    for result in results:
        if not isinstance(result, dict):
            raise NimbusError(code, "Every report result must be an object.")
        remediation = result.get("remediation")
        if result.get("status") != "PROPOSED" or remediation is None:
            continue
        if not isinstance(remediation, dict) or not isinstance(remediation.get("expected_plan"), list):
            raise NimbusError(code, "A proposed result lacks remediation.expected_plan.")
        if remediation.get("impact") == "MIGRATION":
            continue
        for planned in remediation["expected_plan"]:
            if not isinstance(planned, dict):
                raise NimbusError(code, "expected_plan entries must be objects.")
            address = _text(planned.get("address"), code, "An expected address")
            actions = planned.get("actions")
            if actions not in DROP_IN_ACTIONS:
                raise NimbusError(code, "Expected actions must be [\"create\"] or [\"update\"].")
            if expected.setdefault(address, actions) != actions:
                raise NimbusError(code, f"The report expects different actions for {address}.")
    return expected


def _plan_changes(plan: object) -> list[object]:
    code = "UNSUPPORTED_PLAN_FORMAT"
    if not isinstance(plan, dict):
        raise NimbusError(code, "The plan must be one JSON object from `terraform show -json <planfile>`.")
    if "@message" in plan or "@level" in plan:
        raise NimbusError(code, "This is `terraform plan -json` streaming output; "
                                  "use `terraform show -json <planfile>` instead.")
    version = plan.get("format_version")
    if not isinstance(version, str) or not _PLAN_FORMAT.fullmatch(version):
        raise NimbusError(code, "Only plan JSON with format_version 1.x is supported.")
    if "resource_changes" not in plan and "planned_values" not in plan:
        raise NimbusError(code, "The JSON is not a plan (no resource_changes/planned_values); "
                                  "use `terraform show -json <planfile>`.")
    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list) or len(changes) > MAX_RESOURCE_CHANGES:
        raise NimbusError("INVALID_PLAN", "resource_changes must be a bounded list.")
    return changes


def _replace_paths(value: object) -> list[list[str | int]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
            isinstance(path, list) and all(isinstance(step, (str, int)) and not isinstance(step, bool)
                                           and (not isinstance(step, str) or len(step) <= _MAX_TEXT)
                                           for step in path)
            for path in value):
        raise NimbusError("INVALID_PLAN", "change.replace_paths must be a list of attribute paths.")
    return value


def _check(change: object, expected: dict[str, list[str]]) -> PlanCheck | None:
    """The verdict for one resource change; None for no-op/read changes Nimbus ignores."""
    code = "INVALID_PLAN"
    if not isinstance(change, dict) or not isinstance(change.get("change"), dict):
        raise NimbusError(code, "Every resource_changes entry needs a change object.")
    address = _text(change.get("address"), code, "resource_changes[].address")
    previous = change.get("previous_address")
    previous = None if previous is None else _text(previous, code, "previous_address")
    body = change["change"]
    actions = body.get("actions")
    if not isinstance(actions, list) or not actions or not all(isinstance(a, str) and len(a) <= 32 for a in actions):
        raise NimbusError(code, f"{address} has no valid change.actions list.")
    reason = change.get("action_reason")
    reason = None if reason is None else _text(reason, code, "action_reason")
    importing = body.get("importing") is not None
    deposed = change.get("deposed") is not None
    want = expected.get(address)
    fields = {"address": address, "actions": actions, "expected": want, "previous_address": previous,
              "action_reason": reason, "importing": importing}
    unknown = sorted(set(actions) - KNOWN_ACTIONS)
    if unknown or DESTRUCTIVE & set(actions):
        note = (f"unrecognized action {unknown[0]!r}; treated as unsafe" if unknown else
                "plan replaces this resource" if "create" in actions else
                "plan removes this resource from state" if "forget" in actions else
                "plan destroys this resource")
        return PlanCheck(verdict="FAIL", note=note, replace_paths=_replace_paths(body.get("replace_paths")),
                         **fields)
    if want is not None and not deposed:
        if actions == want:
            return PlanCheck(verdict="PASS", note="matches the Nimbus proposal", **fields)
        if want == ["create"] and importing and actions in (["update"], ["no-op"]):
            # The migration guides adopt an existing object with an `import` block instead of creating it.
            note = "imported, then updated in place" if actions == ["update"] else "imported unchanged"
            return PlanCheck(verdict="PASS", note=note, **fields)
        return PlanCheck(verdict="FAIL", note=f"Nimbus expected {want}", **fields)
    if actions not in (["no-op"], ["read"]):
        return PlanCheck(verdict="WARN", note="change not made by Nimbus (drift or unrelated edit)", **fields)
    if importing or previous is not None:
        note = "import not made by Nimbus" if importing else "address move not made by Nimbus"
        return PlanCheck(verdict="WARN", note=note, **fields)
    return None


def _verdict(expected: dict[str, list[str]], changes: list[object]) -> PlanVerdict:
    checks = [check for check in (_check(change, expected) for change in changes) if check is not None]
    planned = {c.address for c in checks}
    for address, want in expected.items():
        if address not in planned:
            checks.append(PlanCheck(address=address, actions=[], expected=want, verdict="FAIL",
                                    note="expected Nimbus change is missing from the plan"))
    checks.sort(key=lambda c: (c.address, c.actions))
    failed = [c for c in checks if c.verdict == "FAIL"]
    if any(DESTRUCTIVE & set(c.actions) or set(c.actions) - KNOWN_ACTIONS for c in failed):
        return PlanVerdict(status="FAIL", reason_code="DESTRUCTIVE_ACTION", checks=checks, exit_code=2,
                           message="The plan deletes, replaces or forgets a resource (or uses an unrecognized "
                                   "action); it is not drop-in.")
    if any(not c.actions for c in failed):
        return PlanVerdict(status="FAIL", reason_code="EXPECTED_CHANGE_MISSING", checks=checks, exit_code=2,
                           message="An address Nimbus changes is absent from the plan; was the patch applied?")
    if failed:
        return PlanVerdict(status="FAIL", reason_code="UNEXPECTED_ACTION", checks=checks, exit_code=2,
                           message="An address Nimbus changes shows a different action than proposed.")
    if any(c.verdict == "WARN" for c in checks):
        return PlanVerdict(status="WARN", reason_code="UNRELATED_CHANGES", checks=checks,
                           message="Nimbus changes are drop-in; the plan also changes addresses Nimbus did not touch.")
    return PlanVerdict(status="PASS", reason_code="DROP_IN_CONFIRMED", checks=checks,
                       message="The plan only creates or updates exactly what Nimbus proposed.")


def verify_plan(report: str | Path | bytes, plan: str | Path | bytes, *,
                workspace: str | Path | None = None) -> PlanVerdict:
    """Never raises: refusals and internal errors become REFUSED verdicts."""
    try:
        expected = _expected(_load(report, MAX_REPORT_BYTES, workspace, "report"))
        changes = _plan_changes(_load(plan, MAX_PLAN_BYTES, workspace, "plan"))
        return _verdict(expected, changes)
    except NimbusError as error:
        return _refused(error)
    except Exception:
        # Never echo parser internals or plan contents.
        return _refused(NimbusError("INTERNAL_ERROR", "An internal error prevented plan verification.", 3))
