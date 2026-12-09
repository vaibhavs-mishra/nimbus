# SPDX-License-Identifier: Apache-2.0
"""Prowler-profile adapter for OCSF Detection Finding (class 2004) batches."""
from typing import Any

from nimbus.errors import NimbusError
from nimbus.json_fields import object_field, optional_string, required_string
from nimbus.models import NormalizedFinding
from nimbus.safe_io import parse_json

MAX_JSON_BYTES = 25 * 1024 * 1024
MAX_FINDINGS = 20_000
RESULTS = ("PASS", "FAIL", "MANUAL")
PROFILE = "INVALID_OCSF_PROFILE"


def _invalid(message: str) -> NimbusError:
    return NimbusError(PROFILE, message)


def _object(value: object) -> dict[str, Any]:
    return object_field(value, PROFILE, "Expected a JSON object in the Prowler adapter profile.")


def _optional(value: object) -> str | None:
    return optional_string(value, PROFILE, "Optional finding fields must be strings when present.")


def _normalize(value: object) -> NormalizedFinding:
    event = _object(value)
    if type(event.get("class_uid")) is not int or event["class_uid"] != 2004:
        raise NimbusError("UNSUPPORTED_CLASS", "Expected Detection Finding class_uid 2004.")
    metadata = _object(event.get("metadata"))
    info = _object(event.get("finding_info", {}))
    analytic = _object(info.get("analytic", {}))
    primary = required_string(metadata["event_code"], PROFILE) if "event_code" in metadata else None
    fallback = required_string(analytic["uid"], PROFILE) if "uid" in analytic else None
    if primary is not None and fallback is not None and primary != fallback:
        raise NimbusError("CHECK_ID_CONFLICT", "Check identifiers disagree.")
    check_id = primary if primary is not None else fallback
    if check_id is None:
        raise _invalid("A check identifier is required.")
    result = event.get("status_code")
    if not isinstance(result, str) or result not in RESULTS:
        raise NimbusError("MISSING_RESULT", "status_code must be exactly PASS, FAIL or MANUAL.")
    resources = event.get("resources")
    if not isinstance(resources, list) or not resources:
        raise _invalid("A nonempty resources list is required.")
    names = [required_string(_object(resource).get("name"), PROFILE) for resource in resources]
    resource = resources[0]
    cloud = _object(event.get("cloud", {}))
    account = _object(cloud.get("account", {}))
    cloud_region = _optional(cloud.get("region"))
    return NormalizedFinding(
        check_id=check_id,
        check_result=result,
        workflow_status=_optional(event.get("status")),
        resource_name=names[0],
        resource_uid=_optional(resource.get("uid")),
        severity=_optional(event.get("severity")),
        finding_uid=_optional(info.get("uid")),
        region=_optional(resource.get("region")) or cloud_region,
        account_id=_optional(account.get("uid")),
        resource_count=len(resources),
    )


def findings_from_document(data: object) -> list[NormalizedFinding]:
    """Validate every event of a parsed OCSF document; one malformed event refuses the whole input."""
    events = data if isinstance(data, list) else [data]
    if not events:
        raise _invalid("The findings array must not be empty.")
    if len(events) > MAX_FINDINGS:
        raise NimbusError("INPUT_TOO_LARGE", f"More than {MAX_FINDINGS} findings in one input.")
    return [_normalize(event) for event in events]


def parse_findings(raw: bytes) -> list[NormalizedFinding]:
    """Validate every event; one malformed event refuses the whole input."""
    if len(raw) > MAX_JSON_BYTES:
        raise NimbusError("INPUT_TOO_LARGE", "JSON exceeds the 25 MiB limit.")
    return findings_from_document(parse_json(raw))


def actionable(finding: NormalizedFinding) -> bool:
    """A FAIL result the user has not suppressed; `status` never replaces `status_code`."""
    return finding.check_result == "FAIL" and finding.workflow_status != "Suppressed"
