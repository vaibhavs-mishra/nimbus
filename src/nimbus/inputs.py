# SPDX-License-Identifier: Apache-2.0
"""Findings inputs beyond one OCSF file: directories, Prowler CSV and AWS Security Finding Format (ASFF).

Every format is untrusted. Files are read through `safe_io` (workspace boundary, no symlinks, no hard links,
bounded size) and normalized to the same `NormalizedFinding` the OCSF adapter produces, so the engine never
knows which format a finding came from. Nothing here executes, evaluates or logs the content it reads.

Formats (see `docs/data-contract.md`):

* **OCSF** — Prowler `*.ocsf.json` (the existing adapter, `ocsf_adapter.parse_findings`).
* **CSV** — Prowler 5.51.0 findings CSV (`;` delimiter). Prowler escapes a cell that starts with `= + - @` by
  prefixing `'`; exactly that one prefix is removed.
* **ASFF** — a top-level JSON array. ASFF carries no resource *name*, so `resource_name` is the resource id
  (usually an ARN): literal-name matching cannot match it and such findings need `--state` ARN matching.
"""
import csv
import io
import os
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from nimbus.errors import NimbusError
from nimbus.json_fields import object_field, optional_string, required_string
from nimbus.models import NormalizedFinding
from nimbus.ocsf_adapter import (
    MAX_FINDINGS,
    MAX_JSON_BYTES,
    PROFILE,
    RESULTS,
    findings_from_document,
    parse_findings,
)
from nimbus.safe_io import (
    decode_text,
    directory_fd,
    has_control,
    parse_json,
    read_bytes,
    safe_path,
)

MAX_FILES = 1000
MAX_DIRECTORY_ENTRIES = 10_000
CSV_FIELD_LIMIT = 1 << 20

# Directory members by suffix, in order of preference when one scan was written in several formats.
_SUFFIXES = ((".ocsf.json", "OCSF"), (".csv", "CSV"), (".asff.json", "ASFF"))
_PREFERENCE = {name: rank for rank, (_, name) in enumerate(_SUFFIXES)}

CSV_REQUIRED = ("CHECK_ID", "STATUS", "MUTED", "RESOURCE_UID", "RESOURCE_NAME", "REGION", "ACCOUNT_UID",
                "SEVERITY", "FINDING_UID", "CHECK_TITLE")
_FORMULA_PREFIXES = "=+-@"
_ASFF_RESULTS = {"PASSED": "PASS", "FAILED": "FAIL"}


def _invalid(message: str) -> NimbusError:
    return NimbusError(PROFILE, message)


def _too_large(message: str) -> NimbusError:
    return NimbusError("INPUT_TOO_LARGE", message)


def _format_of(name: str) -> str | None:
    for suffix, label in _SUFFIXES:
        if name.endswith(suffix):
            return label
    return None


# --- CSV -------------------------------------------------------------------------------------------------------

def _cell(row: dict[Any, Any], column: str) -> str:
    """One cell with Prowler's single formula-escape quote removed; a short row is a malformed file."""
    value = row.get(column)
    if not isinstance(value, str):
        raise _invalid("The CSV has a row with fewer cells than the header.")
    if len(value) > 1 and value[0] == "'" and value[1] in _FORMULA_PREFIXES:
        value = value[1:]
    return value


def _required(row: dict[Any, Any], column: str) -> str:
    return required_string(_cell(row, column), PROFILE,
                           "Required CSV cells must be nonempty and contain no control characters.")


def _optional(row: dict[Any, Any], column: str) -> str | None:
    """An empty or control-character optional cell is absent."""
    value = _cell(row, column)
    return value if value.strip() and not has_control(value) else None


def _csv_event(row: dict[Any, Any]) -> NormalizedFinding:
    if None in row:
        raise _invalid("The CSV has a row with more cells than the header.")
    if None in row.values():
        raise _invalid("The CSV has a row with fewer cells than the header.")
    result = _cell(row, "STATUS")
    if result not in RESULTS:
        raise NimbusError("MISSING_RESULT", "STATUS must be exactly PASS, FAIL or MANUAL.")
    muted = _cell(row, "MUTED").lower()
    if muted not in ("true", "false"):
        raise _invalid("MUTED must be True or False.")
    return NormalizedFinding(
        check_id=_required(row, "CHECK_ID"),
        check_result=result,
        workflow_status="Suppressed" if muted == "true" else None,
        resource_name=_required(row, "RESOURCE_NAME"),
        resource_uid=_optional(row, "RESOURCE_UID"),
        severity=_optional(row, "SEVERITY"),
        finding_uid=_optional(row, "FINDING_UID"),
        region=_optional(row, "REGION"),
        account_id=_optional(row, "ACCOUNT_UID"),
        resource_count=1,
    )


def parse_csv_findings(raw: bytes) -> list[NormalizedFinding]:
    """Prowler findings CSV (`;` delimiter); one malformed row refuses the whole input."""
    if len(raw) > MAX_JSON_BYTES:
        raise _too_large("CSV exceeds the 25 MiB limit.")
    text = decode_text(raw, PROFILE)
    if text.startswith("\ufeff"):
        text = text[1:]
    events: list[NormalizedFinding] = []
    previous_limit = csv.field_size_limit(CSV_FIELD_LIMIT)
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=";")
        header = reader.fieldnames
        if not header or len(set(header)) != len(header) or any(c not in header for c in CSV_REQUIRED):
            raise _invalid("The input is not a Prowler findings CSV (missing or duplicate header columns).")
        for row in reader:
            if len(events) >= MAX_FINDINGS:
                raise _too_large(f"More than {MAX_FINDINGS} findings in one input.")
            events.append(_csv_event(row))
    except csv.Error:
        raise _invalid("The input is not a well-formed Prowler findings CSV.") from None
    finally:
        csv.field_size_limit(previous_limit)
    if not events:
        raise _invalid("The findings CSV must not be empty.")
    return events


# --- ASFF ------------------------------------------------------------------------------------------------------

def _object(value: object) -> dict[str, Any]:
    return object_field(value, PROFILE, "Expected a JSON object in the ASFF profile.")


def _asff_optional(value: object) -> str | None:
    return optional_string(value, PROFILE, "Optional ASFF fields must be strings when present.")


def _asff_event(value: object) -> NormalizedFinding:
    item = _object(value)
    check_id = required_string(item.get("GeneratorId"), PROFILE).removeprefix("prowler-")
    if not check_id.strip():
        raise _invalid("A check identifier is required.")
    status = _object(item.get("Compliance", {})).get("Status")
    suppressed = _object(item.get("Workflow", {})).get("Status") == "SUPPRESSED"
    if status == "WARNING":  # Prowler writes muted findings as WARNING: the result is lost, never eligible
        result, suppressed = "MANUAL", True
    elif isinstance(status, str) and status in _ASFF_RESULTS:
        result = _ASFF_RESULTS[status]
    else:
        raise NimbusError("MISSING_RESULT", "Compliance.Status must be exactly PASSED, FAILED or WARNING.")
    resources = item.get("Resources")
    if not isinstance(resources, list) or not resources:
        raise _invalid("A nonempty Resources list is required.")
    ids = [required_string(_object(resource).get("Id"), PROFILE) for resource in resources]
    label = _asff_optional(_object(item.get("Severity", {})).get("Label"))
    return NormalizedFinding(
        check_id=check_id,
        check_result=result,
        workflow_status="Suppressed" if suppressed else None,
        resource_name=ids[0],
        resource_uid=ids[0],
        severity=label.lower() if label is not None else None,
        finding_uid=_asff_optional(item.get("Id")),
        region=_asff_optional(resources[0].get("Region")),
        account_id=_asff_optional(item.get("AwsAccountId")),
        resource_count=len(resources),
    )


def _asff_events(data: object) -> list[NormalizedFinding]:
    if not isinstance(data, list):
        raise _invalid("An ASFF input must be a top-level JSON array.")
    if not data:
        raise _invalid("The findings array must not be empty.")
    if len(data) > MAX_FINDINGS:
        raise _too_large(f"More than {MAX_FINDINGS} findings in one input.")
    return [_asff_event(event) for event in data]


def parse_asff_findings(raw: bytes) -> list[NormalizedFinding]:
    """Prowler ASFF (top-level JSON array); one malformed event refuses the whole input."""
    if len(raw) > MAX_JSON_BYTES:
        raise _too_large("JSON exceeds the 25 MiB limit.")
    return _asff_events(parse_json(raw))


# --- dispatch --------------------------------------------------------------------------------------------------

def _looks_like_asff(data: object) -> bool:
    first = data[0] if isinstance(data, list) and data else None
    return isinstance(first, dict) and "SchemaVersion" in first and "GeneratorId" in first and "class_uid" not in first


def _parse_unnamed(raw: bytes) -> list[NormalizedFinding]:
    """A file without a recognised suffix: sniff CSV or ASFF, otherwise it is the OCSF adapter's input.

    A JSON document is parsed once and handed to the matching profile.
    """
    head = raw.lstrip(b" \t\r\n")[:1]
    if head not in (b"[", b"{"):
        first_line = raw.split(b"\n", 1)[0]
        if b"CHECK_ID" in first_line and b";" in first_line:
            return parse_csv_findings(raw)
    if len(raw) > MAX_JSON_BYTES:
        raise _too_large("JSON exceeds the 25 MiB limit.")
    data = parse_json(raw)
    return _asff_events(data) if _looks_like_asff(data) else findings_from_document(data)


def _parse(name: str, raw: bytes) -> list[NormalizedFinding]:
    fmt = _format_of(name)
    if fmt == "OCSF":
        return parse_findings(raw)
    if fmt == "CSV":
        return parse_csv_findings(raw)
    if fmt == "ASFF":
        return parse_asff_findings(raw)
    return _parse_unnamed(raw)


def _directory_members(directory: Path) -> list[str]:
    """Names of the files to read: one per scan group by preference OCSF > CSV > ASFF, ordered by group name."""
    try:
        with directory_fd(directory) as fd, os.scandir(fd) as entries:
            found: list[tuple[str, int, str]] = []
            for count, entry in enumerate(entries):
                if count >= MAX_DIRECTORY_ENTRIES:
                    raise _too_large("The findings directory has too many entries.")
                fmt = _format_of(entry.name)
                if fmt is None:
                    continue
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    raise NimbusError("UNSAFE_PATH", "Findings directories may contain only regular files.")
                suffix = next(s for s, label in _SUFFIXES if label == fmt)
                found.append((entry.name[: -len(suffix)], _PREFERENCE[fmt], entry.name))
    except OSError:
        raise NimbusError("UNSAFE_PATH", "Cannot safely read the selected findings directory.") from None
    best: dict[str, tuple[int, str]] = {}
    for group, rank, name in found:
        if group not in best or rank < best[group][0]:
            best[group] = (rank, name)
    if not best:
        raise _invalid("No Prowler findings files (.ocsf.json, .csv, .asff.json) in the directory.")
    if len(best) > MAX_FILES:
        raise _too_large(f"More than {MAX_FILES} findings files in one directory.")
    return [best[group][1] for group in sorted(best)]


def _is_directory(candidate: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(candidate).st_mode)
    except OSError:
        return False  # the read below reports the problem with the usual refusal


def _deduplicated(batches: list[list[NormalizedFinding]]) -> list[NormalizedFinding]:
    """Keep an event with a `finding_uid` only from the last file that has it; one file is never touched."""
    last: dict[str, int] = {}
    for position, batch in enumerate(batches):
        for event in batch:
            if event.finding_uid is not None:
                last[event.finding_uid] = position
    return [event for position, batch in enumerate(batches) for event in batch
            if event.finding_uid is None or last[event.finding_uid] == position]


def load_findings_any(paths: Sequence[str | Path], *, workspace: str | Path | None = None) -> list[NormalizedFinding]:
    """Findings from files and directories in OCSF, CSV or ASFF form, de-duplicated by `finding_uid`.

    Files are processed in the given order (a directory contributes its files ordered by scan name) and the
    event from the later file wins. A file reached twice (the same path given again, or a file also listed
    through its directory) is read once, at its first position. One OCSF file behaves exactly like
    `ocsf_adapter.parse_findings` on its bytes.
    """
    if isinstance(paths, (str, Path)):
        paths = [paths]
    if not paths:
        raise _invalid("No findings input was given.")
    batches: list[list[NormalizedFinding]] = []
    seen: set[Path] = set()
    total = 0
    for given in paths:
        candidate = safe_path(given, workspace)
        if _is_directory(candidate):
            sources = [(name, candidate / name) for name in _directory_members(candidate)]
        else:
            sources = [(candidate.name, candidate)]
        for name, location in sources:
            if location in seen:
                continue
            seen.add(location)
            batch = _parse(name, read_bytes(location, MAX_JSON_BYTES, workspace))
            total += len(batch)
            if total > MAX_FINDINGS:
                raise _too_large(f"More than {MAX_FINDINGS} findings in the inputs.")
            batches.append(batch)
            if len(batches) > MAX_FILES:
                raise _too_large(f"More than {MAX_FILES} findings files in one run.")
    return batches[0] if len(batches) == 1 else _deduplicated(batches)
