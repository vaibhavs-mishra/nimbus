# SPDX-License-Identifier: Apache-2.0
"""`nimbus.toml`: the user's policy (defaults, filters, parameters, exceptions).

The file is untrusted input: it is read with the bounded workspace reader, parsed
with the stdlib TOML parser (no evaluation), validated strictly, and never echoed
back in messages. Everything here is pure data; the engine applies it.
"""
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

from nimbus.errors import NimbusError
from nimbus.safe_io import has_control, read_bytes, safe_path

CONFIG_FILENAME = "nimbus.toml"
MAX_CONFIG_BYTES = 256 * 1024
SEVERITIES = ("informational", "low", "medium", "high", "critical")
DISRUPTIONS = ("none", "maintenance", "client")
RETENTION_DAYS = (365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653)
KMS_ARN = re.compile(r"arn:aws(?:-[a-z]+)*:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)/[A-Za-z0-9/_+=,.@-]+\Z", re.ASCII)
_CHECK = re.compile(r"[a-z0-9_]{1,200}\Z", re.ASCII)
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+\Z", re.ASCII)
_ACCOUNT = re.compile(r"[0-9]{12}\Z", re.ASCII)
_SECTIONS = {"defaults", "filters", "terraform", "parameters", "exceptions"}


@dataclass(frozen=True)
class Exemption:
    check: str
    resource: str  # a resource name, a resource uid, or "*"
    reason: str
    expires: date


@dataclass(frozen=True)
class Policy:
    max_disruption: str = "client"
    branch: str = "nimbus/fixes"
    base: str = "main"
    min_severity: str | None = None
    include_checks: frozenset[str] = frozenset()
    exclude_checks: frozenset[str] = frozenset()
    regions: frozenset[str] = frozenset()
    accounts: frozenset[str] = frozenset()
    kms_key_arns: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    log_retention_days: int | None = None
    var_files: tuple[str, ...] = ()
    exemptions: tuple[Exemption, ...] = ()
    today: date | None = None  # None: the current UTC date, resolved when the policy is applied

    def params(self) -> dict[str, Any]:
        """The rule parameters that were configured (nothing else reaches the rules)."""
        found: dict[str, Any] = {}
        if self.kms_key_arns:
            found["kms_key_arn"] = dict(self.kms_key_arns)
        if self.log_retention_days is not None:
            found["log_retention_days"] = self.log_retention_days
        return found


def _invalid(message: str) -> NimbusError:
    return NimbusError("INVALID_CONFIG", message)


def _table(value: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"[{name}] must be a table.")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise _invalid(f"Unknown key in [{name}].")
    return value


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 500 or has_control(value):
        raise _invalid(f"{what} must be a string of 1-500 characters without control characters.")
    return value


def _strings(value: Any, what: str, pattern: re.Pattern[str] | None = None) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > 1000:
        raise _invalid(f"{what} must be a list of strings.")
    items = [_text(item, what) for item in value]
    if pattern is not None and any(not pattern.fullmatch(item) for item in items):
        raise _invalid(f"{what} has an entry in an unsupported format.")
    return frozenset(items)


def _exemption(value: Any) -> Exemption:
    row = _table(value, "exceptions", {"check", "resource", "reason", "expires"})
    missing = {"check", "resource", "reason", "expires"} - set(row)
    if missing:
        raise _invalid("Every [[exceptions]] entry needs check, resource, reason and expires.")
    expires = row["expires"]
    if type(expires) is not date:
        raise _invalid("exceptions.expires must be a TOML date such as 2027-03-01.")
    check = _text(row["check"], "exceptions.check")
    if not _CHECK.fullmatch(check):
        raise _invalid("exceptions.check must be a Prowler check id.")
    return Exemption(check, _text(row["resource"], "exceptions.resource"), _text(row["reason"], "exceptions.reason"),
                     expires)


def _parameters(value: Any, known_rules: frozenset[str]) -> tuple[Mapping[str, str], int | None]:
    table = _table(value, "parameters", {"kms_key_arn", "log_retention_days"})
    arns: dict[str, str] = {}
    if "kms_key_arn" in table:
        keys = table["kms_key_arn"]
        if not isinstance(keys, dict):
            raise _invalid("[parameters.kms_key_arn] must be a table.")
        for name, arn in keys.items():
            if name != "default" and name not in known_rules:
                raise _invalid("[parameters.kms_key_arn] keys must be `default` or a rule id.")
            if not isinstance(arn, str) or not KMS_ARN.fullmatch(arn):
                raise _invalid("kms_key_arn values must be KMS key or alias ARNs.")
            arns[name] = arn
    days = table.get("log_retention_days")
    if days is not None and (type(days) is not int or days not in RETENTION_DAYS):
        raise _invalid("parameters.log_retention_days must be a CloudWatch retention value of 365 days or more.")
    return MappingProxyType(arns), days


def parse_policy(raw: bytes, *, today: date | None = None) -> Policy:
    from nimbus.rules.registry import (
        RULES,  # local import: config is imported by the engine only
    )
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        raise _invalid("nimbus.toml is not valid UTF-8 TOML.") from None
    unknown = sorted(set(data) - _SECTIONS)
    if unknown:
        raise _invalid("Unknown section in nimbus.toml.")
    values: dict[str, Any] = {}
    defaults = _table(data.get("defaults", {}), "defaults", {"max_disruption", "branch", "base"})
    if "max_disruption" in defaults:
        if defaults["max_disruption"] not in DISRUPTIONS:
            raise _invalid("defaults.max_disruption must be none, maintenance or client.")
        values["max_disruption"] = defaults["max_disruption"]
    for key in ("branch", "base"):
        if key in defaults:
            values[key] = _text(defaults[key], f"defaults.{key}")
    filters = _table(data.get("filters", {}), "filters",
                     {"min_severity", "include_checks", "exclude_checks", "regions", "accounts"})
    if "min_severity" in filters:
        if filters["min_severity"] not in SEVERITIES:
            raise _invalid("filters.min_severity must be one of " + ", ".join(SEVERITIES) + ".")
        values["min_severity"] = filters["min_severity"]
    for key, pattern in (("include_checks", _CHECK), ("exclude_checks", _CHECK), ("regions", _REGION),
                         ("accounts", _ACCOUNT)):
        if key in filters:
            values[key] = _strings(filters[key], f"filters.{key}", pattern)
    terraform = _table(data.get("terraform", {}), "terraform", {"var_files"})
    if "var_files" in terraform:
        paths = terraform["var_files"]
        if not isinstance(paths, list) or len(paths) > 20:
            raise _invalid("terraform.var_files must be a list of at most 20 paths.")
        values["var_files"] = tuple(_text(path, "terraform.var_files") for path in paths)
    if "parameters" in data:
        values["kms_key_arns"], values["log_retention_days"] = _parameters(
            data["parameters"], frozenset(rule.rule_id for rule in RULES))
    rows = data.get("exceptions", [])
    if not isinstance(rows, list) or len(rows) > 1000:
        raise _invalid("[[exceptions]] must be an array of tables.")
    values["exemptions"] = tuple(_exemption(row) for row in rows)
    values["today"] = today if today is not None else datetime.now(UTC).date()
    return Policy(**values)


def load_policy(path: str | Path | None, *, workspace: str | Path | None = None,
                today: date | None = None) -> Policy:
    """Read `path`, or `./nimbus.toml` when it is a regular file; no file means the default policy.

    A symlinked file is `UNSAFE_PATH` and a missing `path` `INPUT_NOT_FOUND`; a file that cannot be read
    safely (hard-linked, not a regular file, over 256 KiB) is `INVALID_CONFIG`.
    """
    candidate = safe_path(CONFIG_FILENAME if path is None else path, workspace)
    if path is None and not candidate.is_file():
        return Policy(today=today if today is not None else datetime.now(UTC).date())
    try:
        raw = read_bytes(candidate, MAX_CONFIG_BYTES, workspace)
    except NimbusError as error:
        if error.code in ("UNSAFE_PATH", "INPUT_TOO_LARGE"):
            raise _invalid("The config file must be a regular file without hard links, at most 256 KiB.") from None
        raise
    return parse_policy(raw, today=today)


def override(
    policy: Policy, *, max_disruption: str | None = None, branch: str | None = None, base: str | None = None,
    min_severity: str | None = None, include_checks: list[str] | None = None,
    exclude_checks: list[str] | None = None, regions: list[str] | None = None,
    accounts: list[str] | None = None, var_files: list[str] | None = None,
) -> Policy:
    """Command-line values win over the file; a given list replaces the file's list."""
    changes: dict[str, Any] = {}
    if max_disruption is not None:
        if max_disruption not in DISRUPTIONS:
            raise _invalid("--max-disruption must be none, maintenance or client.")
        changes["max_disruption"] = max_disruption
    for key, text, flag in (("branch", branch, "--branch"), ("base", base, "--base")):
        if text is not None:
            changes[key] = _text(text, flag)
    if min_severity is not None:
        if min_severity not in SEVERITIES:
            raise _invalid("--min-severity must be one of " + ", ".join(SEVERITIES) + ".")
        changes["min_severity"] = min_severity
    for key, values, pattern, flag in (
            ("include_checks", include_checks, _CHECK, "--include-check"),
            ("exclude_checks", exclude_checks, _CHECK, "--exclude-check"),
            ("regions", regions, _REGION, "--region"), ("accounts", accounts, _ACCOUNT, "--account")):
        if values:
            changes[key] = _strings(values, flag, pattern)
    if var_files:
        changes["var_files"] = tuple(_text(path, "--var-file") for path in var_files)
    return replace(policy, **changes) if changes else policy
