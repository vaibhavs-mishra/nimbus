# SPDX-License-Identifier: Apache-2.0
"""Typed field readers for parsed, untrusted JSON documents; every failure is one `NimbusError` code."""
from typing import Any

from nimbus.errors import NimbusError
from nimbus.safe_io import has_control


def object_field(value: object, code: str, message: str = "Expected a JSON object.") -> dict[str, Any]:
    """`value` as a JSON object, else `NimbusError(code, message)`."""
    if not isinstance(value, dict):
        raise NimbusError(code, message)
    return value


def required_string(value: object, code: str,
                    message: str = "Required strings must be nonempty and contain no control characters.") -> str:
    """A nonblank string without control or format characters, else `NimbusError(code, message)`."""
    if not isinstance(value, str) or not value.strip() or has_control(value):
        raise NimbusError(code, message)
    return value


def optional_string(value: object, code: str, message: str = "Optional fields must be strings.") -> str | None:
    """An absent, blank or control-character string is None; any other non-string is `NimbusError(code, message)`."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise NimbusError(code, message)
    return value if value.strip() and not has_control(value) else None


def bounded_string(value: object, limit: int) -> str | None:
    """A nonempty string of at most `limit` characters without control characters; None otherwise."""
    if isinstance(value, str) and value and len(value) <= limit and not has_control(value):
        return value
    return None
