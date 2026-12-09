# SPDX-License-Identifier: Apache-2.0
"""Read-only `terraform show -json` state, reduced to identifiers at parse time.

Only `address`, `mode`, `type`, `index`, `values.id` and `values.arn` survive
parsing. Every other value (which may include secrets) is dropped immediately
and never logged, echoed or written to reports.
"""
import json
import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from nimbus.errors import NimbusError
from nimbus.json_fields import bounded_string
from nimbus.safe_io import parse_json, read_bytes

MAX_STATE_BYTES = 50 * 1024 * 1024
MAX_MODULE_DEPTH = 16
MAX_STATE_RESOURCES = 100_000
MAX_IDENTIFIER_CHARS = 2048
_IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"
_ADDRESS = re.compile(rf"(?:module\.{_IDENT}(?:\[[^\]\n]{{1,256}}\])?\.)*"
                      rf"(?:data\.)?{_IDENT}\.{_IDENT}(?:\[[^\]\n]{{1,256}}\])?\Z", re.ASCII)
_TYPE = re.compile(rf"{_IDENT}\Z", re.ASCII)
_MODULE = re.compile(rf"module\.{_IDENT}(?:\[[^\]\n]{{1,256}}\])?(?:\.module\.{_IDENT}(?:\[[^\]\n]{{1,256}}\])?)*\Z",
                     re.ASCII)


@dataclass(frozen=True)
class StateResource:
    address: str
    mode: str
    type: str
    index: str | int | None
    id: str | None
    arn: str | None


@dataclass(frozen=True)
class StateIndex:
    resources: tuple[StateResource, ...]

    @cached_property
    def _managed(self) -> dict[tuple[str, str], list[StateResource]]:
        """(type, id or ARN) -> managed resources in state order, built once."""
        found: dict[tuple[str, str], list[StateResource]] = {}
        for resource in self.resources:
            if resource.mode == "managed":
                for value in dict.fromkeys(v for v in (resource.id, resource.arn) if v is not None):
                    found.setdefault((resource.type, value), []).append(resource)
        return found

    def find(self, resource_type: str, value: str) -> list[StateResource]:
        """Managed resources of `resource_type` whose id or ARN equals `value` exactly."""
        return list(self._managed.get((resource_type, value), ()))


def _invalid(message: str) -> NimbusError:
    return NimbusError("INVALID_STATE", message)


def _walk(module: object, parent: str | None, depth: int, out: list[StateResource]) -> None:
    """Collect one module's resources, then its children; `parent` is the enclosing module address."""
    if depth > MAX_MODULE_DEPTH:
        raise _invalid("State module nesting is too deep.")
    if not isinstance(module, dict):
        raise _invalid("State modules must be JSON objects.")
    module_address = module.get("address") if depth else None
    if depth and (not isinstance(module_address, str) or not _MODULE.match(module_address)
                  or not module_address.startswith(f"{parent}.module." if parent else "module.")):
        raise _invalid("Child modules must carry a module address below their parent module.")
    resources = module.get("resources", [])
    if resources is None:
        resources = []
    if not isinstance(resources, list):
        raise _invalid("State module resources must be a list.")
    for item in resources:
        if not isinstance(item, dict):
            raise _invalid("State resources must be JSON objects.")
        address, mode, kind = item.get("address"), item.get("mode"), item.get("type")
        if not isinstance(address, str) or not _ADDRESS.match(address) or mode not in ("managed", "data") \
                or not isinstance(kind, str) or not _TYPE.match(kind):
            raise _invalid("State resource identity fields are malformed.")
        local = address[len(module_address) + 1:] if module_address else address
        if (module_address and not address.startswith(module_address + ".")) or \
                not local.startswith(("data." if mode == "data" else "") + kind + "."):
            raise _invalid("State resource address does not match its module, mode and type.")
        index = item.get("index")
        if index is not None and (isinstance(index, bool) or not isinstance(index, (str, int))):
            raise _invalid("State resource index must be a number or a string.")
        # The bracket text must be exactly the index Terraform prints (`[0]`, `["blue"]`).
        key = "]" if index is None else f"[{json.dumps(index, ensure_ascii=False)}]"
        if address.endswith(key) == (index is None):
            raise _invalid("State resource index and address disagree.")
        values = item.get("values")
        values = values if isinstance(values, dict) else {}
        out.append(StateResource(
            address, mode, kind, index, bounded_string(values.get("id"), MAX_IDENTIFIER_CHARS),
            bounded_string(values.get("arn"), MAX_IDENTIFIER_CHARS),
        ))
        if len(out) > MAX_STATE_RESOURCES:
            raise NimbusError("INPUT_TOO_LARGE", "State lists too many resources.")
    children = module.get("child_modules", []) or []
    if not isinstance(children, list):
        raise _invalid("child_modules must be a list.")
    for child in children:
        _walk(child, module_address, depth + 1, out)


def parse_state(raw: bytes) -> StateIndex:
    if len(raw) > MAX_STATE_BYTES:
        raise NimbusError("INPUT_TOO_LARGE", "State JSON exceeds the 50 MiB limit.")
    data = parse_json(raw)
    if not isinstance(data, dict):
        raise _invalid("Expected `terraform show -json` output (a JSON object).")
    version = data.get("format_version")
    if not isinstance(version, str) or not re.fullmatch(r"1\.[0-9]+", version):
        raise _invalid("Only state JSON format_version 1.x is supported.")
    if "planned_values" in data or "resource_changes" in data:
        raise _invalid("A plan was given where state was expected; use `terraform show -json` on state.")
    values = data.get("values")
    resources: list[StateResource] = []
    if values is not None:
        if not isinstance(values, dict):
            raise _invalid("State `values` must be an object.")
        _walk(values.get("root_module", {}), None, 0, resources)
    return StateIndex(tuple(resources))


def load_state(path: str | Path, *, workspace: str | Path | None = None) -> StateIndex:
    return parse_state(read_bytes(path, MAX_STATE_BYTES, workspace))
