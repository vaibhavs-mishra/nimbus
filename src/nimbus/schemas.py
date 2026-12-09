# SPDX-License-Identifier: Apache-2.0
"""JSON Schemas of the machine-readable outputs, generated from the pydantic models."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from .models import RemediationReport
from .plan_verify import PlanVerdict
from .rescan import ConfirmVerdict

DRAFT = "https://json-schema.org/draft/2020-12/schema"
ID_BASE = "https://vaibhavs-mishra.github.io/nimbus/schema/"
_MODELS: dict[str, type[BaseModel]] = {"report": RemediationReport, "plan-verdict": PlanVerdict,
                                       "confirm": ConfirmVerdict}
FILES = {"report": "report-1.0.0.schema.json", "plan-verdict": "plan-verdict.schema.json",
         "confirm": "confirm-verdict.schema.json"}
NAMES = tuple(_MODELS)


def _close(node: Any) -> None:
    """Every serialized object carries all of its properties and nothing else."""
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            node["additionalProperties"] = False
            node["required"] = sorted(node["properties"])
        for value in node.values():
            _close(value)
    elif isinstance(node, list):
        for value in node:
            _close(value)


def schema_text(name: str) -> str:
    if name not in _MODELS:
        raise ValueError(f"unknown schema {name!r}")
    # The internal `bundle` and `exit_code` fields are `exclude=True`: serialization mode leaves them out.
    schema = _MODELS[name].model_json_schema(mode="serialization")
    _close(schema)
    schema["$schema"] = DRAFT
    schema["$id"] = ID_BASE + FILES[name]
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"
