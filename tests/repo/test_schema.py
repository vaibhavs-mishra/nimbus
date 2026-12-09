# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

import jsonschema
import pytest

from nimbus.plan_verify import verify_plan
from nimbus.rescan import confirm
from nimbus.schemas import FILES, ID_BASE, schema_text

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
REAL_REPORT = FIXTURES / "expected/real_v06/report.json"
INTERNAL = {"bundle", "exit_code"}


def committed(name):
    return json.loads((ROOT / "schema" / FILES[name]).read_text(encoding="utf-8"))


def objects(node):
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            yield node
        for value in node.values():
            yield from objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from objects(value)


@pytest.mark.parametrize("name", FILES)
def test_committed_schema_matches_models(name):
    assert (ROOT / "schema" / FILES[name]).read_text(encoding="utf-8") == schema_text(name)


def test_unknown_schema_name():
    with pytest.raises(ValueError):
        schema_text("nope")


@pytest.mark.parametrize("name", FILES)
def test_schema_is_a_closed_draft_2020_12_document_with_a_stable_id(name):
    schema = committed(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"{ID_BASE}{FILES[name]}"
    assert schema["$id"] == f"https://vaibhavs-mishra.github.io/nimbus/schema/{FILES[name]}"
    for obj in objects(schema):
        assert obj["additionalProperties"] is False
        assert INTERNAL.isdisjoint(obj["properties"])
        assert set(obj["required"]) == set(obj["properties"])


def test_report_schema_requires_schema_version():
    schema = committed("report")
    assert "schema_version" in schema["required"]
    assert schema["properties"]["schema_version"] == {"const": "1.0.0", "default": "1.0.0", "title": "Schema Version",
                                                      "type": "string"}


def test_unknown_report_field_is_rejected():
    schema = committed("report")
    report = json.loads(REAL_REPORT.read_text(encoding="utf-8"))
    report["bundle"] = {}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(report, schema)
    del report["bundle"], report["schema_version"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(report, schema)


@pytest.mark.parametrize("path", sorted((FIXTURES / "expected").rglob("report.json")), ids=lambda p: p.parent.name)
def test_golden_reports_validate(path):
    jsonschema.validate(json.loads(path.read_text(encoding="utf-8")), committed("report"))


def test_plan_verdicts_validate():
    schema = committed("plan-verdict")
    for plan in ("real_v06_plan_safe.json", "forget.json", "create_only.json"):
        verdict = verify_plan(REAL_REPORT.read_bytes(), (FIXTURES / "plans" / plan).read_bytes())
        jsonschema.validate(json.loads(verdict.model_dump_json()), schema)
    refused = verify_plan(b"{}", (FIXTURES / "plans/create_only.json").read_bytes())
    assert refused.reason_code == "INVALID_REPORT"
    jsonschema.validate(json.loads(refused.model_dump_json()), schema)


def test_confirm_verdicts_validate():
    schema = committed("confirm")
    for rescan in ("real_v06_rescan1.json", "real_v06_rescan2.json"):
        verdict = confirm(REAL_REPORT.read_bytes(), (FIXTURES / "ocsf" / rescan).read_bytes())
        jsonschema.validate(json.loads(verdict.model_dump_json()), schema)
    refused = confirm(b"{}", (FIXTURES / "ocsf/real_v06_rescan1.json").read_bytes())
    assert refused.reason_code == "INVALID_REPORT"
    jsonschema.validate(json.loads(refused.model_dump_json()), schema)
