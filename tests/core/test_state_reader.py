# SPDX-License-Identifier: Apache-2.0
"""`terraform show -json` state reader: gating, walking and identifier-only retention."""
import dataclasses
import json
import re

import pytest

from nimbus import state_reader
from nimbus.errors import NimbusError
from nimbus.state_reader import StateIndex, StateResource, load_state, parse_state

KMS_STATE = "fixtures/state/kms_key.json"
KEPT = {"address", "mode", "type", "index", "id", "arn"}


def res(address, kind=None, *, mode="managed", index=None, values=None):
    parts = re.sub(r"\[[^\]]*\]\Z", "", address).split(".")
    item = {"address": address, "mode": mode, "type": kind or parts[-2], "name": parts[-1],
            "values": values if values is not None else {}}
    if index is not None:
        item["index"] = index
    return item


def doc(resources=(), children=(), version="1.0", **extra):
    root = {"resources": list(resources)}
    if children:
        root["child_modules"] = list(children)
    return {"format_version": version, "terraform_version": "1.9.8", "values": {"root_module": root}, **extra}


def parse(data):
    return parse_state(json.dumps(data).encode())


def refused(data_or_raw, code="INVALID_STATE"):
    raw = data_or_raw if isinstance(data_or_raw, bytes) else json.dumps(data_or_raw).encode()
    with pytest.raises(NimbusError) as caught:
        parse_state(raw)
    assert caught.value.code == code
    return caught.value


def test_fixture_keeps_only_identifiers(workspace):
    index = load_state(KMS_STATE, workspace=workspace)
    assert index == StateIndex((StateResource(
        "aws_kms_key.app", "managed", "aws_kms_key", None, "1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"),))
    assert {f.name for f in dataclasses.fields(StateResource)} == KEPT
    assert [f.name for f in dataclasses.fields(StateIndex)] == ["resources"]
    assert "SYNTHETIC" not in repr(index) and "policy" not in repr(index)


def test_no_other_value_is_retained():
    secret = "SECRET-VALUE-42"
    values = {"id": "i-1", "arn": "arn:aws:ec2:eu-west-1:1:instance/i-1", "password": secret,
              "nested": {"token": secret}, "list": [secret], "tags": {secret: secret}}
    data = doc([{**res("aws_instance.a", values=values), "sensitive_values": {"password": True},
                 "provider_name": secret, "depends_on": [secret]}],
               [{"address": "module.m", "resources": [res("module.m.aws_instance.b", values=values)],
                 "secret": secret}], secret_top=secret)
    index = parse(data)
    seen = []
    for resource in index.resources:
        for field in dataclasses.fields(resource):
            seen.append(getattr(resource, field.name))
    assert secret not in repr(index) and all(secret not in str(v) for v in seen)
    assert [(r.address, r.id) for r in index.resources] == [("aws_instance.a", "i-1"), ("module.m.aws_instance.b", "i-1")]


@pytest.mark.parametrize("version", ["0.2", "2.0", "1", "1.0.0", "", None, 1.0, 1])
def test_format_version_gating(version):
    data = doc([res("aws_instance.a")])
    if version is None:
        del data["format_version"]
    else:
        data["format_version"] = version
    refused(data)


@pytest.mark.parametrize("version", ["1.0", "1.12"])
def test_format_version_1x_accepted(version):
    assert len(parse(doc([res("aws_instance.a")], version=version)).resources) == 1


@pytest.mark.parametrize("key", ["planned_values", "resource_changes"])
def test_plan_json_rejected(key):
    error = refused(doc([res("aws_instance.a")], version="1.2", **{key: {}}))
    assert "plan" in error.message


def test_child_modules_walk():
    inner = {"address": "module.net.module.sub", "resources": [
        res("module.net.module.sub.aws_kms_key.k", values={"id": "k-1"})]}
    outer = {"address": "module.net", "resources": [res("module.net.aws_instance.a", values={"id": "i-1"})],
             "child_modules": [inner]}
    index = parse(doc([res("aws_instance.root", values={"id": "i-0"})], [outer]))
    assert [r.address for r in index.resources] == [
        "aws_instance.root", "module.net.aws_instance.a", "module.net.module.sub.aws_kms_key.k"]
    assert index.find("aws_kms_key", "k-1")[0].address == "module.net.module.sub.aws_kms_key.k"


def test_index_and_count_addresses():
    index = parse(doc([
        res("aws_instance.web[0]", index=0, values={"id": "i-0"}),
        res('aws_instance.web["blue"]', index="blue", values={"id": "i-1"}),
    ], [{"address": 'module.app["x"]', "resources": [
        res('module.app["x"].aws_instance.web', values={"id": "i-2"})]}]))
    assert [(r.address, r.index) for r in index.resources] == [
        ("aws_instance.web[0]", 0), ('aws_instance.web["blue"]', "blue"), ('module.app["x"].aws_instance.web', None)]
    assert index.find("aws_instance", "i-1")[0].index == "blue"


@pytest.mark.parametrize("item", [
    res("aws_instance.web[0]"),  # brackets without index
    res("aws_instance.web", index=0),  # index without brackets
    res("aws_instance.web[0]", index=True),
    res("aws_instance.web[0]", index=1.5),
    res("aws_instance.web[0]", index=[0]),
])
def test_index_must_agree_with_address(item):
    refused(doc([item]))


def test_find_is_exact_and_ignores_data_sources():
    index = parse(doc([
        res("aws_kms_key.a", values={"id": "key-1", "arn": "arn:aws:kms:eu-west-1:1:key/key-1"}),
        res("data.aws_kms_key.b", mode="data", values={"id": "key-1"}),
    ]))
    assert [r.address for r in index.find("aws_kms_key", "key-1")] == ["aws_kms_key.a"]
    assert [r.address for r in index.find("aws_kms_key", "arn:aws:kms:eu-west-1:1:key/key-1")] == ["aws_kms_key.a"]
    assert index.find("aws_kms_key", "key-") == [] and index.find("aws_kms_key", "key/key-1") == []
    assert index.find("aws_instance", "key-1") == []


@pytest.mark.parametrize("value", ["a\nb", "x" * 2049, "", 7, ["i-1"], {"v": "i-1"}, None])
def test_unusable_identifiers_dropped(value):
    index = parse(doc([res("aws_instance.a", values={"id": value, "arn": value})]))
    assert (index.resources[0].id, index.resources[0].arn) == (None, None)


def test_missing_values_is_empty_index():
    assert parse({"format_version": "1.0"}).resources == ()
    assert parse(doc()).resources == ()
    assert parse({"format_version": "1.0", "values": {"root_module": {"resources": None}}}).resources == ()


def test_size_cap(monkeypatch, workspace):
    monkeypatch.setattr(state_reader, "MAX_STATE_BYTES", 64)
    refused(json.dumps(doc([res("aws_instance.a")])).encode(), "INPUT_TOO_LARGE")
    with pytest.raises(NimbusError) as caught:
        load_state(KMS_STATE, workspace=workspace)
    assert caught.value.code == "INPUT_TOO_LARGE"


def test_resource_count_cap(monkeypatch):
    monkeypatch.setattr(state_reader, "MAX_STATE_RESOURCES", 2)
    refused(doc([res(f"aws_instance.a{n}") for n in range(3)]), "INPUT_TOO_LARGE")


@pytest.mark.parametrize("raw", [
    b'{"format_version": "1.0", "format_version": "1.0"}',
    b'{"format_version": "1.0", "values": {"root_module": {"resources": [{"address": NaN}]}}}',
    b'{"format_version": "1.0", "x": Infinity}',
    b'{"format_version": "1.0"',
    b"\xff\xfe",
    b"[" * 100_000,
])
def test_invalid_json(raw):
    refused(raw, "INVALID_JSON")


@pytest.mark.parametrize("data", [
    [],
    "state",
    {"format_version": "1.0", "values": []},
    {"format_version": "1.0", "values": {"root_module": []}},
    doc() | {"values": {"root_module": {"resources": {"a": 1}}}},
    doc() | {"values": {"root_module": {"resources": "aws_instance.a"}}},
    doc(["aws_instance.a"]),
    doc([res("aws_instance.a", mode="weird")]),
    doc([res("aws_instance.a", kind="aws instance")]),
    doc([res("aws_instance.a", kind="aws_s3_bucket")]),
    doc([res("aws_instance.a", mode="data")]),
    doc([res("data.aws_instance.a", kind="aws_instance")]),
    doc([{**res("aws_instance.a"), "address": "aws_instance.a\n"}]),
    doc([{**res("aws_instance.a"), "address": 7}]),
    doc([{**res("aws_instance.a"), "type": None}]),
    doc([res("module.m.aws_instance.a")]),  # module resource listed in root
    doc(children=[{"resources": [res("module.m.aws_instance.a")]}]),  # child without address
    doc(children=[{"address": "m", "resources": []}]),
    doc(children=[{"address": "module.m", "resources": [res("module.n.aws_instance.a")]}]),
    doc(children=["module.m"]),
    doc() | {"values": {"root_module": {"child_modules": {"address": "module.m"}}}},
])
def test_malformed_shapes(data):
    refused(data)


@pytest.mark.parametrize("child", [
    {"address": "module.other.module.sub", "resources": []},  # not below its parent module.net
    {"address": "module.net", "resources": []},  # the parent itself
    {"address": "module.network.module.sub", "resources": []},  # prefix of another name
])
def test_child_module_address_must_extend_its_parent(child):
    error = refused(doc(children=[{"address": "module.net", "resources": [], "child_modules": [child]}]))
    assert "below their parent" in error.message


@pytest.mark.parametrize("item", [
    res("aws_instance.web[1]", index=0),
    res('aws_instance.web["blue"]', index="green"),
    res('aws_instance.web["0"]', index=0),
    res("aws_instance.web[0]", index="0"),
])
def test_index_must_equal_the_bracket_text(item):
    refused(doc([item]))


def test_find_lists_a_resource_once_when_id_equals_arn():
    index = parse(doc([res("aws_sns_topic.t", values={"id": "arn:aws:sns:eu-west-1:1:t", "arn": "arn:aws:sns:eu-west-1:1:t"}),
                       res("aws_sns_topic.u", values={"id": "u", "arn": "arn:aws:sns:eu-west-1:1:t"})]))
    assert [r.address for r in index.find("aws_sns_topic", "arn:aws:sns:eu-west-1:1:t")] == [
        "aws_sns_topic.t", "aws_sns_topic.u"]


def _nested(depth):
    module, address = {"resources": []}, ""
    chain = [f"module.m{n}" for n in range(depth)]
    for n in range(depth, 0, -1):
        address = ".".join(chain[:n])
        module = {"address": address, "resources": [], "child_modules": [module]} if n < depth else \
            {"address": address, "resources": [res(f"{address}.aws_instance.deep", values={"id": "i-deep"})]}
    return {"format_version": "1.0", "values": {"root_module": {"child_modules": [module]}}}


def test_depth_limit():
    limit = state_reader.MAX_MODULE_DEPTH
    assert parse(_nested(limit)).find("aws_instance", "i-deep")
    refused(_nested(limit + 1))
