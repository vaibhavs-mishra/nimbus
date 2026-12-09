# SPDX-License-Identifier: Apache-2.0
"""Property tests: parsers only refuse with `NimbusError`; the patch applier and patcher stay exact."""
import json
import re

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from nimbus.config import parse_policy
from nimbus.deliver import apply_patch, valid_ref
from nimbus.errors import NimbusError
from nimbus.hcl_patch import AttributeEdit, patch_text
from nimbus.inputs import parse_asff_findings, parse_csv_findings
from nimbus.ocsf_adapter import parse_findings
from nimbus.render import render_patch
from nimbus.terraform_reader import literal_value, parse_file

SETTINGS = settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
LINE = st.text(alphabet="abc xyz\t#=\"{}()[],.-_0129", max_size=14)
JSON = st.recursive(
    st.none() | st.booleans() | st.integers(-5, 5) | st.text(max_size=8),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner, max_size=4),
    max_leaves=12,
)


@SETTINGS
@given(old=st.lists(LINE, min_size=1, max_size=14), new=st.lists(LINE, min_size=1, max_size=14),
       old_newline=st.booleans(), new_newline=st.booleans())
def test_patch_round_trips_including_a_missing_trailing_newline(old, new, old_newline, new_newline):
    before = "\n".join(old) + ("\n" if old_newline else "")
    after = "\n".join(new) + ("\n" if new_newline else "")
    assume(before != "")  # an empty original is a new file; the applier is only used on existing sources
    if before == after:
        assert render_patch({"main.tf": (before, after)}) == ""
        return
    assert apply_patch({"main.tf": before}, render_patch({"main.tf": (before, after)})) == {"main.tf": after}


@SETTINGS
@given(st.text(max_size=80))
def test_valid_ref_never_raises_and_only_accepts_plain_names(value):
    if valid_ref(value):
        assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}", value, re.ASCII)
        assert ".." not in value and "//" not in value and not value.endswith(("/", "."))
        assert all(part and not part.startswith(".") and not part.endswith(".lock") for part in value.split("/"))


def refuses_or_returns(parse, raw):
    try:
        parse(raw)
    except NimbusError:
        pass


@SETTINGS
@given(st.binary(max_size=400))
def test_adapters_only_raise_nimbus_errors_on_arbitrary_bytes(raw):
    for parse in (parse_findings, parse_csv_findings, parse_asff_findings,
                  lambda data: parse_policy(data)):
        refuses_or_returns(parse, raw)


@SETTINGS
@given(JSON)
def test_adapters_only_raise_nimbus_errors_on_arbitrary_json(value):
    raw = json.dumps(value).encode()
    for parse in (parse_findings, parse_asff_findings, parse_policy):
        refuses_or_returns(parse, raw)


@SETTINGS
@given(st.text(max_size=300))
def test_config_parser_only_raises_nimbus_errors_on_arbitrary_toml_text(text):
    refuses_or_returns(parse_policy, text.encode())


NAMES = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta")
VALUES = st.sampled_from(["true", "false", "0", "7", "365", '"on"', '"required"', '""'])


@SETTINGS
@given(present=st.dictionaries(st.sampled_from(NAMES), VALUES, max_size=6), target=st.sampled_from(NAMES),
       value=VALUES, crlf=st.booleans(), compact=st.booleans())
def test_patch_text_refuses_or_proves_the_exact_change(present, target, value, crlf, compact):
    newline = "\r\n" if crlf else "\n"
    body = ("" if compact else "  # keep this comment" + newline) + "".join(
        f"  {name} = {text}{newline}" for name, text in present.items())
    source = f'resource "aws_kms_key" "k" {{{newline}{body}}}{newline}'
    resource = parse_file(source, "main.tf").resources[0]
    try:
        patched = patch_text(source, "main.tf", [AttributeEdit(resource, (target,), value)])
    except NimbusError:
        return
    again = parse_file(patched, "main.tf").resources[0]
    assert literal_value(again.attributes[target]) == json.loads(value)
    for name, text in present.items():
        if name != target:
            assert literal_value(again.attributes[name]) == json.loads(text)
    assert ("# keep this comment" in patched) == ("# keep this comment" in source)
    if target in present and json.loads(present[target]) == json.loads(value) \
            and type(json.loads(present[target])) is type(json.loads(value)):
        assert patched == source  # an already-correct value is never rewritten
