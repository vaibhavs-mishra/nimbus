# SPDX-License-Identifier: Apache-2.0
"""Read-only variable/local/tfvars evaluation: resolution, precedence, never-rewrite, overlay, secrecy."""
import json
import time

import hcl2
import pytest

from nimbus.config import Policy
from nimbus.engine import analyze
from nimbus.errors import NimbusError
from nimbus.hcl_patch import AttributeEdit, patch_text
from nimbus.models import State
from nimbus.rules.base import RESOLVED_SENTENCE
from nimbus.rules.ecr import EcrTagImmutability
from nimbus.rules.kms import KmsKeyRotation
from nimbus.rules.s3_public_access import S3PublicAccessBlock
from nimbus.terraform_reader import (
    MAX_TF_BYTES,
    NOT_LITERAL,
    Resolved,
    index_root,
    literal_string,
    literal_value,
    strict_literal_value,
    traversal,
)
from nimbus.tf_eval import (
    coerce,
    local_values,
    parse_tfvars,
    resolve,
    tfvars_from_json,
    variable_defaults,
    variable_names,
    variable_types,
    with_locals,
)

ROOT = "fixtures/terraform/v07_vars"
PAB = "s3_bucket_level_public_access_block"
ECR = "ecr_repositories_tag_immutability"
KMS = "kms_cmk_rotation_enabled"
KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
KEY_ARN = f"arn:aws:kms:us-east-1:123456789012:key/{KEY_ID}"
SECRET = "SENTINEL-s3cr3t-tfvars-value-9f1c"


def event(name, check, uid=None):
    resource = {"name": name, **({"uid": uid} if uid else {})}
    return {"class_uid": 2004, "metadata": {"event_code": check}, "status_code": "FAIL", "resources": [resource]}


def run(*events, state=None, policy=None, root=ROOT):
    return analyze(json.dumps(list(events)).encode(), root, state=state, policy=policy)


def key_state():
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": "aws_kms_key.rotated", "mode": "managed", "type": "aws_kms_key", "name": "rotated",
         "values": {"id": KEY_ID, "arn": KEY_ARN}}]}}}).encode()


def expression(text, name="a"):
    tree = hcl2.parses(text).to_lark()
    return next(a for a in tree.find_data("attribute")).children[-1], tree


def attrs(index, address):
    return index.by_address(address).attributes


# --- the pure evaluator -------------------------------------------------------------------------------

SCOPE = {"var.x": "prod", "var.n": 7, "var.t": True, "var.f": 1.5, "local.y": "L"}


@pytest.mark.parametrize("text, expected", [
    ('a = "plain"', "plain"),
    ("a = 5", 5),
    ("a = true", True),
    ("a = var.x", "prod"),
    ("a = var.t", True),
    ("a = var.f", 1.5),
    ("a = local.y", "L"),
    ('a = "a-${var.x}"', "a-prod"),
    ('a = "${var.x}"', "prod"),
    ('a = "${ var.x }"', "prod"),
    ('a = "${var.t}"', True),  # a lone interpolation is the value itself
    ('a = "${var.n}"', 7),
    ('a = "${var.x}-${local.y}-${var.n}-${var.t}"', "prod-L-7-true"),
    ('a = "x\\n${var.x}"', "x\nprod"),
])
def test_resolve_supported_shapes(text, expected):
    value = resolve(expression(text)[0], SCOPE)
    assert value == expected and type(value) is type(expected)


@pytest.mark.parametrize("text", [
    "a = var.missing",
    "a = var.x.y",
    'a = var.x["k"]',
    "a = local.missing",
    "a = other.x",
    "a = (var.x)",
    "a = var.n + 1",
    "a = upper(var.x)",
    'a = "${var.x + 1}"',
    'a = "${upper(var.x)}"',
    'a = "${var.f}-x"',  # floats never render into templates
    'a = "$${var.x}"',
    'a = "%{if true}${var.x}%{endif}"',
    'a = "${var.missing}-x"',
    'a = "${data.aws_x.y.id}-x"',
    "a = [var.x]",
    "a = <<EOT\n${var.x}\nEOT\n",
])
def test_resolve_refuses_everything_else(text):
    assert resolve(expression(text)[0], SCOPE) is NOT_LITERAL


def test_resolve_without_scope_only_sees_plain_literals():
    assert resolve(expression("a = var.x")[0], {}) is NOT_LITERAL
    assert resolve(expression("a = 3")[0], {}) == 3


def test_declarations_defaults_types_and_locals():
    tree = hcl2.parses(
        'variable "a" {\n  default = "x"\n}\n'
        'variable "b" {\n  type = bool\n  default = true\n}\n'
        'variable "c" {\n  type = number\n}\n'
        'variable "d" {\n  default = ["list"]\n}\n'
        'variable "e" {\n  default = null\n}\n'
        'locals {\n  one = "1"\n  two = "${local.one}-2"\n  three = local.nope\n}\n').to_lark()
    assert variable_names(tree) == ["a", "b", "c", "d", "e"]
    assert variable_defaults(tree) == {"a": "x", "b": True}
    assert variable_types(tree) == {"b": "bool", "c": "number"}
    resolved = with_locals({}, local_values(tree))
    assert resolved == {"local.one": "1", "local.two": "1-2"}


def test_locals_cycles_stay_unresolved_and_chains_resolve():
    tree = hcl2.parses('locals {\n  a = local.b\n  b = local.a\n  c = local.d\n  d = "end"\n}\n').to_lark()
    assert with_locals({}, local_values(tree)) == {"local.d": "end", "local.c": "end"}


def _doubling_locals(count):
    lines = ["locals {", '  l0 = "' + "x" * 1000 + '"']
    lines += [f'  l{i} = "${{local.l{i - 1}}}${{local.l{i - 1}}}"' for i in range(1, count)]
    return "\n".join(lines + ["}", ""])


def test_self_doubling_locals_stay_bounded():
    tree = hcl2.parses(_doubling_locals(22)).to_lark()
    started = time.perf_counter()
    scope = with_locals({}, local_values(tree))
    assert time.perf_counter() - started < 5
    assert len(scope["local.l0"]) == 1000 and len(scope["local.l1"]) == 2000 and len(scope["local.l2"]) == 4000
    assert not any(f"local.l{i}" in scope for i in range(3, 22))  # 8000 chars > MAX_RESOLVED_CHARS


def test_an_oversized_resolved_name_is_not_a_literal(workspace):
    root = workspace / "tf"
    root.mkdir()
    (root / "main.tf").write_text(_doubling_locals(4) + 'resource "aws_s3_bucket" "big" {\n  bucket = local.l3\n}\n'
                                  'resource "aws_s3_bucket" "ok" {\n  bucket = local.l1\n}\n')
    index = index_root("tf")
    assert literal_string(attrs(index, "aws_s3_bucket.big")["bucket"]) is None
    assert literal_string(attrs(index, "aws_s3_bucket.ok")["bucket"]) == "x" * 2000


@pytest.mark.parametrize("value, type_name, expected", [
    ("true", "bool", True), ("false", "bool", False), ("yes", "bool", NOT_LITERAL), (1, "bool", NOT_LITERAL),
    ("5", "number", 5), ("2.5", "number", 2.5), ("nan", "number", NOT_LITERAL), (True, "number", NOT_LITERAL),
    (True, "string", "true"), (5, "string", "5"), (1.5, "string", NOT_LITERAL),
    ("x", None, "x"), (None, "string", NOT_LITERAL),
])
def test_coerce_follows_declared_primitive_types(value, type_name, expected):
    result = coerce(value, type_name)
    if expected is NOT_LITERAL:
        assert result is NOT_LITERAL
    else:
        assert result == expected and type(result) is type(expected)


def test_tfvars_parsing_is_literal_only_and_marks_the_rest():
    assert parse_tfvars('a = "x"\nb = 3\nc = true\nd = ["l"]\ne = { k = 1 }\nf = var.z\n') == {
        "a": "x", "b": 3, "c": True, "d": NOT_LITERAL, "e": NOT_LITERAL, "f": NOT_LITERAL}
    assert tfvars_from_json({"a": "x", "b": 2, "c": [1], "d": {"k": 1}, "e": None}) == {
        "a": "x", "b": 2, "c": NOT_LITERAL, "d": NOT_LITERAL, "e": None}
    for bad in ('a = "x"\na = "y"\n', 'resource "t" "n" {\n}\n', "a = ("):
        with pytest.raises(NimbusError) as caught:
            parse_tfvars(bad)
        assert caught.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    with pytest.raises(NimbusError):
        tfvars_from_json(["not", "an", "object"])


# --- indexing ----------------------------------------------------------------------------------------

def test_fixture_resolves_through_defaults_locals_tfvars_and_modules(workspace):
    index = index_root(ROOT)
    assert literal_string(attrs(index, "aws_s3_bucket.assets")["bucket"]) == "web-prod-assets"  # auto beats tfvars
    assert literal_string(attrs(index, "aws_s3_bucket.direct")["bucket"]) == "web"
    assert literal_string(attrs(index, "aws_s3_bucket.tokened")["bucket"]) == "unset-tok"  # default
    assert literal_string(attrs(index, "module.child.aws_s3_bucket.b")["bucket"]) == "prod-child"
    assert literal_string(attrs(index, "module.queue_ok.aws_sqs_queue.q")["name"]) == "prod-q"
    assert literal_value(attrs(index, "aws_kms_key.rotated")["enable_key_rotation"]) is False
    assert isinstance(attrs(index, "aws_kms_key.rotated")["enable_key_rotation"], Resolved)
    # not evaluable: a cycle, and a module input that cannot be evaluated (the child default is NOT used)
    assert literal_string(attrs(index, "aws_sns_topic.cycle")["name"]) is None
    assert not isinstance(attrs(index, "aws_sns_topic.cycle")["name"], Resolved)
    assert literal_string(attrs(index, "module.queue_blind.aws_sqs_queue.q")["name"]) is None
    # plain literals stay plain trees
    assert not isinstance(attrs(index, "aws_ecr_repository.app")["name"], Resolved)
    assert literal_string(attrs(index, "aws_ecr_repository.app")["name"]) == "app-images"


def test_without_tfvars_defaults_apply(workspace):
    (workspace / ROOT / "terraform.tfvars").unlink()
    (workspace / ROOT / "10-prod.auto.tfvars").unlink()
    index = index_root(ROOT)
    assert literal_string(attrs(index, "aws_s3_bucket.assets")["bucket"]) == "web-dev-assets"
    assert literal_string(attrs(index, "module.child.aws_s3_bucket.b")["bucket"]) == "dev-child"


def test_precedence_default_tfvars_auto_then_var_files_in_order(workspace):
    root = workspace / ROOT
    (root / "10-prod.auto.tfvars").unlink()
    name = lambda **kw: literal_string(attrs(index_root(ROOT, **kw), "aws_s3_bucket.assets")["bucket"])  # noqa: E731
    assert name() == "web-staging-assets"  # terraform.tfvars over the default `dev`
    (root / "10-prod.auto.tfvars").write_text('env = "prod"\n')
    (root / "20-qa.auto.tfvars").write_text('env = "qa"\n')
    assert name() == "web-qa-assets"  # auto files in sorted order, later wins
    (root / "terraform.tfvars.json").write_text('{"env": "json"}')
    assert name() == "web-qa-assets"  # json sits after terraform.tfvars but before the auto files
    (workspace / "a.tfvars").write_text('env = "first"\n')
    (workspace / "b.tfvars").write_text('env = "second"\n')
    assert name(var_files=["a.tfvars", "b.tfvars"]) == "web-second-assets"
    assert name(var_files=["b.tfvars", "a.tfvars"]) == "web-first-assets"
    (workspace / "c.tfvars.json").write_text('{"env": "from-json"}')
    assert name(var_files=["a.tfvars", "c.tfvars.json"]) == "web-from-json-assets"


def test_declared_types_convert_supplied_values(workspace):
    (workspace / "t.tfvars").write_text('rotate = "true"\nmutability = 5\n')
    index = index_root(ROOT, var_files=["t.tfvars"])
    assert literal_value(attrs(index, "aws_kms_key.rotated")["enable_key_rotation"]) is True  # type = bool
    assert literal_value(attrs(index, "aws_ecr_repository.app")["image_tag_mutability"]) == "5"  # type = string


def test_non_evaluable_override_does_not_fall_back_to_the_default(workspace):
    (workspace / "t.tfvars").write_text('env = ["a", "b"]\n')
    index = index_root(ROOT, var_files=["t.tfvars"])
    assert literal_string(attrs(index, "aws_s3_bucket.assets")["bucket"]) is None
    assert literal_string(attrs(index, "aws_s3_bucket.direct")["bucket"]) == "web"


def test_var_files_are_contained_and_regular(workspace):
    (workspace.parent / "outside.tfvars").write_text('env = "x"\n')
    for bad in ("../outside.tfvars", str(workspace.parent / "outside.tfvars")):
        with pytest.raises(NimbusError) as caught:
            index_root(ROOT, var_files=[bad])
        assert caught.value.code == "UNSAFE_PATH"
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, var_files=["missing.tfvars"])
    assert caught.value.code == "INPUT_NOT_FOUND"
    (workspace / "real.tfvars").write_text('env = "x"\n')
    (workspace / "link.tfvars").symlink_to("real.tfvars")
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, var_files=["link.tfvars"])
    assert caught.value.code == "UNSAFE_PATH"


def test_helpers_see_through_resolved_but_strict_ones_do_not(workspace):
    tree = attrs(index_root(ROOT), "aws_s3_bucket.assets")["bucket"]
    assert isinstance(tree, Resolved) and tree.value == "web-prod-assets"
    assert literal_string(tree) == "web-prod-assets" and literal_value(tree) == "web-prod-assets"
    assert strict_literal_value(tree) is NOT_LITERAL
    assert traversal(tree) is None
    bare = attrs(index_root(ROOT), "aws_s3_bucket.direct")["bucket"]
    assert traversal(bare) == ("var", "app")  # reference shape is kept for reference-based rules
    assert tree.meta.start_pos == tree.origin.meta.start_pos


# --- matching and rules --------------------------------------------------------------------------------

def test_bucket_named_by_template_matches_only_with_the_right_tfvars(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    report = run(event("web-prod-assets", PAB), event("prod-child", PAB))
    assert [r.status for r in report.results] == [State.PROPOSED, State.PROPOSED]
    assert report.results[0].target.terraform_address == "aws_s3_bucket.assets"
    assert report.results[1].target.terraform_address == "module.child.aws_s3_bucket.b"
    # the default (`dev`) does not match a `prod` bucket name: no guess is made
    (workspace / ROOT / "10-prod.auto.tfvars").unlink()
    (workspace / ROOT / "terraform.tfvars").unlink()
    report = run(event("web-prod-assets", PAB))
    assert report.results[0].status == State.REFUSED and report.results[0].reason_code == "NO_MATCHING_RESOURCE"
    assert run(event("web-dev-assets", PAB)).results[0].status == State.PROPOSED


def test_var_file_from_policy_changes_the_match(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    (workspace / "env.tfvars").write_text('env = "qa"\n')
    report = run(event("web-qa-assets", PAB), policy=Policy(var_files=("env.tfvars",)))
    assert report.results[0].status == State.PROPOSED
    assert run(event("web-qa-assets", PAB)).results[0].reason_code == "NO_MATCHING_RESOURCE"


def test_unevaluable_variable_name_still_blocks_a_guess(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    (workspace / ROOT / "extra.tf").write_text('resource "aws_s3_bucket" "blind" {\n  bucket = "${var.unresolved}-b"\n}\n')
    report = run(event("web-prod-assets", PAB))
    assert report.results[0].reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"  # could also match: --state needed


def test_resolved_false_is_refused_never_overwritten(workspace, use_rules):
    use_rules(KmsKeyRotation())
    report = run(event(KEY_ID, KMS, KEY_ARN), state=key_state())
    result = report.results[0]
    assert (result.status, result.reason_code) == (State.REFUSED, "NON_LITERAL_ATTRIBUTE")
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}


def test_resolved_true_is_already_compliant_and_patch_free(workspace, use_rules):
    use_rules(KmsKeyRotation())
    (workspace / "on.tfvars").write_text("rotate = true\n")
    report = run(event(KEY_ID, KMS, KEY_ARN), state=key_state(), policy=Policy(var_files=("on.tfvars",)))
    result = report.results[0]
    assert (result.status, result.reason_code) == (State.NO_CHANGE, "CONFIG_ALREADY_COMPLIANT")
    assert report.bundle.files == {}


def test_rule_level_no_change_carries_the_resolved_sentence(workspace, use_rules):
    use_rules(EcrTagImmutability())
    (workspace / "imm.tfvars").write_text('mutability = "IMMUTABLE"\n')
    report = run(event("app-images", ECR), policy=Policy(var_files=("imm.tfvars",)))
    result = report.results[0]
    assert (result.status, result.reason_code) == (State.NO_CHANGE, "CONFIG_ALREADY_COMPLIANT")
    assert result.message.endswith("(resolved from a variable or local; confirm the deployed value)")
    assert result.message.endswith(RESOLVED_SENTENCE)
    refused = run(event("app-images", ECR)).results[0]  # default MUTABLE: change would overwrite the variable
    assert (refused.status, refused.reason_code) == (State.REFUSED, "NON_LITERAL_ATTRIBUTE")


def test_plain_literal_no_change_has_no_resolved_sentence(workspace, use_rules):
    use_rules(EcrTagImmutability())
    (workspace / ROOT / "main.tf").write_text(
        'resource "aws_ecr_repository" "app" {\n  name                 = "app-images"\n'
        '  image_tag_mutability = "IMMUTABLE"\n}\n')
    result = run(event("app-images", ECR)).results[0]
    assert result.status == State.NO_CHANGE and "resolved" not in result.message


# --- hcl_patch ---------------------------------------------------------------------------------------

def edit_for(index, address, path, value):
    return AttributeEdit(index.by_address(address), path, value)


def test_hcl_patch_refuses_to_rewrite_a_resolved_attribute(workspace):
    index = index_root(ROOT)
    text = index.sources["main.tf"]
    with pytest.raises(NimbusError) as caught:
        patch_text(text, "main.tf", [edit_for(index, "aws_kms_key.rotated", ("enable_key_rotation",), "true")])
    assert caught.value.code == "NON_LITERAL_ATTRIBUTE"


def test_hcl_patch_leaves_a_resolved_attribute_that_already_equals_the_target(workspace):
    (workspace / "on.tfvars").write_text("rotate = true\n")
    index = index_root(ROOT, var_files=["on.tfvars"])
    text = index.sources["main.tf"]
    edits = [edit_for(index, "aws_kms_key.rotated", ("enable_key_rotation",), "true")]
    assert patch_text(text, "main.tf", edits) == text
    # a different type is not "equal": the string "true" is never confused with the bool
    (workspace / "str.tfvars").write_text('rotate = "true"\n')
    index = index_root(ROOT, var_files=["str.tfvars"])  # converted to bool by `type = bool`
    assert patch_text(index.sources["main.tf"], "main.tf", [edit_for(
        index, "aws_kms_key.rotated", ("enable_key_rotation",), "true")]) == index.sources["main.tf"]


def test_hcl_patch_still_inserts_missing_attributes_next_to_resolved_ones(workspace):
    index = index_root(ROOT)
    text = index.sources["main.tf"]
    patched = patch_text(text, "main.tf", [edit_for(index, "aws_ecr_repository.app", ("scan_on_push",), "true")])
    assert "scan_on_push = true" in patched and "image_tag_mutability = var.mutability" in patched


# --- overlay -----------------------------------------------------------------------------------------

def test_overlay_adds_and_replaces_files_but_keeps_variable_files_from_disk(workspace):
    extra = 'resource "aws_s3_bucket" "over" {\n  bucket = "${var.env}-overlay"\n}\n'
    index = index_root(ROOT, overlay={"extra.tf": extra})
    assert literal_string(attrs(index, "aws_s3_bucket.over")["bucket"]) == "prod-overlay"  # real auto.tfvars
    assert index.sources["extra.tf"] == extra and "main.tf" in index.sources
    replaced = index_root(ROOT, overlay={"main.tf": 'resource "aws_s3_bucket" "only" {\n  bucket = var.app\n}\n'})
    assert [r.address for r in replaced.resources if r.resource_type == "aws_s3_bucket"] == ["aws_s3_bucket.only"]
    assert literal_string(attrs(replaced, "aws_s3_bucket.only")["bucket"]) == "web"  # variables.tf still on disk
    assert replaced.by_address("aws_s3_bucket.assets") is None
    assert replaced.sources["main.tf"].startswith('resource "aws_s3_bucket" "only"')
    # disk is untouched
    assert 'bucket = "${local.prefix}-assets"' in (workspace / ROOT / "main.tf").read_text()


def test_overlay_reaches_module_directories_and_ignores_missing_ones(workspace):
    child = 'resource "aws_s3_bucket" "b" {\n  bucket = "patched-${var.bucket_name}"\n}\n\nvariable "bucket_name" {}\n'
    index = index_root(ROOT, overlay={"modules/child/main.tf": child, "modules/nowhere/x.tf": "# ignored\n"})
    assert literal_string(attrs(index, "module.child.aws_s3_bucket.b")["bucket"]) == "patched-prod-child"
    assert "modules/nowhere/x.tf" not in index.sources
    assert list(index.sources) == sorted(index.sources)


def test_overlay_in_a_module_directory_adds_a_file(workspace):
    added = 'resource "aws_sqs_queue" "extra" {\n  name = "x-${var.queue_name}"\n}\n\nvariable "queue_name" {}\n'
    index = index_root(ROOT, overlay={"modules/queue/more.tf": added})
    assert index.by_address("module.queue_ok.aws_sqs_queue.extra") is not None
    assert "modules/queue/more.tf" in index.sources


@pytest.mark.parametrize("key", ["../x.tf", "/abs/x.tf", "a/../b.tf", "x.txt", ".hidden/x.tf", "a//b.tf", "a\\b.tf",
                                 "", "dir/", ".x.tf"])
def test_overlay_keys_must_be_plain_relative_tf_paths(workspace, key):
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, overlay={key: "# x\n"})
    assert caught.value.code == "UNSAFE_PATH"


def test_overlay_counts_against_the_limits(workspace):
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, overlay={"big.tf": "#" * (MAX_TF_BYTES + 1)})
    assert caught.value.code == "INPUT_TOO_LARGE"
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, overlay={"override.tf": "# x\n"})
    assert caught.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, overlay={"bad.tf": 'resource "x" "y" {\n'})
    assert caught.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


# --- secrecy -----------------------------------------------------------------------------------------

def everything(report):
    bundle = report.bundle
    return "\n".join([report.model_dump_json(), *bundle.files.values(), *bundle.new_files.values()])


def test_tfvars_values_never_reach_reports_patches_or_output(workspace, use_rules, capsys):
    use_rules(S3PublicAccessBlock())
    (workspace / ROOT / "zz-secret.auto.tfvars").write_text(f'secret_token = "{SECRET}"\n')
    (workspace / "secret.tfvars.json").write_text(json.dumps({"secret_token": SECRET, "env": "prod"}))
    index = index_root(ROOT)
    assert literal_string(attrs(index, "aws_s3_bucket.tokened")["bucket"]) == f"{SECRET}-tok"  # resolved in memory
    for policy in (None, Policy(var_files=("secret.tfvars.json",))):
        report = run(event("web-prod-assets", PAB), event("something-else", PAB), policy=policy)
        assert [r.reason_code for r in report.results][1] == "NO_MATCHING_RESOURCE"
        assert SECRET not in everything(report)
    assert SECRET not in "".join(capsys.readouterr())  # nothing printed


@pytest.mark.parametrize("name, content", [
    ("bad.tfvars", f'secret = "{SECRET}"\nsecret = "again"\n'),
    ("syntax.tfvars", f'secret = "{SECRET}" (\n'),
    ("blocks.tfvars", f'resource "{SECRET}" "x" {{\n}}\n'),
    ("dup.tfvars.json", f'{{"a": "{SECRET}", "a": "x"}}'),
    ("list.tfvars.json", f'["{SECRET}"]'),
    ("garbage.tfvars.json", f"{{{SECRET}"),
])
def test_unreadable_tfvars_errors_never_echo_content(workspace, name, content):
    (workspace / name).write_text(content)
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, var_files=[name])
    assert SECRET not in str(caught.value) and SECRET not in caught.value.message


def test_oversize_tfvars_is_refused(workspace):
    (workspace / "huge.tfvars").write_text("# " + "x" * MAX_TF_BYTES + "\n")
    with pytest.raises(NimbusError) as caught:
        index_root(ROOT, var_files=["huge.tfvars"])
    assert caught.value.code == "INPUT_TOO_LARGE"
