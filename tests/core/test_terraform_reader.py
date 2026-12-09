# SPDX-License-Identifier: Apache-2.0
import os

import pytest

from nimbus.errors import NimbusError
from nimbus.models import NormalizedFinding
from nimbus.rules.base import RuleContext, match_resource
from nimbus.terraform_reader import index_root, literal_value
from nimbus.tf_eval import NOT_LITERAL

NAME = "demo-nimbus-insecure-bucket"


def find_bucket(index, name):
    finding = NormalizedFinding("s3_bucket_level_public_access_block", "FAIL", None, name)
    return match_resource(RuleContext(index), finding, "aws_s3_bucket", "bucket")[0]


def root_with(workspace, text):
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text(text)
    return root


def test_literal_target(workspace):
    target = find_bucket(index_root("fixtures/terraform/insecure"), NAME)
    assert target.address == "aws_s3_bucket.demo"
    assert target.source_file == "main.tf"


def test_ambiguous(workspace):
    with pytest.raises(NimbusError, match="Multiple") as exc:
        find_bucket(index_root("fixtures/terraform/ambiguous"), NAME)
    assert exc.value.code == "AMBIGUOUS_RESOURCE"


@pytest.mark.parametrize("body", [
    'bucket = var.name', 'bucket = local.name', 'bucket = "${var.name}"',
    'bucket = "x%{if true}y%{endif}"', 'bucket_prefix = "prefix"',
    f'bucket = "{NAME}"\n count = 1', f'bucket = "{NAME}"\n for_each = {{a = 1}}',
    'bucket = 123', 'bucket = ("literal")',
    f'bucket = "{NAME}"\n provider = aws.other',
])
def test_unsupported_bucket(workspace, body):
    root = root_with(workspace, f'resource "aws_s3_bucket" "demo" {{ {body} }}')
    with pytest.raises(NimbusError):
        find_bucket(index_root(root), NAME)


@pytest.mark.parametrize("text", [
    'resource "aws_s3_bucket" "demo" {',
    'resource "aws_s3_bucket" "demo" {bucket = "a"\n bucket = "b"}',
    'resource "aws_s3_bucket" "demo" {bucket = "a"}\nresource "aws_s3_bucket" "demo" {bucket = "b"}',
    'resource "aws_s3_bucket" "bad.label" {bucket = "a"}',
    'resource "aws_s3_bucket" "demo" {bucket = "a"\n tags = {a = 1, a = 2}}',
])
def test_malformed_or_duplicate_hcl(workspace, text):
    with pytest.raises(NimbusError):
        index_root(root_with(workspace, text))


def test_duplicate_across_files(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    (root / "second.tf").write_bytes((root / "main.tf").read_bytes())
    with pytest.raises(NimbusError):
        index_root(root)


def test_no_match_not_arn_fuzzy(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "prefix-demo"}')
    with pytest.raises(NimbusError) as exc:
        find_bucket(index_root(root), "demo")
    assert exc.value.code == "NO_MATCHING_RESOURCE"


def test_unreferenced_directories_are_ignored(workspace):
    root = root_with(workspace, f'resource "aws_s3_bucket" "demo" {{bucket = "{NAME}"}}')
    for folder in [".terraform", "module"]:
        (root / folder).mkdir()
        (root / folder / "broken.tf").write_text("not hcl {{{")
    (root / ".hidden.tf").write_text("broken {{{")
    assert find_bucket(index_root(root), NAME).address == "aws_s3_bucket.demo"


def test_tf_json_refused(workspace):
    root = root_with(workspace, f'resource "aws_s3_bucket" "demo" {{bucket = "{NAME}"}}')
    (root / "extra.tf.json").write_text("{}")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_symlinks_and_escape(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    (root / "alias.tf").symlink_to(root / "main.tf")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"
    with pytest.raises(NimbusError) as exc:
        index_root("../escape")
    assert exc.value.code == "UNSAFE_PATH"


def test_nonregular_source(workspace):
    root = workspace / "root"
    root.mkdir()
    os.mkfifo(root / "main.tf")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_hard_linked_root_source(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    os.link(root / "main.tf", root / "linked.tf")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_hard_linked_module_source(workspace):
    root = root_with(workspace, 'module "m" {\n  source = "./m"\n}\n')
    (root / "m").mkdir()
    (workspace / "elsewhere.tf").write_text('resource "aws_s3_bucket" "demo" {bucket = "a"}')
    os.link(workspace / "elsewhere.tf", root / "m" / "main.tf")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


@pytest.mark.parametrize("name", ["terraform.tfvars", "prod.auto.tfvars", "terraform.tfvars.json"])
def test_hard_linked_tfvars(workspace, name):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    (workspace / "outside.vars").write_text('{"a": 1}' if name.endswith(".json") else "a = 1\n")
    os.link(workspace / "outside.vars", root / name)
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_symlinked_tfvars(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    (workspace / "outside.vars").write_text("a = 1\n")
    (root / "terraform.tfvars").symlink_to(workspace / "outside.vars")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


@pytest.mark.parametrize("files,size", [(1, 1024 * 1024 + 1), (6, 900 * 1024)])
def test_hcl_limits(workspace, files, size):
    root = workspace / "root"
    root.mkdir()
    for n in range(files):
        (root / f"{n}.tf").write_bytes(b" " * size)
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "INPUT_TOO_LARGE"


def test_oversized_module_source(workspace):
    root = root_with(workspace, 'module "m" {\n  source = "./m"\n}\n')
    (root / "m").mkdir()
    (root / "m" / "main.tf").write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "INPUT_TOO_LARGE"


@pytest.mark.parametrize("raw", [b"\xff", b"\x00"])
def test_invalid_text(workspace, raw):
    root = root_with(workspace, "")
    (root / "main.tf").write_bytes(raw)
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_empty_root(workspace):
    root = workspace / "root"
    root.mkdir()
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


@pytest.mark.parametrize("path", ["absent", "absent/deeper"])
def test_missing_root_is_input_not_found(workspace, path):
    with pytest.raises(NimbusError) as exc:
        index_root(path)
    assert exc.value.code == "INPUT_NOT_FOUND"


def test_suspicious_source_filename(workspace):
    root = root_with(workspace, 'resource "aws_s3_bucket" "demo" {bucket = "a"}')
    (root / "bad\nname.tf").write_text("")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_nested_blocks_and_literals(workspace):
    root = root_with(workspace, (
        'resource "aws_instance" "web" {\n  ami = "ami-1"\n  count_x = -3\n  ratio = 1.5\n'
        '  flag = false\n  ref = var.x\n  metadata_options {\n    http_tokens = "optional"\n  }\n}\n'
        'provider "aws" {\n  region = "eu-west-1"\n}\n'
        'module "remote" {\n  source = "terraform-aws-modules/s3-bucket/aws"\n}\n'
    ))
    index = index_root(root)
    web = index.by_address("aws_instance.web")
    values = {k: literal_value(v) for k, v in web.attributes.items()}
    assert values == {"ami": "ami-1", "count_x": -3, "ratio": 1.5, "flag": False, "ref": NOT_LITERAL}
    assert literal_value(web.nested("metadata_options")[0].attributes["http_tokens"]) == "optional"
    assert [p.name for p in index.providers] == ["aws"]
    assert [m.address for m in index.unresolved_modules] == ["module.remote"]
