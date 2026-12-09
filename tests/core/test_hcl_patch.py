# SPDX-License-Identifier: Apache-2.0
import pytest

from nimbus.errors import NimbusError
from nimbus.hcl_patch import AttributeEdit, patch_text
from nimbus.terraform_reader import parse_file


def patch(text, *edits):
    resources = {r.address: r for r in parse_file(text, "main.tf").resources}
    return patch_text(text, "main.tf", [AttributeEdit(resources[a], p, v) for a, p, v in edits])


def refusal(text, *edits):
    with pytest.raises(NimbusError) as exc:
        patch(text, *edits)
    return exc.value


DB = 'resource "aws_db_instance" "db" {\n  identifier          = "db1"\n  deletion_protection = false # keep\n}\n'


def test_replace_literal_keeps_layout_and_comment():
    out = patch(DB, ("aws_db_instance.db", ("deletion_protection",), "true"))
    assert out == DB.replace("= false # keep", "= true # keep")


def test_insert_after_last_attribute_with_trailing_comment():
    text = 'resource "aws_db_instance" "db" {\n  identifier = "db1" # keep\n}\n'
    out = patch(text, ("aws_db_instance.db", ("deletion_protection",), "true"))
    assert out == ('resource "aws_db_instance" "db" {\n  identifier = "db1" # keep\n\n'
                   "  deletion_protection = true\n}\n")


def test_crlf_and_tabs_are_preserved():
    text = 'resource "aws_db_instance" "db" {\r\n\tidentifier = "db1"\r\n}\r\n'
    out = patch(text, ("aws_db_instance.db", ("backup_retention_period",), "7"))
    assert out == ('resource "aws_db_instance" "db" {\r\n\tidentifier = "db1"\r\n\r\n'
                   "\tbackup_retention_period = 7\r\n}\r\n")


def test_nested_block_insert_and_update():
    text = 'resource "aws_dynamodb_table" "t" {\n  name = "t"\n}\n'
    out = patch(text, ("aws_dynamodb_table.t", ("point_in_time_recovery", "enabled"), "true"))
    assert out == ('resource "aws_dynamodb_table" "t" {\n  name = "t"\n\n'
                   "  point_in_time_recovery {\n    enabled = true\n  }\n}\n")
    again = out.replace("enabled = true", "enabled = false")
    assert patch(again, ("aws_dynamodb_table.t", ("point_in_time_recovery", "enabled"), "true")) == out


def test_insert_into_existing_nested_block():
    text = ('resource "aws_instance" "web" {\n  ami = "ami-1"\n\n  metadata_options {\n'
            '    http_endpoint = "enabled"\n  }\n}\n')
    out = patch(text, ("aws_instance.web", ("metadata_options", "http_tokens"), '"required"'))
    assert out == text.replace('"enabled"\n', '"enabled"\n\n    http_tokens = "required"\n')


def test_multiple_inserts_are_aligned_and_values_replaced():
    text = 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 8\n}\n'
    out = patch(
        text,
        ("aws_iam_account_password_policy.p", ("minimum_password_length",), "14"),
        ("aws_iam_account_password_policy.p", ("require_symbols",), "true"),
        ("aws_iam_account_password_policy.p", ("password_reuse_prevention",), "24"),
    )
    assert out == ('resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n\n'
                   "  require_symbols           = true\n  password_reuse_prevention = 24\n}\n")


@pytest.mark.parametrize("body,rest", [("\n", ""), ("\n  # only a comment\n", "  # only a comment\n")])
def test_empty_body_insert(body, rest):
    text = f'resource "aws_kms_key" "k" {{{body}}}\n'
    out = patch(text, ("aws_kms_key.k", ("enable_key_rotation",), "true"))
    assert out == f'resource "aws_kms_key" "k" {{\n  enable_key_rotation = true\n{rest}}}\n'


def test_insert_after_heredoc():
    text = 'resource "aws_kms_key" "k" {\n  policy = <<EOT\n{}\nEOT\n}\n'
    out = patch(text, ("aws_kms_key.k", ("enable_key_rotation",), "true"))
    assert out == 'resource "aws_kms_key" "k" {\n  policy = <<EOT\n{}\nEOT\n\n  enable_key_rotation = true\n}\n'


def test_equal_value_is_a_no_op():
    text = DB.replace("false", "true")
    assert patch(text, ("aws_db_instance.db", ("deletion_protection",), "true")) == text


@pytest.mark.parametrize("text,code", [
    (DB.replace("false # keep", "var.protect"), "NON_LITERAL_ATTRIBUTE"),
    (DB.replace("false # keep", '"${var.x}"'), "NON_LITERAL_ATTRIBUTE"),
    (DB.replace('"db1"', '"db1"\n  count = 1'), "MULTI_INSTANCE_RESOURCE"),
    (DB.replace('"db1"', '"db1"\n  for_each = {}'), "MULTI_INSTANCE_RESOURCE"),
    (DB.replace('"db1"', '"db1"\n  lifecycle {\n    ignore_changes = [deletion_protection]\n  }'), "IGNORED_BY_LIFECYCLE"),
    (DB.replace('"db1"', '"db1"\n  lifecycle {\n    ignore_changes = all\n  }'), "IGNORED_BY_LIFECYCLE"),
    ('resource "aws_db_instance" "db" { identifier = "db1" }\n', "UNSUPPORTED_TERRAFORM_STRUCTURE"),
])
def test_refusals_for_deletion_protection(text, code):
    assert refusal(text, ("aws_db_instance.db", ("deletion_protection",), "true")).code == code


@pytest.mark.parametrize("shape", ["local.ignored", '["deletion_protection"]', "concat([], [])"])
def test_unreadable_ignore_changes_is_reported_as_unreadable(shape):
    text = DB.replace('"db1"', f'"db1"\n  lifecycle {{\n    ignore_changes = {shape}\n  }}')
    error = refusal(text, ("aws_db_instance.db", ("deletion_protection",), "true"))
    assert error.code == "IGNORED_BY_LIFECYCLE"
    assert error.message == "aws_db_instance.db: lifecycle.ignore_changes could not be read; edit manually."


def test_readable_ignore_changes_of_another_attribute_allows_the_patch():
    text = DB.replace('"db1"', '"db1"\n  lifecycle {\n    ignore_changes = [tags, identifier]\n  }')
    assert "deletion_protection = true" in patch(text, ("aws_db_instance.db", ("deletion_protection",), "true"))


def test_closing_brace_on_attribute_line_refuses():
    text = 'resource "aws_db_instance" "db" {\n  identifier = "db1" }\n'
    assert refusal(text, ("aws_db_instance.db", ("deletion_protection",), "true")).code == \
        "UNSUPPORTED_TERRAFORM_STRUCTURE"


@pytest.mark.parametrize("extra", [
    '  dynamic "point_in_time_recovery" {\n    for_each = []\n    content {}\n  }\n',
    "  point_in_time_recovery = {}\n",
    "  point_in_time_recovery {\n    enabled = false\n  }\n  point_in_time_recovery {\n    enabled = false\n  }\n",
])
def test_nested_shapes_refuse(extra):
    text = f'resource "aws_dynamodb_table" "t" {{\n  name = "t"\n{extra}}}\n'
    error = refusal(text, ("aws_dynamodb_table.t", ("point_in_time_recovery", "enabled"), "true"))
    assert error.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_conflicting_values_refuse():
    error = refusal(DB, ("aws_db_instance.db", ("backup_retention_period",), "7"),
                    ("aws_db_instance.db", ("backup_retention_period",), "14"))
    assert error.code == "CONFLICTING_EDITS"


def test_non_literal_generated_value_is_internal():
    error = refusal(DB, ("aws_db_instance.db", ("deletion_protection",), "var.x"))
    assert error.code == "INTERNAL_ERROR" and error.exit_code == 3


def test_proof_rejects_a_patch_that_changes_anything_else(monkeypatch):
    monkeypatch.setattr("nimbus.hcl_patch._render", lambda requests, indent, unit: [f"{indent}surprise = 1"])
    error = refusal(DB, ("aws_db_instance.db", ("backup_retention_period",), "7"))
    assert error.code == "INTERNAL_ERROR" and error.exit_code == 3


def test_unrelated_blocks_untouched():
    text = DB + '\nresource "aws_db_instance" "other" {\n  identifier = "db2"\n}\n'
    out = patch(text, ("aws_db_instance.db", ("deletion_protection",), "true"))
    assert out.endswith('\nresource "aws_db_instance" "other" {\n  identifier = "db2"\n}\n')


def test_python_hcl2_shape_that_prove_depends_on():
    """`hcl_patch.prove` compares python-hcl2 structures and builds the expected one by hand. If a python-hcl2
    bump changes any of these shapes, the proof would reject every patch (or worse, accept a wrong one): fail
    here, loudly, instead of in a user's run. Fix `hcl_patch.prove`/`_resource_body` for the new shape."""
    import hcl2

    hint = ("python-hcl2 changed its output shape; update hcl_patch.prove/_resource_body/_strip for the new "
            "version (or pin the old one) before merging the dependency bump.")
    document = hcl2.loads('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  versioning {\n    enabled = true\n  }\n}\n')
    (entry,) = document["resource"]
    assert list(entry) == ['"aws_s3_bucket"'], hint  # quoted type key
    assert list(entry['"aws_s3_bucket"']) == ['"b"'], hint  # quoted label key
    body = entry['"aws_s3_bucket"']['"b"']
    assert body["bucket"] == '"x"', hint  # string literals keep their quotes
    assert body["__is_block__"] is True, hint  # every block carries the marker
    assert body["versioning"] == [{"enabled": True, "__is_block__": True}], hint  # nested blocks: list of one dict
    assert hcl2.loads("v = true\n") == {"v": True} and hcl2.loads("v = 7\n") == {"v": 7}, hint
    assert hcl2.loads('v = "a"\n') == {"v": '"a"'}, hint
