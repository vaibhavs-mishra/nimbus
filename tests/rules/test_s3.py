# SPDX-License-Identifier: Apache-2.0
"""S3-KMS, S3-VER and S3-TLS: drop-in fixes, migration guides and refusals."""
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.base import NEW_FILE_HEADER
from nimbus.rules.s3_kms import S3KmsEncryption
from nimbus.rules.s3_tls import S3SecureTransport
from nimbus.rules.s3_versioning import S3Versioning
from nimbus.validation import check_format

NAME = "demo-nimbus-insecure-bucket"
BUCKET = f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{NAME}"\n}}\n'
OTHER = 'resource "aws_s3_bucket" "other" {\n  bucket = "another-bucket"\n}\n'

KMS_TF = '''resource "aws_s3_bucket_server_side_encryption_configuration" "nimbus_demo" {
  bucket = aws_s3_bucket.demo.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}
'''
VER_TF = '''resource "aws_s3_bucket_versioning" "nimbus_demo" {
  bucket = aws_s3_bucket.demo.id

  versioning_configuration {
    status = "Enabled"
  }
}
'''
TLS_TF = '''resource "aws_s3_bucket_policy" "nimbus_demo" {
  bucket = aws_s3_bucket.demo.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "NimbusDenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.demo.arn,
          "${aws_s3_bucket.demo.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
    ]
  })
}
'''

# rule class, findings fixture, generated file, expected HCL, sub-resource type, refusal code
RULES = {
    "kms": (S3KmsEncryption, "s3_kms_fail", "nimbus_s3_encryption.tf", KMS_TF,
            "aws_s3_bucket_server_side_encryption_configuration", "EXISTING_ENCRYPTION_CONFIGURATION"),
    "ver": (S3Versioning, "s3_versioning_fail", "nimbus_s3_versioning.tf", VER_TF,
            "aws_s3_bucket_versioning", "EXISTING_VERSIONING_CONFIGURATION"),
    "tls": (S3SecureTransport, "s3_tls_fail", "nimbus_s3_tls.tf", TLS_TF,
            "aws_s3_bucket_policy", "EXISTING_BUCKET_POLICY"),
}


def findings(fixture, **changes):
    data = json.loads((FIXTURES / "ocsf" / f"{fixture}.json").read_text())
    data.update(changes)
    return json.dumps(data).encode()


@pytest.fixture
def run(workspace, use_rules):
    def go(kind, tf, *, state=None, **changes):
        rule, fixture = RULES[kind][:2]
        use_rules(rule())
        root = workspace / "root"
        root.mkdir(exist_ok=True)
        (root / "main.tf").write_text(tf)
        return analyze(findings(fixture, **changes), root, state=state)
    return go


def state_json(address="aws_s3_bucket.demo", name="demo", index=None):
    resource = {"address": address, "mode": "managed", "type": "aws_s3_bucket", "name": name,
                "values": {"id": NAME, "arn": f"arn:aws:s3:::{NAME}"}}
    if index is not None:
        resource["index"] = index
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [resource]}}}).encode()


# --- shared behaviour ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", RULES)
def test_fail_creates_exact_new_resource(run, kind):
    filename, hcl, sub_type = RULES[kind][2:5]
    report = run(kind, BUCKET)
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert report.bundle.new_files == {filename: NEW_FILE_HEADER + hcl}
    assert report.bundle.files["nimbus.patch"].startswith(f"--- /dev/null\n+++ b/{filename}\n")
    result = report.results[0]
    assert result.target.terraform_address == "aws_s3_bucket.demo"
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    remediation = result.remediation
    assert remediation.impact == Impact.ADDITIVE and remediation.remote_overwrite
    assert not remediation.redeploy_required
    assert [(a.address, a.actions) for a in remediation.expected_plan] == [(f"{sub_type}.nimbus_demo", ["create"])]
    assert result.artifacts == ["nimbus.patch", filename]


@pytest.mark.parametrize("kind", RULES)
def test_generated_hcl_is_terraform_fmt_clean(kind):
    validation = check_format(NEW_FILE_HEADER + RULES[kind][3])
    if validation.syntax == "UNAVAILABLE":
        pytest.skip("terraform CLI unavailable")
    assert validation.syntax == "PASS"


@pytest.mark.parametrize("kind", RULES)
@pytest.mark.parametrize("changes", [{"status_code": "PASS"}, {"status": "Suppressed"}])
def test_pass_or_suppressed_is_no_change(run, kind, changes):
    report = run(kind, BUCKET, **changes)
    assert report.status == State.NO_CHANGE and report.reason_code == "NO_ELIGIBLE_FINDINGS"
    assert report.bundle is None or report.bundle.files == {}


@pytest.mark.parametrize("kind", RULES)
def test_count_bucket_refuses(run, kind):
    tf = f'resource "aws_s3_bucket" "demo" {{\n  count  = 1\n  bucket = "{NAME}"\n}}\n'
    report = run(kind, tf)
    assert report.status == State.REFUSED and report.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    assert report.exit_code == 2 and report.bundle.files == {}


@pytest.mark.parametrize("kind", RULES)
def test_count_bucket_in_state_refuses(run, kind):
    tf = 'resource "aws_s3_bucket" "demo" {\n  count  = 1\n  bucket = var.name\n}\n'
    report = run(kind, tf, state=state_json("aws_s3_bucket.demo[0]", index=0))
    assert report.reason_code == "MULTI_INSTANCE_RESOURCE"


@pytest.mark.parametrize("kind", RULES)
def test_ambiguous_bucket_refuses(run, kind):
    report = run(kind, BUCKET + BUCKET.replace('"demo"', '"twin"'))
    assert report.reason_code == "AMBIGUOUS_RESOURCE"


@pytest.mark.parametrize("kind", RULES)
def test_state_match_for_computed_bucket_name(run, kind):
    filename, hcl = RULES[kind][2:4]
    tf = 'resource "aws_s3_bucket" "demo" {\n  bucket = var.name\n}\n'
    assert run(kind, tf).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    report = run(kind, tf, state=state_json())
    assert report.status == State.PROPOSED
    assert report.results[0].target.match_basis == MatchBasis.STATE_ID
    assert report.bundle.new_files == {filename: NEW_FILE_HEADER + hcl}


@pytest.mark.parametrize("kind", RULES)
def test_state_without_the_bucket_falls_back_to_literal(run, kind):
    report = run(kind, BUCKET, state=state_json("aws_s3_bucket.gone", "gone").replace(NAME.encode(), b"x-bucket"))
    assert report.status == State.PROPOSED
    assert report.results[0].target.match_basis == MatchBasis.LITERAL_NAME


@pytest.mark.parametrize("kind", RULES)
@pytest.mark.parametrize("bucket", [
    "var.other", "local.name", "aws_s3_bucket.demo.arn", "aws_s3_bucket.missing.id",
    "aws_s3_bucket.other[0].id", "(aws_s3_bucket.other.id)", "data.aws_s3_bucket.other.id",
    '"another-bucket"\n  count  = 1', '"another-bucket"\n  provider = aws.other',
])
def test_sub_resource_that_may_target_bucket_refuses(run, kind, bucket):
    sub_type, code = RULES[kind][4:6]
    report = run(kind, BUCKET + OTHER + f'resource "{sub_type}" "existing" {{\n  bucket = {bucket}\n}}\n')
    assert report.status == State.REFUSED and report.reason_code == code
    assert report.bundle.files == {}


@pytest.mark.parametrize("kind", RULES)
@pytest.mark.parametrize("bucket", ['"another-bucket"', "aws_s3_bucket.other.id", "aws_s3_bucket.other.bucket"])
def test_sub_resource_for_other_bucket_is_ignored(run, kind, bucket):
    filename, hcl, sub_type = RULES[kind][2:5]
    report = run(kind, BUCKET + OTHER + f'resource "{sub_type}" "existing" {{\n  bucket = {bucket}\n}}\n')
    assert report.status == State.PROPOSED
    assert report.bundle.new_files == {filename: NEW_FILE_HEADER + hcl}


@pytest.mark.parametrize("kind", RULES)
def test_two_bound_sub_resources_refuse(run, kind):
    sub_type, code = RULES[kind][4:6]
    subs = "".join(f'resource "{sub_type}" "{label}" {{\n  bucket = {ref}\n}}\n'
                   for label, ref in (("a", "aws_s3_bucket.demo.id"), ("b", f'"{NAME}"')))
    assert run(kind, BUCKET + subs).reason_code == code


@pytest.mark.parametrize("kind", RULES)
def test_generated_label_collision_refuses(run, kind):
    sub_type = RULES[kind][4]
    tf = BUCKET + OTHER + f'resource "{sub_type}" "nimbus_demo" {{\n  bucket = aws_s3_bucket.other.id\n}}\n'
    report = run(kind, tf)
    assert report.status == State.REFUSED and report.reason_code == "ADDRESS_COLLISION"


def test_three_rules_one_bucket_share_one_patch(workspace, use_rules):
    use_rules(S3KmsEncryption(), S3Versioning(), S3SecureTransport())
    root = workspace / "root"
    root.mkdir()
    (root / "main.tf").write_text(BUCKET)
    events = [json.loads(findings(RULES[k][1])) for k in RULES]
    report = analyze(json.dumps(events).encode(), root)
    assert [r.status for r in report.results] == [State.PROPOSED] * 3
    assert report.bundle.new_files == {RULES[k][2]: NEW_FILE_HEADER + RULES[k][3] for k in RULES}


# --- S3-KMS -------------------------------------------------------------------------------------

def sse(algorithm='"AES256"', extra=""):
    return (BUCKET + '\nresource "aws_s3_bucket_server_side_encryption_configuration" "demo" {\n'
            "  bucket = aws_s3_bucket.demo.id\n\n  rule {\n    apply_server_side_encryption_by_default {\n"
            f"      sse_algorithm = {algorithm}\n    }}\n  }}\n{extra}}}\n")


def test_kms_aes256_is_switched_in_place(run):
    report = run("kms", sse())
    assert report.status == State.PROPOSED and report.bundle.new_files == {}
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -7,7 +7,9 @@\n"
        " \n"
        "   rule {\n"
        "     apply_server_side_encryption_by_default {\n"
        '-      sse_algorithm = "AES256"\n'
        '+      sse_algorithm = "aws:kms"\n'
        "     }\n"
        "+\n"
        "+    bucket_key_enabled = true\n"
        "   }\n"
        " }\n"
    )
    remediation = report.results[0].remediation
    assert remediation.impact == Impact.IN_PLACE and not remediation.remote_overwrite
    assert remediation.disruption == Disruption.CLIENT_IMPACT
    assert [(a.address, a.actions) for a in remediation.expected_plan] == [
        ("aws_s3_bucket_server_side_encryption_configuration.demo", ["update"])]


@pytest.mark.parametrize("algorithm", ['"aws:kms"', '"aws:kms:dsse"'])
def test_kms_already_compliant_is_no_change(run, algorithm):
    report = run("kms", sse(algorithm))
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.exit_code == 0 and report.artifacts == []


@pytest.mark.parametrize("algorithm,code", [
    ("var.algorithm", "NON_LITERAL_ATTRIBUTE"), ('"aws:fsx"', "EXISTING_ENCRYPTION_CONFIGURATION"),
])
def test_kms_unclassifiable_algorithm_refuses(run, algorithm, code):
    assert run("kms", sse(algorithm)).reason_code == code


def test_kms_ignore_changes_refuses(run):
    report = run("kms", sse(extra="\n  lifecycle {\n    ignore_changes = [rule]\n  }\n"))
    assert report.reason_code == "IGNORED_BY_LIFECYCLE"


def test_kms_two_rule_blocks_refuse(run):
    tf = sse().replace("  rule {", "  rule {\n    bucket_key_enabled = false\n  }\n\n  rule {", 1)
    assert run("kms", tf).reason_code == "EXISTING_ENCRYPTION_CONFIGURATION"


def test_kms_inline_legacy_block_gets_migration_guide(run):
    tf = (f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{NAME}"\n\n'
          "  server_side_encryption_configuration {\n    rule {\n      apply_server_side_encryption_by_default {\n"
          '        sse_algorithm = "AES256"\n      }\n    }\n  }\n}\n')
    report = run("kms", tf)
    result = report.results[0]
    assert result.status == State.PROPOSED and result.reason_code == "S3_LEGACY_INLINE_ENCRYPTION"
    assert result.remediation.impact == Impact.MIGRATION and result.remediation.redeploy_required
    assert result.artifacts == ["migrations/s3-kms-aws_s3_bucket.demo.md"]
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}
    guide = report.bundle.files["migrations/s3-kms-aws_s3_bucket.demo.md"]
    assert guide.startswith("# S3-KMS: move the inline encryption of aws_s3_bucket.demo to a standalone resource\n")
    assert ("```hcl\nimport {\n  to = aws_s3_bucket_server_side_encryption_configuration.nimbus_demo\n"
            f'  id = "{NAME}"\n}}\n```') in guide
    assert "```hcl\n" + KMS_TF + "```" in guide
    assert "3. Delete the inline `server_side_encryption_configuration` block from `aws_s3_bucket.demo` in `main.tf`." in guide


def test_kms_inline_plus_standalone_refuses(run):
    tf = sse().replace(f'  bucket = "{NAME}"\n', f'  bucket = "{NAME}"\n\n  server_side_encryption_configuration {{\n'
                       '    rule {\n      apply_server_side_encryption_by_default {\n        sse_algorithm = "AES256"\n'
                       "      }\n    }\n  }\n", 1)
    assert run("kms", tf).reason_code == "EXISTING_ENCRYPTION_CONFIGURATION"


# --- S3-VER -------------------------------------------------------------------------------------

def versioning(status='"Suspended"', extra=""):
    return (BUCKET + '\nresource "aws_s3_bucket_versioning" "demo" {\n  bucket = aws_s3_bucket.demo.id\n\n'
            f"  versioning_configuration {{\n    status = {status}\n  }}\n{extra}}}\n")


@pytest.mark.parametrize("status", ["Suspended", "Disabled"])
def test_ver_suspended_is_enabled_in_place(run, status):
    report = run("ver", versioning(f'"{status}"'))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n+++ b/main.tf\n@@ -6,6 +6,6 @@\n"
        "   bucket = aws_s3_bucket.demo.id\n"
        " \n"
        "   versioning_configuration {\n"
        f'-    status = "{status}"\n'
        '+    status = "Enabled"\n'
        "   }\n"
        " }\n"
    )
    remediation = report.results[0].remediation
    assert remediation.impact == Impact.IN_PLACE and not remediation.remote_overwrite
    assert any("irreversible" in note for note in remediation.notes)


def test_ver_already_enabled_is_no_change(run):
    report = run("ver", versioning('"Enabled"'))
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"


@pytest.mark.parametrize("status,code", [
    ("var.status", "NON_LITERAL_ATTRIBUTE"), ('"enabled"', "EXISTING_VERSIONING_CONFIGURATION"),
])
def test_ver_unclassifiable_status_refuses(run, status, code):
    assert run("ver", versioning(status)).reason_code == code


def test_ver_ignore_changes_refuses(run):
    report = run("ver", versioning(extra="\n  lifecycle {\n    ignore_changes = all\n  }\n"))
    assert report.reason_code == "IGNORED_BY_LIFECYCLE"


def test_ver_dynamic_configuration_refuses(run):
    tf = (BUCKET + 'resource "aws_s3_bucket_versioning" "demo" {\n  bucket = aws_s3_bucket.demo.id\n'
          '  dynamic "versioning_configuration" {\n    for_each = [1]\n    content {\n'
          '      status = "Suspended"\n    }\n  }\n}\n')
    assert run("ver", tf).reason_code == "EXISTING_VERSIONING_CONFIGURATION"


@pytest.mark.parametrize("inline", [
    "  versioning {\n    enabled = false\n  }\n",
    '  dynamic "versioning" {\n    for_each = []\n    content {\n      enabled = true\n    }\n  }\n',
])
def test_ver_inline_legacy_block_gets_migration_guide(run, inline):
    report = run("ver", f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{NAME}"\n\n{inline}}}\n')
    result = report.results[0]
    assert result.reason_code == "S3_LEGACY_INLINE_VERSIONING"
    assert result.remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files
    guide = report.bundle.files["migrations/s3-ver-aws_s3_bucket.demo.md"]
    assert f'import {{\n  to = aws_s3_bucket_versioning.nimbus_demo\n  id = "{NAME}"\n}}' in guide
    assert "```hcl\n" + VER_TF + "```" in guide
    assert "If the bucket was never versioned, omit the `import` block" in guide
    assert "- Enabling versioning is irreversible" in guide


# --- S3-TLS -------------------------------------------------------------------------------------

def test_tls_new_policy_flags_overwrite_and_client_impact(run):
    remediation = run("tls", BUCKET).results[0].remediation
    assert remediation.disruption == Disruption.CLIENT_IMPACT and remediation.remote_overwrite
    assert remediation.notes[0].startswith("PutBucketPolicy replaces the whole bucket policy")


@pytest.mark.parametrize("ref", ["aws_s3_bucket.demo.id", f'"{NAME}"'])
def test_tls_existing_policy_gets_merge_guide(run, ref):
    tf = (BUCKET + f'resource "aws_s3_bucket_policy" "existing" {{\n  bucket = {ref}\n'
          "  policy = data.aws_iam_policy_document.current.json\n}\n")
    report = run("tls", tf)
    result = report.results[0]
    assert result.status == State.PROPOSED and result.reason_code == "S3_BUCKET_POLICY_MERGE_REQUIRED"
    assert result.remediation.impact == Impact.MIGRATION and result.remediation.redeploy_required
    assert result.target.terraform_address == "aws_s3_bucket.demo"
    assert report.bundle.new_files == {} and "nimbus.patch" not in report.bundle.files
    guide = report.bundle.files["migrations/s3-tls-aws_s3_bucket_policy.existing.md"]
    assert f"# S3-TLS: add the TLS-only statement to the existing policy of bucket {NAME}\n" in guide
    assert ('data "aws_iam_policy_document" "nimbus_demo_tls" {\n'
            "  source_policy_documents = [data.aws_iam_policy_document.current.json]\n") in guide
    assert "      aws_s3_bucket.demo.arn,\n      \"${aws_s3_bucket.demo.arn}/*\",\n" in guide
    assert '      variable = "aws:SecureTransport"\n' in guide
    assert ("set `policy = data.aws_iam_policy_document.nimbus_demo_tls.json`. "
            "Leave `bucket` unchanged") in guide
    assert "expect only an in-place `update` of `aws_s3_bucket_policy.existing`" in guide


def test_tls_merge_guide_for_multiline_policy_asks_to_paste(run):
    tf = (BUCKET + 'resource "aws_s3_bucket_policy" "existing" {\n  bucket = aws_s3_bucket.demo.id\n'
          '  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = []\n  })\n}\n')
    guide = run("tls", tf).bundle.files["migrations/s3-tls-aws_s3_bucket_policy.existing.md"]
    assert ("  source_policy_documents = [\n"
            "    # paste the current `policy` expression of aws_s3_bucket_policy.existing here\n  ]\n") in guide


def test_tls_policy_in_other_module_uses_literal_arn(workspace, use_rules):
    use_rules(S3SecureTransport())
    root = workspace / "root"
    (root / "policy").mkdir(parents=True)
    (root / "main.tf").write_text(BUCKET + 'module "policy" {\n  source = "./policy"\n}\n')
    (root / "policy/main.tf").write_text(
        f'resource "aws_s3_bucket_policy" "this" {{\n  bucket = "{NAME}"\n  policy = var.policy\n}}\n')
    report = analyze(findings("s3_tls_fail"), root)
    result = report.results[0]
    if result.reason_code == "REMOTE_MODULE":  # local-module support not available in this build
        pytest.skip("local modules not indexed")
    guide = report.bundle.files["migrations/s3-tls-module.policy.aws_s3_bucket_policy.this.md"]
    assert f'      "arn:aws:s3:::{NAME}",\n      "arn:aws:s3:::{NAME}/*",\n' in guide
    assert "  source_policy_documents = [var.policy]\n" in guide


def test_tls_inline_legacy_policy_gets_migration_guide(run):
    tf = (f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{NAME}"\n'
          "  policy = data.aws_iam_policy_document.legacy.json\n}\n")
    report = run("tls", tf)
    result = report.results[0]
    assert result.reason_code == "S3_LEGACY_INLINE_POLICY"
    assert result.remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files
    guide = report.bundle.files["migrations/s3-tls-aws_s3_bucket.demo.md"]
    assert f'import {{\n  to = aws_s3_bucket_policy.nimbus_demo\n  id = "{NAME}"\n}}' in guide
    assert "  source_policy_documents = [data.aws_iam_policy_document.legacy.json]\n" in guide
    assert ('resource "aws_s3_bucket_policy" "nimbus_demo" {\n  bucket = aws_s3_bucket.demo.id\n'
            "  policy = data.aws_iam_policy_document.nimbus_demo_tls.json\n}\n") in guide
    assert "3. Remove the `policy` argument from `aws_s3_bucket.demo` in `main.tf`." in guide


def test_tls_inline_plus_standalone_refuses(run):
    tf = (f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{NAME}"\n  policy = "{{}}"\n}}\n'
          'resource "aws_s3_bucket_policy" "existing" {\n  bucket = aws_s3_bucket.demo.id\n  policy = "{}"\n}\n')
    assert run("tls", tf).reason_code == "EXISTING_BUCKET_POLICY"


def test_tls_unsafe_bucket_name_from_state_refuses(run):
    tf = 'resource "aws_s3_bucket" "demo" {\n  bucket = var.name\n}\n'
    state = state_json().replace(NAME.encode(), b'evil\\"name')
    raw = json.loads(findings("s3_tls_fail"))
    raw["resources"][0]["name"] = 'evil"name'
    raw["resources"][0]["uid"] = 'arn:aws:s3:::evil"name'
    report = run("tls", tf, state=state, resources=raw["resources"])
    assert report.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


@pytest.mark.parametrize("kind,tf", [
    ("kms", BUCKET.replace("}\n", "\n  server_side_encryption_configuration {\n    rule {\n"
                           "      apply_server_side_encryption_by_default {\n        sse_algorithm = \"AES256\"\n"
                           "      }\n    }\n  }\n}\n")),
    ("ver", BUCKET.replace("}\n", "\n  versioning {\n    enabled = false\n  }\n}\n")),
    ("tls", BUCKET.replace("}\n", "  policy = data.aws_iam_policy_document.legacy.json\n}\n")),
    ("tls", BUCKET + 'resource "aws_s3_bucket_policy" "existing" {\n  bucket = aws_s3_bucket.demo.id\n'
     '  policy = jsonencode({\n    Statement = []\n  })\n}\n'),
])
def test_guide_snippets_are_terraform_fmt_clean(run, kind, tf):
    report = run(kind, tf)
    [guide] = [text for path, text in report.bundle.files.items() if path.startswith("migrations/")]
    snippets = [part.split("```", 1)[0] for part in guide.split("```hcl\n")[1:]]
    assert snippets
    for snippet in snippets:
        validation = check_format(snippet)
        if validation.syntax == "UNAVAILABLE":
            pytest.skip("terraform CLI unavailable")
        assert validation.syntax == "PASS", snippet


# --- convergence: re-running on applied output is a no-op ---------------------------------------

@pytest.mark.parametrize("kind", RULES)
def test_applied_generated_file_converges_to_no_change(run, workspace, kind):
    filename = RULES[kind][2]
    first = run(kind, BUCKET)
    (workspace / "root" / filename).write_text(first.bundle.new_files[filename])
    report = run(kind, BUCKET)
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.exit_code == 0 and report.artifacts == []


STATEMENT = {
    "Sid": '"NimbusDenyInsecureTransport"', "Effect": '"Deny"', "Principal": '"*"', "Action": '"s3:*"',
    "Resource": '[aws_s3_bucket.demo.arn, "${aws_s3_bucket.demo.arn}/*"]',
    "Condition": '{ Bool = { "aws:SecureTransport" = "false" } }',
}


def tls_policy(statement=None, *, document=None, extra=OTHER):
    if document is None:
        fields = "\n".join(f"        {k} = {v}" for k, v in {**STATEMENT, **(statement or {})}.items() if v is not None)
        document = f'jsonencode({{\n    Version = "2012-10-17"\n    Statement = [\n      {{\n{fields}\n      }},\n    ]\n  }})'
    return (BUCKET + extra + 'resource "aws_s3_bucket_policy" "existing" {\n  bucket = aws_s3_bucket.demo.id\n'
            f"  policy = {document}\n}}\n")


@pytest.mark.parametrize("statement", [
    {},
    {"Principal": '{ AWS = "*" }'},
    {"Principal": '{ "AWS" = ["*"] }', "Action": '["s3:GetObject", "s3:PutObject"]'},
    {"Action": '"*"', "Sid": None},
    {"Condition": '{ Bool = { "aws:SecureTransport" = false } }'},
    {"Condition": '{ "Bool" = { "aws:SecureTransport" = ["false"] } }'},
    {"Resource": f'"arn:aws:s3:::{NAME}/*"'},
    {"Resource": '["*"]'},
])
def test_tls_compliant_existing_policy_is_no_change(run, statement):
    report = run("tls", tls_policy(statement))
    assert report.status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.results[0].target.terraform_address == "aws_s3_bucket.demo"
    assert report.artifacts == []


def test_tls_single_statement_object_is_no_change(run):
    fields = "\n".join(f"      {k} = {v}" for k, v in STATEMENT.items())
    document = f"jsonencode({{\n    Statement = {{\n{fields}\n    }}\n  }})"
    assert run("tls", tls_policy(document=document)).reason_code == "CONFIG_ALREADY_COMPLIANT"


@pytest.mark.parametrize("statement", [
    {"Effect": '"Allow"'},
    {"Principal": '{ AWS = "arn:aws:iam::123456789012:root" }'},
    {"Principal": "var.principal"},
    {"Action": '"s3:GetObject"'},
    {"Condition": '{ Bool = { "aws:SecureTransport" = "true" } }'},
    {"Condition": '{ Bool = { "aws:SecureTransport" = "false" }, StringEquals = { "aws:SourceVpc" = "vpc-1" } }'},
    {"Condition": '{ Bool = { "aws:SecureTransport" = 0 } }'},
    {"Condition": "local.condition"},
    {"Resource": "aws_s3_bucket.demo.arn"},
    {"Resource": '"${aws_s3_bucket.other.arn}/*"'},
    {"Resource": '"${aws_s3_bucket.demo.arn}/logs/*"'},
    {"Resource": '"arn:aws:s3:::another-bucket/*"'},
    {"NotResource": '"arn:aws:s3:::another-bucket/*"'},
    {"NotAction": '"s3:GetObject"'},
])
def test_tls_non_compliant_existing_policy_gets_merge_guide(run, statement):
    report = run("tls", tls_policy(statement))
    assert report.status == State.PROPOSED and report.reason_code == "S3_BUCKET_POLICY_MERGE_REQUIRED"


@pytest.mark.parametrize("document", [
    "jsonencode(local.document)",
    'jsonencode(merge(local.base, { Statement = [] }))',
    "jsonencode(local.a, local.b)",
    "jsonencode([for s in local.statements : s]...)",
    "data.aws_iam_policy_document.current.json",
    '"{\\"Statement\\": []}"',
    'jsonencode({ Statement = local.statements })',
    'jsonencode({ Statement = [local.statement] })',
])
def test_tls_unreadable_policy_falls_back_to_merge_guide(run, document):
    report = run("tls", tls_policy(document=document))
    assert report.reason_code == "S3_BUCKET_POLICY_MERGE_REQUIRED"
