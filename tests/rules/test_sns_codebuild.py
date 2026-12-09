# SPDX-License-Identifier: Apache-2.0
"""SNS-ENC and CB-S3ENC: patches, no-ops, refusals, state matching, modules and convergence."""
import copy
import json

import pytest

from conftest import FIXTURES
from nimbus.engine import analyze
from nimbus.models import Disruption, Impact, MatchBasis, State
from nimbus.rules.codebuild import CodeBuildS3LogsEncryption
from nimbus.rules.sns import SnsEncryption

EVENTS = json.loads((FIXTURES / "ocsf" / "v06_sns_codebuild_fail.json").read_text())
SNS_CODE = "sns_topics_kms_encryption_at_rest_enabled"
CB_CODE = "codebuild_project_s3_logs_encrypted"
SNS_ARN = "arn:aws:sns:us-east-1:123456789012:alerts-topic"
CB_ARN = "arn:aws:codebuild:us-east-1:123456789012:project/build-app"


@pytest.fixture(autouse=True)
def rules(use_rules):
    use_rules(SnsEncryption(), CodeBuildS3LogsEncryption())


def event(code, name=None, **fields):
    found = copy.deepcopy(next(e for e in EVENTS if e["metadata"]["event_code"] == code))
    if name is not None:
        found["resources"][0]["name"] = name
    found.update(fields)
    return found


def run(root, *events, state=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state)


def make_root(workspace, files):
    root = workspace / "root"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def only(report):
    assert len(report.results) == 1
    return report.results[0]


def state_of(address, rid, arn):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": kind, "name": name, "values": {"id": rid, "arn": arn}},
    ]}}}).encode()


def module_state(module, address, rid, arn):
    kind, name = address.split(".")
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": module,
        "resources": [{"address": f"{module}.{address}", "mode": "managed", "type": kind, "name": name,
                       "values": {"id": rid, "arn": arn}}],
    }]}}}).encode()


# --- SNS-ENC ------------------------------------------------------------------------------------------

def topic(body='  name = "alerts-topic"\n', label="alerts"):
    return f'resource "aws_sns_topic" "{label}" {{\n{body}}}\n'


def test_sns_absent_key_is_inserted(workspace):
    report = run(make_root(workspace, {"main.tf": topic()}), event(SNS_CODE))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -1,3 +1,5 @@\n"
        ' resource "aws_sns_topic" "alerts" {\n'
        '   name = "alerts-topic"\n'
        "+\n"
        '+  kms_master_key_id = "alias/aws/sns"\n'
        " }\n"
    )
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "SNS_TOPIC_UNENCRYPTED"
    assert result.target.match_basis == MatchBasis.LITERAL_NAME
    remediation = result.remediation
    assert remediation.impact == Impact.IN_PLACE and remediation.disruption == Disruption.CLIENT_IMPACT
    assert not remediation.remote_overwrite
    assert any("alias/aws/sns" in n and "CloudWatch" in n for n in remediation.notes)


def test_sns_empty_key_is_replaced(workspace):
    report = run(make_root(workspace, {"main.tf": topic('  name              = "alerts-topic"\n  kms_master_key_id = ""\n')}),
                 event(SNS_CODE))
    patch = report.bundle.files["nimbus.patch"]
    assert '-  kms_master_key_id = ""\n+  kms_master_key_id = "alias/aws/sns"\n' in patch


def test_sns_fifo_topic_name_matches_with_suffix(workspace):
    root = make_root(workspace, {"main.tf": topic('  name       = "orders.fifo"\n  fifo_topic = true\n')})
    report = run(root, event(SNS_CODE, name="orders.fifo"))
    assert only(report).status == State.PROPOSED
    assert 'kms_master_key_id = "alias/aws/sns"' in report.bundle.files["nimbus.patch"]


@pytest.mark.parametrize("key", ['"alias/aws/sns"', '"arn:aws:kms:us-east-1:123456789012:key/abc"', '"alias/mine"'])
def test_sns_user_chosen_key_is_kept(workspace, key):
    root = make_root(workspace, {"main.tf": topic(f'  name              = "alerts-topic"\n  kms_master_key_id = {key}\n')})
    report = run(root, event(SNS_CODE))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_sns_expression_key_refused(workspace):
    root = make_root(workspace, {"main.tf": topic('  name              = "alerts-topic"\n  kms_master_key_id = var.key\n')})
    report = run(root, event(SNS_CODE))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


def test_sns_lifecycle_ignore_refused(workspace):
    body = '  name = "alerts-topic"\n\n  lifecycle {\n    ignore_changes = [kms_master_key_id]\n  }\n'
    report = run(make_root(workspace, {"main.tf": topic(body)}), event(SNS_CODE))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_sns_count_refused(workspace):
    body = '  count = 2\n  name  = "alerts-topic"\n'
    report = run(make_root(workspace, {"main.tf": topic(body)}), event(SNS_CODE))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_sns_state_matches_a_prefixed_topic_by_arn(workspace):
    arn = "arn:aws:sns:us-east-1:123456789012:alerts-2026"
    root = make_root(workspace, {"main.tf": topic('  name_prefix = "alerts-"\n')})
    found = event(SNS_CODE, name="alerts-2026")
    found["resources"][0]["uid"] = arn
    report = run(root, found, state=state_of("aws_sns_topic.alerts", arn, arn))
    assert only(report).status == State.PROPOSED and only(report).target.match_basis == MatchBasis.STATE_ID
    assert 'kms_master_key_id = "alias/aws/sns"' in report.bundle.files["nimbus.patch"]


@pytest.mark.parametrize("body", ['  name_prefix = "alerts-"\n', "  name = var.topic_name\n"])
def test_sns_unnameable_topic_cannot_be_matched_without_state(workspace, body):
    """A prefix/computed name could be the failing topic, so the literal one is not patched either."""
    text = topic(body, "other") + topic()
    report = run(make_root(workspace, {"main.tf": text}), event(SNS_CODE))
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_sns_state_id_must_match_exactly(workspace):
    root = make_root(workspace, {"main.tf": topic('  name_prefix = "alerts-"\n')})
    other = "arn:aws:sns:us-east-1:123456789012:alerts-other"
    report = run(root, event(SNS_CODE), state=state_of("aws_sns_topic.alerts", other, other))
    result = only(report)
    assert result.status == State.REFUSED and result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    assert report.bundle.files == {}


def test_sns_state_match_by_arn_patches_the_declared_topic(workspace):
    root = make_root(workspace, {"main.tf": topic('  name = "alerts-topic"\n')})
    report = run(root, event(SNS_CODE), state=state_of("aws_sns_topic.alerts", SNS_ARN, SNS_ARN))
    assert only(report).target.match_basis == MatchBasis.STATE_ID
    assert only(report).status == State.PROPOSED


def test_sns_no_matching_topic(workspace):
    report = run(make_root(workspace, {"main.tf": topic('  name = "other"\n')}), event(SNS_CODE))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_sns_ambiguous_names(workspace):
    root = make_root(workspace, {"main.tf": topic() + "\n" + topic(label="twin")})
    report = run(root, event(SNS_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_sns_convergence(workspace):
    root = make_root(workspace, {"main.tf": topic()})
    assert only(run(root, event(SNS_CODE))).status == State.PROPOSED
    (root / "main.tf").write_text(topic('  name              = "alerts-topic"\n'
                                        '  kms_master_key_id = "alias/aws/sns"\n'))
    again = run(root, event(SNS_CODE))
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_sns_module_called_once_is_patched_in_the_module_file(workspace):
    root = make_root(workspace, {
        "main.tf": 'module "alerts" {\n  source = "./modules/topic"\n}\n',
        "modules/topic/main.tf": topic(),
    })
    report = run(root, event(SNS_CODE))
    assert only(report).status == State.PROPOSED and only(report).target.terraform_address == \
        "module.alerts.aws_sns_topic.alerts"
    assert "+++ b/modules/topic/main.tf" in report.bundle.files["nimbus.patch"]


def test_sns_module_called_twice_gets_a_guide_not_a_patch(workspace):
    root = make_root(workspace, {
        "main.tf": ('module "a" {\n  source = "./modules/topic"\n}\n\n'
                    'module "b" {\n  source = "./modules/topic"\n}\n'),
        "modules/topic/main.tf": topic(),
    })
    report = run(root, event(SNS_CODE), state=module_state("module.a", "aws_sns_topic.alerts", SNS_ARN, SNS_ARN))
    result = only(report)
    assert (result.status, result.reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert result.remediation.impact == Impact.MIGRATION and "nimbus.patch" not in report.bundle.files


# --- CB-S3ENC -----------------------------------------------------------------------------------------

def project(logs, extra="", label="app"):
    return (f'resource "aws_codebuild_project" "{label}" {{\n  name = "build-app"\n{extra}\n'
            f'{logs}}}\n')


S3_TRUE = ('  logs_config {\n    s3_logs {\n      status              = "ENABLED"\n'
           '      encryption_disabled = true\n    }\n  }\n')


def s3_with(line):
    return f'  logs_config {{\n    s3_logs {{\n      status = "ENABLED"\n{line}    }}\n  }}\n'


def test_cb_true_is_rewritten_to_false(workspace):
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE)}), event(CB_CODE))
    assert report.bundle.files["nimbus.patch"] == (
        "--- a/main.tf\n"
        "+++ b/main.tf\n"
        "@@ -4,7 +4,7 @@\n"
        "   logs_config {\n"
        "     s3_logs {\n"
        '       status              = "ENABLED"\n'
        "-      encryption_disabled = true\n"
        "+      encryption_disabled = false\n"
        "     }\n"
        "   }\n"
        " }\n"
    )
    result = only(report)
    assert result.status == State.PROPOSED and result.reason_code == "CODEBUILD_S3_LOGS_UNENCRYPTED"
    assert result.remediation.impact == Impact.IN_PLACE and result.remediation.disruption == Disruption.NONE
    assert result.target.match_basis == MatchBasis.LITERAL_NAME


def test_cb_custom_encryption_key_is_client_impact(workspace):
    extra = '  encryption_key = "arn:aws:kms:us-east-1:123456789012:key/abc"\n'
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE, extra)}), event(CB_CODE))
    result = only(report)
    assert result.remediation.disruption == Disruption.CLIENT_IMPACT
    assert any("service role" in note and "key" in note for note in result.remediation.notes)


def test_cb_expression_encryption_key_is_still_client_impact(workspace):
    extra = "  encryption_key = aws_kms_key.logs.arn\n"
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE, extra)}), event(CB_CODE))
    assert only(report).remediation.disruption == Disruption.CLIENT_IMPACT


def test_cb_false_is_already_compliant(workspace):
    root = make_root(workspace, {"main.tf": project(s3_with("      encryption_disabled = false\n"))})
    report = run(root, event(CB_CODE))
    assert only(report).status == State.NO_CHANGE and report.reason_code == "CONFIG_ALREADY_COMPLIANT"
    assert report.bundle.files == {}


def test_cb_absent_attribute_is_drift(workspace):
    """The provider default (false) passes, so a FAIL means the live project differs from Terraform."""
    report = run(make_root(workspace, {"main.tf": project(s3_with(""))}), event(CB_CODE))
    assert only(report).reason_code == "DRIFT_DETECTED" and report.bundle.files == {}
    assert "encryption_disabled" in only(report).message


@pytest.mark.parametrize("line", ["      encryption_disabled = var.off\n", '      encryption_disabled = "true"\n'])
def test_cb_non_boolean_value_refused(workspace, line):
    report = run(make_root(workspace, {"main.tf": project(s3_with(line))}), event(CB_CODE))
    assert only(report).reason_code == "NON_LITERAL_ATTRIBUTE" and report.bundle.files == {}


@pytest.mark.parametrize("logs", [
    "",
    '  logs_config {\n    cloudwatch_logs {\n      status = "ENABLED"\n    }\n  }\n',
    S3_TRUE + S3_TRUE,
    '  logs_config {\n    s3_logs {\n      encryption_disabled = true\n    }\n\n'
    '    s3_logs {\n      encryption_disabled = true\n    }\n  }\n',
])
def test_cb_blocks_must_exist_exactly_once(workspace, logs):
    report = run(make_root(workspace, {"main.tf": project(logs)}), event(CB_CODE))
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_cb_dynamic_s3_logs_refused(workspace):
    logs = ('  logs_config {\n    dynamic "s3_logs" {\n      for_each = var.logs\n      content {\n'
            '        encryption_disabled = true\n      }\n    }\n  }\n')
    report = run(make_root(workspace, {"main.tf": project(logs)}), event(CB_CODE))
    assert only(report).reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE" and report.bundle.files == {}


def test_cb_lifecycle_ignore_logs_config_refused(workspace):
    extra = "  lifecycle {\n    ignore_changes = [logs_config]\n  }\n"
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE, extra)}), event(CB_CODE))
    assert only(report).reason_code == "IGNORED_BY_LIFECYCLE" and report.bundle.files == {}


def test_cb_count_refused(workspace):
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE, "  count = 2\n")}), event(CB_CODE))
    assert only(report).status == State.REFUSED and report.bundle.files == {}


def test_cb_no_matching_project(workspace):
    report = run(make_root(workspace, {"main.tf": project(S3_TRUE)}), event(CB_CODE, name="other-app"))
    assert only(report).reason_code == "NO_MATCHING_RESOURCE" and report.bundle.files == {}


def test_cb_ambiguous_names(workspace):
    root = make_root(workspace, {"main.tf": project(S3_TRUE) + "\n" + project(S3_TRUE, label="twin")})
    report = run(root, event(CB_CODE))
    assert only(report).reason_code == "AMBIGUOUS_RESOURCE" and report.bundle.files == {}


def test_cb_state_match_by_arn(workspace):
    text = project(S3_TRUE).replace('name = "build-app"', 'name = "${var.env}-app"')
    report = run(make_root(workspace, {"main.tf": text}), event(CB_CODE),
                 state=state_of("aws_codebuild_project.app", "build-app", CB_ARN))
    assert only(report).target.match_basis == MatchBasis.STATE_ID and only(report).status == State.PROPOSED


def test_cb_state_id_must_match_exactly(workspace):
    text = project(S3_TRUE).replace('name = "build-app"', 'name = "${var.env}-app"')
    other = "arn:aws:codebuild:us-east-1:123456789012:project/build-app-2"
    report = run(make_root(workspace, {"main.tf": text}), event(CB_CODE),
                 state=state_of("aws_codebuild_project.app", "build-app-2", other))
    result = only(report)
    assert result.status == State.REFUSED and result.reason_code == "UNSUPPORTED_TERRAFORM_STRUCTURE"
    assert report.bundle.files == {}


def test_cb_convergence(workspace):
    root = make_root(workspace, {"main.tf": project(S3_TRUE)})
    first = run(root, event(CB_CODE))
    assert only(first).status == State.PROPOSED
    (root / "main.tf").write_text(project(S3_TRUE.replace("= true", "= false")))
    again = run(root, event(CB_CODE))
    assert only(again).status == State.NO_CHANGE and again.reason_code == "CONFIG_ALREADY_COMPLIANT"


def test_cb_module_called_once_is_patched_in_the_module_file(workspace):
    root = make_root(workspace, {
        "main.tf": 'module "ci" {\n  source = "./modules/ci"\n}\n',
        "modules/ci/main.tf": project(S3_TRUE),
    })
    report = run(root, event(CB_CODE))
    assert only(report).status == State.PROPOSED
    assert "+++ b/modules/ci/main.tf" in report.bundle.files["nimbus.patch"]


def test_cb_module_called_twice_gets_a_guide_not_a_patch(workspace):
    root = make_root(workspace, {
        "main.tf": 'module "a" {\n  source = "./modules/ci"\n}\n\nmodule "b" {\n  source = "./modules/ci"\n}\n',
        "modules/ci/main.tf": project(S3_TRUE),
    })
    report = run(root, event(CB_CODE), state=module_state("module.a", "aws_codebuild_project.app", "build-app", CB_ARN))
    assert (only(report).status, only(report).reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert only(report).remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files


def test_both_rules_on_the_bundled_fixture_converge(workspace):
    root = "fixtures/terraform/v06_sns_codebuild"
    first = run(root, event(SNS_CODE), event(CB_CODE))
    assert [r.status for r in first.results] == [State.PROPOSED, State.PROPOSED]
    patch = first.bundle.files["nimbus.patch"]
    assert 'kms_master_key_id = "alias/aws/sns"' in patch and "+      encryption_disabled = false" in patch
