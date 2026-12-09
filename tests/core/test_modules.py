# SPDX-License-Identifier: Apache-2.0
"""Local module following: containment, depth, budget, multiplicity and refusal codes."""
import json
import os
import re

import pytest

from nimbus.engine import analyze
from nimbus.errors import NimbusError
from nimbus.models import Impact, MatchBasis, State
from nimbus.rules.base import PerFindingRule, SetAttribute, target_of
from nimbus.rules.s3_public_access import S3PublicAccessBlock
from nimbus.terraform_reader import MAX_MODULE_INSTANCES, index_root

PAB = "s3_bucket_level_public_access_block"
FAKE = "fake_db_check"
BIG = "# " + "x" * (900 * 1024) + "\n"


def event(name, check=PAB, uid=None):
    resource = {"name": name, **({"uid": uid} if uid else {})}
    return {"class_uid": 2004, "metadata": {"event_code": check}, "status_code": "FAIL", "resources": [resource]}


def run(root, *events, state=None):
    return analyze(json.dumps(list(events)).encode(), root, state=state)


def make(base, files):
    for path, text in files.items():
        target = base / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return base


def state_json(module, resource_address, resource_type, ident):
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"child_modules": [{
        "address": module,
        "resources": [{"address": resource_address, "mode": "managed", "type": resource_type,
                       "name": resource_address.rsplit(".", 1)[1], "values": {"id": ident}}],
    }]}}}).encode()


class EnableDeletionProtection(PerFindingRule):
    """Tiny fake: the finding's resource name is the Terraform address."""
    rule_id = "FAKE-DEL"
    title = "fake"
    check_ids = frozenset({FAKE})

    def remediate(self, finding, ctx):
        db = ctx.index.by_address(finding.resource_name)
        return self.proposed((finding,), target_of(db, MatchBasis.STATE_ID), Impact.IN_PLACE, "FAKE_FIX", "fake",
                             edits=(SetAttribute(db, ("deletion_protection",), "true"),))


def call(index, address):
    return next(m for m in index.module_calls if m.address == address)


def test_local_module_followed_once(workspace):
    index = index_root("fixtures/terraform/modules_local")
    bucket = index.by_address("module.storage.aws_s3_bucket.logs")
    assert (bucket.module_path, bucket.directory, bucket.source_file) == (
        ("storage",), "modules/storage", "modules/storage/main.tf")
    assert list(index.sources) == ["main.tf", "modules/storage/main.tf"]
    assert dict(index.directory_instances) == {"": 1, "modules/storage": 1}
    storage, registry = call(index, "module.storage"), call(index, "module.registry")
    assert (storage.target_directory, storage.skip_reason, storage.remote) == ("modules/storage", None, False)
    assert registry.target_directory is None and registry.remote and registry.refusal_code == "REMOTE_MODULE"
    assert [m.address for m in index.unresolved_modules] == ["module.registry"]


def test_pab_new_file_lands_in_module_dir(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    report = run("fixtures/terraform/modules_local", event("nimbus-module-logs"))
    assert report.status == State.PROPOSED and report.exit_code == 0
    result = report.results[0]
    assert result.target.terraform_address == "module.storage.aws_s3_bucket.logs"
    assert result.target.module_path == "module.storage"
    assert result.target.source_file == "modules/storage/main.tf"
    assert [p.model_dump() for p in result.remediation.expected_plan] == [
        {"address": "module.storage.aws_s3_bucket_public_access_block.nimbus_logs", "actions": ["create"]}]
    assert list(report.bundle.new_files) == ["modules/storage/nimbus_public_access.tf"]
    assert "bucket = aws_s3_bucket.logs.id" in report.bundle.new_files["modules/storage/nimbus_public_access.tf"]
    assert "modules/storage/nimbus_public_access.tf" in report.bundle.files["nimbus.patch"]


def test_in_place_patch_of_single_instance_module(workspace, use_rules):
    use_rules(EnableDeletionProtection())
    root = make(workspace / "root", {
        "main.tf": 'module "db" {\n  source = "./modules/db"\n}\n',
        "modules/db/main.tf": 'resource "aws_db_instance" "this" {\n  identifier = "db-a"\n}\n',
    })
    report = run(root, event("module.db.aws_db_instance.this", FAKE))
    assert report.results[0].status == State.PROPOSED
    assert report.results[0].remediation.impact == Impact.IN_PLACE
    patch = report.bundle.files["nimbus.patch"]
    assert "modules/db/main.tf" in patch and re.search(r"\n\+  deletion_protection += true\n", patch)
    assert report.bundle.new_files == {}


def test_remote_module_refusal(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    report = run("fixtures/terraform/modules_local", event("bucket-owned-by-registry-module"))
    assert report.status == State.REFUSED and report.exit_code == 2
    assert report.reason_code == "REMOTE_MODULE"
    assert "module.registry" in report.message and "module input" in report.message


def test_state_address_in_remote_module(workspace, use_rules):
    use_rules(S3PublicAccessBlock())
    state = state_json("module.registry", "module.registry.aws_s3_bucket.this", "aws_s3_bucket", "remote-bucket")
    report = run("fixtures/terraform/modules_local", event("remote-bucket"), state=state)
    assert report.reason_code == "REMOTE_MODULE"


COUNT_ROOT = {
    "main.tf": 'module "buckets" {\n  source = "./modules/b"\n  count  = 2\n}\n',
    "modules/b/main.tf": 'resource "aws_s3_bucket" "this" {\n  bucket = "looped"\n}\n',
}


def test_count_module_not_followed(workspace, use_rules):
    root = make(workspace / "root", COUNT_ROOT)
    index = index_root(root)
    looped = call(index, "module.buckets")
    assert looped.target_directory is None and "count/for_each" in looped.skip_reason
    assert looped.refusal_code == "MODULE_NOT_FOLLOWED"
    assert index.resources == () and list(index.sources) == ["main.tf", "modules/b/main.tf"]
    assert dict(index.directory_instances) == {"": 1, "modules/b": 2}  # counted, never patched
    use_rules(S3PublicAccessBlock())
    report = run(root, event("looped"))
    assert report.reason_code == "MODULE_NOT_FOLLOWED"
    assert "module.buckets" in report.message and "count/for_each" in report.message


def test_state_address_in_counted_module(workspace, use_rules):
    root = make(workspace / "root", COUNT_ROOT)
    use_rules(S3PublicAccessBlock())
    state = state_json("module.buckets[0]", "module.buckets[0].aws_s3_bucket.this", "aws_s3_bucket", "looped")
    assert run(root, event("looped"), state=state).reason_code == "MODULE_NOT_FOLLOWED"


@pytest.mark.parametrize("source,reason", [
    ("../outside", "leaves the analyzed root"),
    ("./modules/../../outside", "leaves the analyzed root"),
    ("./.terraform/modules/x", "hidden directory"),
    ("./missing", "missing"),
])
def test_unsafe_or_missing_local_source_not_followed(workspace, source, reason):
    make(workspace, {"outside/main.tf": 'resource "aws_s3_bucket" "x" {\n  bucket = "escaped"\n}\n',
                     "root/.terraform/modules/x/main.tf": 'resource "aws_s3_bucket" "x" {}\n'})
    root = make(workspace / "root", {"main.tf": f'module "m" {{\n  source = "{source}"\n}}\n'})
    index = index_root(root)
    module = call(index, "module.m")
    assert module.target_directory is None and reason in module.skip_reason
    assert module.refusal_code == "MODULE_NOT_FOLLOWED"
    assert index.resources == () and list(index.sources) == ["main.tf"]


@pytest.mark.parametrize("contents", [{}, {"README.md": "docs only\n", "vars.tfvars": "x = 1\n"}])
def test_empty_local_module_directory_skips_the_call_like_a_missing_one(workspace, contents):
    root = make(workspace / "root", {
        "main.tf": 'module "m" {\n  source = "./empty"\n}\nresource "aws_s3_bucket" "b" {\n  bucket = "kept"\n}\n',
        **{f"empty/{name}": text for name, text in contents.items()}})
    (root / "empty").mkdir(exist_ok=True)
    index = index_root(root)
    module = call(index, "module.m")
    assert module.target_directory is None and "empty" in module.skip_reason
    assert module.refusal_code == "MODULE_NOT_FOLLOWED"
    assert [r.address for r in index.resources] == ["aws_s3_bucket.b"]


def test_non_literal_source_not_followed(workspace):
    root = make(workspace / "root", {"main.tf": 'module "m" {\n  source = local.path\n}\n'})
    module = call(index_root(root), "module.m")
    assert module.source is None and not module.remote and module.refusal_code == "MODULE_NOT_FOLLOWED"
    assert "not a literal" in module.skip_reason


@pytest.mark.parametrize("link,source", [("modules/link", "./modules/link"), ("mods", "./mods/real")])
def test_symlinked_module_dir_refuses_the_run(workspace, link, source):
    root = make(workspace / "root", {
        "main.tf": f'module "m" {{\n  source = "{source}"\n}}\n',
        "modules/real/main.tf": 'resource "aws_s3_bucket" "x" {\n  bucket = "linked"\n}\n',
    })
    os.symlink(root / ("modules/real" if link == "modules/link" else "modules"), root / link)
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_symlinked_module_file_refused(workspace):
    root = make(workspace / "root", {"main.tf": 'module "m" {\n  source = "./m"\n}\n',
                                     "other.txt": 'resource "aws_s3_bucket" "x" {}\n'})
    (root / "m").mkdir()
    os.symlink(root / "other.txt", root / "m" / "main.tf")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_depth_limit(workspace):
    root = make(workspace / "root", {
        "main.tf": 'module "l1" {\n  source = "./l1"\n}\n',
        "l1/main.tf": 'module "l2" {\n  source = "./l2"\n}\n',
        "l1/l2/main.tf": 'module "l3" {\n  source = "./l3"\n}\n',
        "l1/l2/l3/main.tf": ('resource "aws_s3_bucket" "deep" {\n  bucket = "deep"\n}\n\n'
                             'module "l4" {\n  source = "./l4"\n}\n'),
        "l1/l2/l3/l4/main.tf": 'resource "aws_s3_bucket" "too_deep" {\n  bucket = "too-deep"\n}\n',
    })
    index = index_root(root)
    assert [r.address for r in index.resources] == ["module.l1.module.l2.module.l3.aws_s3_bucket.deep"]
    deepest = call(index, "module.l1.module.l2.module.l3.module.l4")
    assert deepest.target_directory is None and "deeper than 3" in deepest.skip_reason
    assert call(index, "module.l1.module.l2.module.l3").target_directory == "l1/l2/l3"
    assert index.instances("l1/l2/l3/l4") == 2  # evaluated by the unfollowed call, so never patchable


def test_shared_directory_instances_and_nested_multiplicity(workspace):
    root = make(workspace / "root", {
        "main.tf": 'module "a" {\n  source = "./modules/app"\n}\n\nmodule "b" {\n  source = "./modules/app"\n}\n',
        "modules/app/main.tf": ('provider "aws" {\n  alias  = "app"\n  region = "eu-west-1"\n}\n\n'
                                'module "inner" {\n  source = "../lib"\n}\n'),
        "modules/lib/main.tf": 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n',
    })
    index = index_root(root)
    assert dict(index.directory_instances) == {"": 1, "modules/app": 2, "modules/lib": 2}
    assert [r.address for r in index.resources] == ["module.a.module.inner.aws_sqs_queue.q",
                                                    "module.b.module.inner.aws_sqs_queue.q"]
    assert {r.source_file for r in index.resources} == {"modules/lib/main.tf"}
    assert [p.module_path for p in index.providers] == [("a",), ("b",)]
    assert [m.address for m in index.module_calls] == ["module.a", "module.a.module.inner",
                                                       "module.b", "module.b.module.inner"]
    assert list(index.sources) == ["main.tf", "modules/app/main.tf", "modules/lib/main.tf"]


def test_shared_module_becomes_migration(workspace, use_rules):
    use_rules(EnableDeletionProtection())
    index = index_root("fixtures/terraform/modules_shared")
    assert index.instances("modules/db") == 2
    report = run("fixtures/terraform/modules_shared", event("module.orders.aws_db_instance.this", FAKE))
    result = report.results[0]
    assert result.status == State.PROPOSED and result.reason_code == "SHARED_MODULE"
    assert result.remediation.impact == Impact.MIGRATION and result.remediation.redeploy_required
    assert "nimbus.patch" not in report.bundle.files
    assert any(a.startswith("migrations/") for a in result.artifacts)


def test_shared_budget_across_directories(workspace):
    big = {f"{d}/{n}.tf": BIG for d in ("m1", "m2") for n in ("a", "b", "c")}
    root = make(workspace / "root", {
        "main.tf": 'module "one" {\n  source = "./m1"\n}\n\nmodule "two" {\n  source = "./m2"\n}\n', **big})
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "INPUT_TOO_LARGE"


def test_directory_read_once_counts_budget_once(workspace):
    root = make(workspace / "root", {
        "main.tf": 'module "one" {\n  source = "./m1"\n}\n\nmodule "two" {\n  source = "./m1"\n}\n',
        **{f"m1/{n}.tf": BIG for n in ("a", "b", "c")}})
    index = index_root(root)
    assert index.instances("m1") == 2 and len(index.sources) == 4


def test_instance_cap(workspace):
    fanout = 11
    root = make(workspace / "root", {
        "main.tf": "".join(f'module "m{i}" {{\n  source = "./m"\n}}\n' for i in range(fanout)),
        "m/main.tf": "".join(f'module "n{i}" {{\n  source = "../n"\n}}\n' for i in range(10)),
        "n/main.tf": 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n',
    })
    assert fanout * 11 > MAX_MODULE_INSTANCES
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


@pytest.mark.parametrize("files", [
    {"m/main.tf.json": "{}", "m/main.tf": ""},
    {"m/override.tf": ""},
])
def test_module_dir_keeps_directory_refusals(workspace, files):
    root = make(workspace / "root", {"main.tf": 'module "m" {\n  source = "./m"\n}\n', **files})
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_duplicate_module_calls_refused(workspace):
    root = make(workspace / "root", {"a.tf": 'module "m" {\n  source = "./m"\n}\n',
                                     "b.tf": 'module "m" {\n  source = "./m"\n}\n',
                                     "m/main.tf": ""})
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSUPPORTED_TERRAFORM_STRUCTURE"


def test_module_pointing_at_root_is_bounded(workspace):
    root = make(workspace / "root", {"main.tf": ('resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n\n'
                                                 'module "self" {\n  source = "./"\n}\n')})
    index = index_root(root)
    assert index.instances("") == 6  # 4 evaluated instances + the unfollowed depth-4 call
    assert [r.address for r in index.resources][-1] == "module.self.module.self.module.self.aws_sqs_queue.q"


DB_MODULE = 'resource "aws_db_instance" "this" {\n  identifier = "db-a"\n}\n'


def assert_shared_migration(root):
    report = run(root, event("module.single.aws_db_instance.this", FAKE))
    result = report.results[0]
    assert (result.status, result.reason_code) == (State.PROPOSED, "SHARED_MODULE")
    assert result.remediation.impact == Impact.MIGRATION
    assert "nimbus.patch" not in report.bundle.files and report.bundle.new_files == {}


@pytest.mark.parametrize("loop", ["count = 3", 'for_each = toset(["a", "b"])'])
def test_looped_call_makes_directory_shared(workspace, use_rules, loop):
    use_rules(EnableDeletionProtection())
    root = make(workspace / "root", {
        "main.tf": f'module "single" {{\n  source = "./m"\n}}\n\nmodule "fleet" {{\n  source = "./m"\n  {loop}\n}}\n',
        "m/db.tf": DB_MODULE,
    })
    assert dict(index_root(root).directory_instances) == {"": 1, "m": 3}
    assert_shared_migration(root)


def test_directory_reached_only_through_looped_call_is_shared(workspace, use_rules):
    use_rules(EnableDeletionProtection())
    root = make(workspace / "root", {
        "main.tf": ('module "single" {\n  source = "./m"\n}\n\n'
                    'module "fleet" {\n  source = "./n"\n  count  = 2\n}\n'),
        "n/main.tf": 'module "inner" {\n  source = "../m"\n}\n',
        "m/db.tf": DB_MODULE,
    })
    index = index_root(root)
    assert index.instances("m") == 3 and index.instances("n") == 2
    assert [r.address for r in index.resources] == ["module.single.aws_db_instance.this"]
    assert_shared_migration(root)


def test_symlinked_alias_refuses_the_run(workspace):
    root = make(workspace / "root", {
        "main.tf": 'module "single" {\n  source = "./m"\n}\n\nmodule "alias" {\n  source = "./link"\n}\n',
        "m/db.tf": DB_MODULE,
    })
    os.symlink(root / "m", root / "link")
    with pytest.raises(NimbusError) as exc:
        index_root(root)
    assert exc.value.code == "UNSAFE_PATH"


def test_leave_and_return_path_is_resolved_lexically_and_shared(workspace, use_rules):
    use_rules(EnableDeletionProtection())
    root = make(workspace / "root", {
        "main.tf": 'module "single" {\n  source = "./m"\n}\n\nmodule "alias" {\n  source = "../root/m"\n}\n',
        "m/db.tf": DB_MODULE,
    })
    index = index_root(root)
    assert call(index, "module.alias").target_directory == "m"
    assert index.instances("m") == 2
    assert_shared_migration(root)


def test_unrelated_unfollowed_call_keeps_single_instance_patchable(workspace, use_rules):
    use_rules(EnableDeletionProtection())
    root = make(workspace / "root", {
        "main.tf": ('module "single" {\n  source = "./m"\n}\n\n'
                    'module "fleet" {\n  source = "./other"\n  count  = 2\n}\n'),
        "m/db.tf": DB_MODULE,
        "other/main.tf": 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n',
    })
    assert dict(index_root(root).directory_instances) == {"": 1, "m": 1, "other": 2}
    report = run(root, event("module.single.aws_db_instance.this", FAKE))
    assert report.results[0].remediation.impact == Impact.IN_PLACE
    assert "m/db.tf" in report.bundle.files["nimbus.patch"]
