# SPDX-License-Identifier: Apache-2.0
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nimbus import deliver
from nimbus.cli import app
from nimbus.deliver import PatchError, apply_patch, run_fix, valid_ref
from nimbus.render import _cell, render_patch

runner = CliRunner()
ESTATE = ["--findings", "fixtures/ocsf/estate.json", "--terraform-dir", "fixtures/terraform/estate",
          "--state", "fixtures/state/estate.json"]


def sources(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*.tf"))}


def fix(*args: str):
    return runner.invoke(app, ["fix", *args])


# --- the strict applier ---------------------------------------------------------------------------------

@pytest.mark.parametrize("old,new", [
    ("a\nb\nc\n", "a\nB\nc\n"),
    ("a\nb\nc", "a\nb\nc\nd"),  # no trailing newline on either side
    ("a\n", "a\nb\n"),
    ("a\nb\n", "b\n"),
    ("x\n" * 40 + "y\n" + "x\n" * 40, "x\n" * 40 + "z\nw\n" + "x\n" * 40 + "tail\n"),
    ("keep\r\nme\r\n", "keep\r\nme\r\nmore\r\n"),
])
def test_apply_patch_reproduces_render_patch(old, new):
    assert apply_patch({"main.tf": old}, render_patch({"main.tf": (old, new)})) == {"main.tf": new}


def test_apply_patch_creates_new_files_and_edits_together():
    changes = {"a.tf": ("one\n", "one\ntwo\n"), "nimbus_new.tf": ("", "resource {}\n")}
    assert apply_patch({"a.tf": "one\n"}, render_patch(changes)) == {"a.tf": "one\ntwo\n", "nimbus_new.tf": "resource {}\n"}


@pytest.mark.parametrize("source", ["a\nX\nc\n", "a\r\nb\r\nc\r\n", "a\nb\n"])
def test_apply_patch_rejects_context_mismatch_and_crlf(source):
    patch = render_patch({"main.tf": ("a\nb\nc\n", "a\nB\nc\n")})
    with pytest.raises(PatchError):
        apply_patch({"main.tf": source}, patch)


@pytest.mark.parametrize("patch,files", [
    ("--- a/x.tf\n+++ b/y.tf\n@@ -1 +1 @@\n-a\n+b\n", {"x.tf": "a\n"}),  # rename
    ("--- /dev/null\n+++ b/x.tf\n@@ -0,0 +1 @@\n+a\n", {"x.tf": "a\n"}),  # create over an existing file
    ("--- a/x.tf\n+++ b/x.tf\n@@ -1 +1 @@\n-a\n+b\n", {}),  # unknown file
    ("--- a/x.tf\n+++ b/x.tf\n", {"x.tf": "a\n"}),  # no hunks
    ("--- a/x.tf\n+++ b/x.tf\n@@ -1,2 +1 @@\n-a\n", {"x.tf": "a\nb\n"}),  # truncated hunk
    ("--- a/x.tf\n+++ b/x.tf\n@@ -1 +1 @@\n-a\n+b\n--- a/x.tf\n+++ b/x.tf\n@@ -1 +1 @@\n-b\n+c\n", {"x.tf": "a\n"}),
    ("garbage\n", {"x.tf": "a\n"}),
])
def test_apply_patch_rejects_malformed_or_unsafe_patches(patch, files):
    with pytest.raises(PatchError):
        apply_patch(files, patch)


def test_removed_line_that_looks_like_a_file_header_is_not_confused():
    old, new = "a\n-- b\nc\n", "a\nc\n"
    assert apply_patch({"x.tf": old}, render_patch({"x.tf": (old, new)})) == {"x.tf": new}


@pytest.mark.parametrize("value,ok", [
    ("nimbus/fixes", True), ("fix-1.2_x", True), ("a" * 64, True), ("a" * 65, False), ("-x", False),
    ("a..b", False), ("a b", False), ("a//b", False), ("a/", False), ("a.", False), ("x.lock", False),
    ("a/.hidden", False), ("a;b", False), ("$(x)", False), ("a\nb", False), ("", False),
])
def test_ref_validation(value, ok):
    assert valid_ref(value) is ok


# --- nimbus fix ---------------------------------------------------------------------------------------

def test_estate_tiers_are_cumulative_and_each_applies_to_the_original_sources(workspace):
    result = fix(*ESTATE, "--output-dir", "out", "--quiet")
    assert result.exit_code == 2, result.output  # the estate has one refusal, as with analyze
    out = workspace / "out"
    original = sources(workspace / "fixtures/terraform/estate")
    tiers = {name: apply_patch(original, (out / f"tiers/{name}.patch").read_text()) for name in ("safe", "maintenance", "all")}
    assert (out / "nimbus.patch").read_text() == (out / "tiers/all.patch").read_text()
    report = json.loads((out / "report.json").read_text())
    for name in ("tiers/safe.patch", "tiers/maintenance.patch", "tiers/all.patch", "pr.md", "NEXT_STEPS.md", "summary.md"):
        assert name in report["artifacts"] and (out / name).is_file()
    counts: dict[str, int] = {}
    for r in report["results"]:
        if r["remediation"] and r["remediation"]["impact"] != "MIGRATION":
            counts[r["remediation"]["disruption"]] = counts.get(r["remediation"]["disruption"], 0) + 1
    assert counts == {"NONE": 8, "MAINTENANCE_WINDOW": 1, "CLIENT_IMPACT": 9}
    touched = {name: set(tree) for name, tree in tiers.items()}
    assert touched["safe"] < touched["all"] and touched["safe"] <= touched["maintenance"] <= touched["all"]
    assert all(tree[p] != original.get(p) for tree in tiers.values() for p in tree)
    # The source tree is never modified.
    assert sources(workspace / "fixtures/terraform/estate") == original


def test_estate_tier_fix_counts_are_8_9_18(workspace):
    """Cumulative fixes per tier on the estate: safe 8, safe+maintenance 9, everything 18 (3 migrations are guides)."""
    result = fix(*ESTATE, "--output-dir", "out", "--json")
    assert result.exit_code == 2
    out = workspace / "out"
    fixes = {name: set(re.findall(r"^\+\+\+ b/(\S+)$", (out / f"tiers/{name}.patch").read_text(), re.MULTILINE))
             for name in ("safe", "maintenance", "all")}
    assert len(fixes["safe"]) <= len(fixes["maintenance"]) <= len(fixes["all"])
    assert fixes["safe"] <= fixes["maintenance"] <= fixes["all"]
    text = fix(*ESTATE, "--output-dir", "out2").stdout
    assert re.findall(r"tier (\w+): (\d+) fixes", text) == [("safe", "8"), ("maintenance", "9"), ("all", "18")]
    summary = json.loads(result.stdout)["summary"]
    assert (summary["proposed"], summary["migration"]) == (18, 3)


def test_max_disruption_none_limits_patch_and_report_consistently(workspace):
    result = fix(*ESTATE, "--output-dir", "out", "--max-disruption", "none", "--json")
    assert result.exit_code == 2
    report = json.loads(result.stdout)
    out = workspace / "out"
    assert (out / "nimbus.patch").read_text() == (out / "tiers/safe.patch").read_text()
    deferred = [r for r in report["results"] if r["reason_code"] == "DISRUPTION_ABOVE_LIMIT"]
    assert len(deferred) == 10 and all(r["status"] == "REFUSED" and r["remediation"] is None for r in deferred)
    proposed = [r for r in report["results"] if r["status"] == "PROPOSED" and r["remediation"]["impact"] != "MIGRATION"]
    assert len(proposed) == 8 and {r["remediation"]["disruption"] for r in proposed} == {"NONE"}


def test_single_tier_run_has_no_tier_directory(workspace):
    result = fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure",
                 "--output-dir", "out")
    assert result.exit_code == 0, result.output
    assert "Nimbus fix: PROPOSED" in result.stdout and "tier " not in result.stdout
    assert not (workspace / "out/tiers").exists()
    assert (workspace / "out/nimbus.patch").is_file()
    assert "# Nimbus: 1 drop-in Terraform fix\n" in (workspace / "out/pr.md").read_text()
    assert 'git -C fixtures/terraform/insecure apply "$PWD"/out/nimbus.patch' in result.stdout


@pytest.mark.parametrize("finding", ["s3_public_access_pass", "s3_public_access_suppressed"])
def test_no_proposal_writes_only_the_report(workspace, finding):
    result = fix("--findings", f"fixtures/ocsf/{finding}.json", "--terraform-dir", "fixtures/terraform/insecure",
                 "--output-dir", "out")
    assert result.exit_code == 0 and "NO_ELIGIBLE_FINDINGS" in result.stdout
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "report.json"]
    assert "output directory: out" in result.stdout


def test_refusal_exit_code_and_report_match_analyze(workspace):
    args = ["--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/ambiguous"]
    result = fix(*args, "--output-dir", "out", "--json")
    expected = runner.invoke(app, ["analyze", *args, "--output-dir", "out2"])
    assert result.exit_code == expected.exit_code == 2
    assert result.stdout == expected.stdout
    assert json.loads(result.stdout)["reason_code"] == "AMBIGUOUS_RESOURCE"


def test_json_report_equals_analyze_except_for_delivery_artifacts(workspace):
    args = ["--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure"]
    mine = json.loads(fix(*args, "--output-dir", "out", "--json").stdout)
    theirs = json.loads(runner.invoke(app, ["analyze", *args, "--output-dir", "out2"]).stdout)
    assert mine["artifacts"][-2:] == ["pr.md", "NEXT_STEPS.md"]
    assert {**mine, "artifacts": mine["artifacts"][:-2]} == theirs
    assert (workspace / "out2/nimbus.patch").read_text() == (workspace / "out/nimbus.patch").read_text()


def test_default_output_directory_is_fresh_and_inside_the_workspace(workspace):
    result = fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure",
                 "--quiet")
    assert result.exit_code == 0, result.output
    created = [p for p in workspace.iterdir() if p.name.startswith(".nimbus-")]
    assert len(created) == 1 and (created[0] / "nimbus.patch").is_file()
    assert re.fullmatch(r"\.nimbus-\d{8}T\d{6}Z", created[0].name)


def test_default_output_gets_a_counter_when_two_runs_share_a_second(workspace, monkeypatch):
    from datetime import UTC, datetime

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    monkeypatch.setattr(deliver, "datetime", Frozen)
    args = ["--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure",
            "--quiet"]
    assert [fix(*args).exit_code for _ in range(3)] == [0, 0, 0]
    assert sorted(p.name for p in workspace.iterdir() if p.name.startswith(".nimbus-")) == [
        ".nimbus-20261208T120000Z", ".nimbus-20261208T120000Z-2", ".nimbus-20261208T120000Z-3"]


def test_default_output_inside_the_terraform_root_is_refused_with_advice(workspace, monkeypatch):
    monkeypatch.chdir(workspace / "fixtures/terraform/insecure")
    result = fix("--findings", "../../ocsf/s3_public_access_fail.json", "--terraform-dir", ".")
    assert result.exit_code == 2 and "parent directory" in result.stderr
    assert "--output-dir" not in result.stderr and result.stderr.startswith("UNSAFE_PATH: ")
    assert [p.name for p in Path(".").iterdir() if p.name.startswith(".nimbus")] == []


@pytest.mark.parametrize("output", [".", "fixtures"])
def test_output_directory_with_files_nimbus_did_not_write_is_refused(workspace, output):
    before = sorted(p.name for p in (workspace / output).iterdir())
    result = fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir",
                 "fixtures/terraform/insecure", "--output-dir", output, "--json")
    assert result.exit_code == 2 and json.loads(result.stdout)["reason_code"] == "OUTPUT_CONFLICT"
    assert sorted(p.name for p in (workspace / output).iterdir()) == before


def test_delivery_text_quotes_titles_and_uses_output_relative_paths(workspace):
    result = fix(*ESTATE, "--output-dir", "out", "--quiet")
    assert result.exit_code == 2
    assert (workspace / "out/.gitignore").read_text() == "*\n"
    steps = (workspace / "out/NEXT_STEPS.md").read_text()
    assert "`tfplan` and `plan.json` can contain secrets" in steps
    assert "# once, if the root is not initialized yet: terraform -chdir=fixtures/terraform/estate init" in steps
    assert 'RESCAN_JSON=path/to/rescan.json\nnimbus confirm --report out/report.json --rescan "$RESCAN_JSON"' in steps
    assert "<your-rescan" not in steps and "(OCSF JSON)" not in steps
    assert "commit -m 'Nimbus: " in steps and "--title 'Nimbus: " in steps
    pr = (workspace / "out/pr.md").read_text()
    assert "`nimbus verify-plan --report out/report.json --plan out/plan.json`" in pr
    assert "--report out/report.json --rescan" in pr


@pytest.mark.parametrize("flag", ["--branch", "--base"])
@pytest.mark.parametrize("value", ["-x", "a..b", "a b", "a" * 65, "$(id)", "x.lock"])
def test_unsafe_ref_names_are_usage_errors(workspace, flag, value):
    result = fix(*ESTATE, "--output-dir", "out", flag, value)
    assert result.exit_code == 2
    assert not (workspace / "out").exists()


def test_branch_and_base_flow_into_the_recipes(workspace):
    result = fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "fixtures/terraform/insecure",
                 "--output-dir", "out", "--branch", "sec/nimbus-1", "--base", "develop")
    text = (workspace / "out/NEXT_STEPS.md").read_text()
    assert result.exit_code == 0
    assert "switch -c sec/nimbus-1" in text and "push -u origin sec/nimbus-1" in text and "--base develop" in text


def test_hostile_bucket_name_is_refused_and_never_written(workspace):
    name = "evil`$(touch pwned)`;|x"
    (workspace / "evil").mkdir()
    (workspace / "evil/main.tf").write_text(f'resource "aws_s3_bucket" "demo" {{\n  bucket = "{name}"\n}}\n')
    event = json.loads((workspace / "fixtures/ocsf/s3_public_access_fail.json").read_text())
    event["resources"][0]["name"] = name
    event["resources"][0]["uid"] = "arn:aws:s3:::" + name
    (workspace / "evil.json").write_text(json.dumps(event))
    result = fix("--findings", "evil.json", "--terraform-dir", "evil", "--output-dir", "out")
    assert result.exit_code == 2, result.output
    assert "UNSUPPORTED_TERRAFORM_STRUCTURE" in result.stdout and "pwned" not in result.stdout
    assert not (workspace / "out/NEXT_STEPS.md").exists() and not (workspace / "out/pr.md").exists()


def test_markdown_cells_keep_hostile_text_inert():
    cell = _cell("evil`$(touch pwned)`;|x\x1b\r[a](http://x)")
    assert "\\|x" in cell and "\\`" in cell
    assert not any(ch in cell for ch in "\x1b\r")
    assert "`" not in cell.replace("\\`", "")


def test_paths_with_spaces_and_quotes_are_shell_quoted(workspace):
    shutil.copytree(workspace / "fixtures/terraform/insecure", workspace / "my tf's dir")
    result = fix("--findings", "fixtures/ocsf/s3_public_access_fail.json", "--terraform-dir", "my tf's dir",
                 "--output-dir", "out dir")
    assert result.exit_code == 0, result.output
    assert "git -C 'my tf'\"'\"'s dir' apply \"$PWD\"/'out dir/nimbus.patch'" in result.stdout


def test_self_check_failure_writes_no_patch(workspace, monkeypatch):
    monkeypatch.setattr(deliver, "_converges", lambda *a, **k: False)
    result = fix(*ESTATE, "--output-dir", "out", "--json")
    assert result.exit_code == 3
    assert json.loads(result.stdout)["reason_code"] == "INTERNAL_ERROR"
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "report.json"]


def test_patch_that_does_not_reproduce_is_an_internal_error(workspace, monkeypatch):
    monkeypatch.setattr(deliver, "apply_patch", lambda *a, **k: {})
    result = fix(*ESTATE, "--output-dir", "out", "--json")
    assert result.exit_code == 3
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "report.json"]


def test_reusing_an_output_directory_with_other_files_conflicts(workspace):
    assert fix(*ESTATE, "--output-dir", "out", "--quiet").exit_code == 2
    again = fix(*ESTATE, "--output-dir", "out", "--max-disruption", "none", "--json")
    assert json.loads(again.stdout)["reason_code"] == "OUTPUT_CONFLICT"


def test_version_flag():
    from nimbus import __version__
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0 and result.stdout.strip() == f"nimbus {__version__}"


# --- the printed recipes really work in a git repository whose Terraform root is a subdirectory ----------------

@pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="needs git and bash")
def test_recipes_apply_and_commit_in_a_repository_subdirectory(workspace, monkeypatch):
    repo = workspace / "repo"
    shutil.copytree(workspace / "fixtures/terraform/insecure", repo / "infra/tf")
    shutil.copy(workspace / "fixtures/ocsf/s3_public_access_fail.json", repo / "finding.json")
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}

    def git(*args):
        return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True).stdout

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    monkeypatch.chdir(repo)
    report, delivery = run_fix(Path("finding.json"), Path("infra/tf"), Path("out"), workspace=repo)
    assert report.exit_code == 0 and delivery is not None
    lines = [line for line in deliver.recipe_b(delivery) if line.startswith("git ")]
    assert lines[0].startswith("git -C infra/tf switch -c nimbus/fixes") and len(lines) == 5
    for line in lines:
        subprocess.run(["bash", "-c", line], cwd=repo, env=env, check=True, capture_output=True)
    assert git("status", "--porcelain", "--ignored") == "!! out/\n"  # the output directory ignores itself
    assert "nimbus_public_access.tf" in git("show", "--stat", "--format=%s", "HEAD")
    assert git("show", "--format=%s", "-s", "HEAD").strip() == "Nimbus: 1 drop-in Terraform fix"
