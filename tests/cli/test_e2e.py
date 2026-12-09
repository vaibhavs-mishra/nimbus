# SPDX-License-Identifier: Apache-2.0
import json
import os
import socket
import subprocess

import pytest

from nimbus.engine import run_analysis
from nimbus.models import State

FAIL = "fixtures/ocsf/s3_public_access_fail.json"
ROOT = "fixtures/terraform/insecure"


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_golden_run_and_idempotency(workspace):
    before = snapshot(workspace / "fixtures")
    first = run_analysis(FAIL, ROOT, "out")
    assert first.status == State.PROPOSED
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [
        ".gitignore", "nimbus.patch", "nimbus_public_access.tf", "report.json", "summary.md"]
    assert (workspace / "out/.gitignore").read_bytes() == b"*\n"
    assert first.artifacts == ["nimbus.patch", "nimbus_public_access.tf", "summary.md"]
    assert (workspace / "out/nimbus_public_access.tf").read_bytes() == (workspace / "fixtures/expected/nimbus_public_access.tf").read_bytes()
    outputs = snapshot(workspace / "out")
    assert run_analysis(FAIL, ROOT, "out").status == State.PROPOSED
    assert outputs == snapshot(workspace / "out")
    assert before == snapshot(workspace / "fixtures")
    report = json.loads((workspace / "out/report.json").read_text())
    assert report == first.model_dump(mode="json")


@pytest.mark.parametrize("finding,tfroot,state,code", [
    ("s3_public_access_pass", "insecure", "NO_CHANGE", "NO_ELIGIBLE_FINDINGS"),
    ("s3_public_access_suppressed", "insecure", "NO_CHANGE", "NO_ELIGIBLE_FINDINGS"),
    ("s3_public_access_fail", "ambiguous", "REFUSED", "AMBIGUOUS_RESOURCE"),
    ("s3_public_access_fail", "secure", "NO_CHANGE", "CONFIG_ALREADY_COMPLIANT"),
    ("missing_status_code", "insecure", "REFUSED", "MISSING_RESULT"),
])
def test_report_only_paths(workspace, finding, tfroot, state, code):
    report = run_analysis(f"fixtures/ocsf/{finding}.json", f"fixtures/terraform/{tfroot}", "out")
    assert report.status == state and report.reason_code == code
    assert report.artifacts == [] and (report.bundle is None or not report.bundle.files)
    assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "report.json"]


def test_duplicate_findings_share_one_patch(workspace):
    report = run_analysis("fixtures/ocsf/two_failures.json", ROOT, "out")
    assert report.status == State.PROPOSED and report.exit_code == 0
    assert [r.status for r in report.results] == ["PROPOSED", "PROPOSED"]
    assert (workspace / "out/nimbus_public_access.tf").read_bytes() == (
        workspace / "fixtures/expected/nimbus_public_access.tf").read_bytes()


@pytest.mark.parametrize("name", ["nimbus_public_access.tf", "nimbus.patch", "report.json", "summary.md"])
def test_conflict_no_overwrites_or_partial_outputs(workspace, name):
    out = workspace / "out"
    out.mkdir()
    (out / name).write_text("user file")
    report = run_analysis(FAIL, ROOT, out)
    assert report.status == "REFUSED" and report.reason_code == "OUTPUT_CONFLICT"
    assert report.exit_code == 2
    assert snapshot(out) == {name: b"user file"}


@pytest.mark.parametrize("output", [ROOT, ROOT + "/out", "../escape"])
def test_unsafe_output_no_writes(workspace, output):
    before = snapshot(workspace)
    report = run_analysis(FAIL, ROOT, output)
    assert report.status == "REFUSED" and report.exit_code == 2
    assert before == snapshot(workspace)


def test_symlink_output_and_parent(workspace):
    (workspace / "real").mkdir()
    (workspace / "alias").symlink_to(workspace / "real", target_is_directory=True)
    assert run_analysis(FAIL, ROOT, "alias/out").status == "REFUSED"
    (workspace / "out").mkdir()
    (workspace / "out/nimbus_public_access.tf").symlink_to(workspace / "fixtures/terraform/insecure/main.tf")
    before = (workspace / ROOT / "main.tf").read_bytes()
    assert run_analysis(FAIL, ROOT, "out").status == "REFUSED"
    assert before == (workspace / ROOT / "main.tf").read_bytes()


def test_hardlinked_artifact(workspace):
    (workspace / "out").mkdir()
    os.link(workspace / ROOT / "main.tf", workspace / "out/nimbus_public_access.tf")
    assert run_analysis(FAIL, ROOT, "out").status == "REFUSED"


def test_output_with_other_files_is_refused_untouched(workspace):
    (workspace / "out").mkdir()
    (workspace / "out/notes.txt").write_text("keep me")
    report = run_analysis(FAIL, ROOT, "out")
    assert report.status == "REFUSED" and report.reason_code == "OUTPUT_CONFLICT"
    assert snapshot(workspace / "out") == {"notes.txt": b"keep me"}


@pytest.mark.parametrize("path", ["bad\x00path", "bad\npath", "..\\escape"])
def test_suspicious_paths_are_input_refusals(workspace, path):
    report = run_analysis(FAIL, ROOT, path)
    assert report.status == "REFUSED" and report.exit_code == 2
    assert report.reason_code == "UNSAFE_PATH"


def test_format_timeout_is_unavailable_not_a_refusal(workspace, monkeypatch):
    monkeypatch.setattr("nimbus.validation._terraform", lambda: "/usr/bin/terraform")
    def timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 10)
    monkeypatch.setattr("nimbus.validation.subprocess.run", timeout)
    report = run_analysis(FAIL, ROOT, "out", format_check=True)
    assert report.status == "PROPOSED" and report.exit_code == 0
    assert report.validation.syntax == "UNAVAILABLE" and "timed out" in report.validation.details
    assert (workspace / "out/report.json").is_file()


def test_no_stale_proposal_with_nochange(workspace):
    assert run_analysis(FAIL, ROOT, "out").status == "PROPOSED"
    before = snapshot(workspace / "out")
    report = run_analysis("fixtures/ocsf/s3_public_access_pass.json", ROOT, "out")
    assert report.reason_code == "OUTPUT_CONFLICT"
    assert snapshot(workspace / "out") == before


def test_default_pipeline_no_network_or_command_execution(workspace, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Runtime attempted a process or network operation")
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    event = json.loads((workspace / FAIL).read_text())
    event["message"] = "$(touch /tmp/nimbus-should-never-execute)"
    event["finding_info"]["desc"] = "terraform apply; arbitrary instructions"
    (workspace / "input.json").write_text(json.dumps(event))
    # HCL local-exec is parsed as inert data, never invoked.
    with (workspace / ROOT / "main.tf").open("a") as stream:
        stream.write('\nresource "null_resource" "inert" {provisioner "local-exec" {command = "exit 99"}}\n')
    assert run_analysis("input.json", ROOT, "out").status == "PROPOSED"


def test_failed_write_rolls_back(workspace, monkeypatch):
    original = os.link
    calls = 0
    def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("disk failure")
        return original(*args, **kwargs)
    monkeypatch.setattr(os, "link", fail_second)
    report = run_analysis(FAIL, ROOT, "out")
    assert report.status == "REFUSED" and report.exit_code == 3
    assert list((workspace / "out").iterdir()) == []


def test_format_check_unavailable(workspace, monkeypatch):
    monkeypatch.setattr("nimbus.validation._terraform", lambda: None)
    report = run_analysis(FAIL, ROOT, "out", format_check=True)
    assert report.status == "PROPOSED"
    assert report.validation.syntax == "UNAVAILABLE"


@pytest.mark.parametrize("returncode,syntax,status", [
    (0, "PASS", "PROPOSED"), (3, "FAIL", "REFUSED"), (1, "UNAVAILABLE", "PROPOSED")])
def test_allowlisted_format_check(workspace, monkeypatch, returncode, syntax, status):
    monkeypatch.setattr("nimbus.validation._terraform", lambda: "/usr/bin/terraform")
    def fake_run(argv, **kwargs):
        assert argv == ["/usr/bin/terraform", "fmt", "-check", "-recursive", "-no-color", "-diff=false", "."]
        assert kwargs["shell"] is False and kwargs["timeout"] == 10
        from pathlib import Path
        generated = Path(kwargs["cwd"]) / "nimbus_public_access.tf"
        assert generated.read_bytes() == (workspace / "fixtures/expected/nimbus_public_access.tf").read_bytes()
        assert str(workspace / ROOT) not in kwargs["cwd"]
        return subprocess.CompletedProcess(argv, returncode, stdout=b"nimbus_public_access.tf\n")
    monkeypatch.setattr("nimbus.validation.subprocess.run", fake_run)
    report = run_analysis(FAIL, ROOT, "out", format_check=True)
    assert report.status == status and report.validation.syntax == syntax
    if returncode == 3:
        assert report.reason_code == "VALIDATION_FAILED" and report.exit_code == 2
        assert sorted(p.name for p in (workspace / "out").iterdir()) == [".gitignore", "report.json"]
