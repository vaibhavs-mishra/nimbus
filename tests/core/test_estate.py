# SPDX-License-Identifier: Apache-2.0
"""Demo estate: golden artifacts, git-apply-ability and convergence after applying the patch."""
import shutil
import subprocess

from nimbus.engine import analyze, run_analysis
from nimbus.models import Impact, State

FINDINGS = "fixtures/ocsf/estate.json"
ROOT = "fixtures/terraform/estate"
STATE = "fixtures/state/estate.json"


def snapshot(root):
    """Artifact bytes; the output `.gitignore` (`*`) is not stored in the goldens, where git would ignore them."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.name != ".gitignore"}


def test_estate_matches_golden_artifacts(workspace):
    report = run_analysis(FINDINGS, ROOT, "out", state=STATE)
    assert report.status == State.PROPOSED and report.reason_code == "PARTIALLY_REFUSED"
    assert report.exit_code == 2
    assert report.summary.model_dump() == {
        "findings_total": 29, "eligible": 22, "proposed": 18, "migration": 3, "no_change": 0,
        "refused": 1, "skipped_unsupported": 1}
    assert snapshot(workspace / "out") == snapshot(workspace / "fixtures/expected/estate")
    assert b"SYNTHETIC-SECRET" not in b"".join(snapshot(workspace / "out").values())


def test_estate_patch_applies_and_converges(workspace):
    first = run_analysis(FINDINGS, ROOT, "out", state=STATE)
    patched = workspace / "patched"
    shutil.copytree(workspace / ROOT, patched)
    subprocess.run(["git", "apply", "--check", str(workspace / "out/nimbus.patch")], cwd=patched,
                   check=True, shell=False, capture_output=True, timeout=30)
    subprocess.run(["git", "apply", str(workspace / "out/nimbus.patch")], cwd=patched,
                   check=True, shell=False, capture_output=True, timeout=30)
    for path, text in first.bundle.new_files.items():
        assert (patched / path).read_text() == text
    again = analyze(FINDINGS, "patched", state=STATE)
    previous = {r.finding.finding_uid: r for r in first.results}
    assert len(again.results) == len(first.results)
    for result in again.results:
        before = previous[result.finding.finding_uid]
        if before.status == State.PROPOSED and before.remediation.impact != Impact.MIGRATION:
            assert (result.status, result.reason_code) == (State.NO_CHANGE, "CONFIG_ALREADY_COMPLIANT"), \
                result.finding.check_id
        else:
            assert (result.status, result.reason_code) == (before.status, before.reason_code)
    assert "nimbus.patch" not in again.bundle.files
