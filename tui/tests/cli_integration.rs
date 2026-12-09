// SPDX-License-Identifier: Apache-2.0
//! Runs the real `nimbus` CLI. Skipped unless NIMBUS_BIN points at it (CI sets it).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use nimbus_tui::artifacts;
use nimbus_tui::runner::{AnalyzeArgs, RunError, Runner};

fn runner() -> Option<Runner> {
    let Some(bin) = std::env::var_os("NIMBUS_BIN") else {
        eprintln!("skipped: NIMBUS_BIN not set");
        return None;
    };
    let cwd = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .canonicalize()
        .unwrap();
    Some(Runner {
        bin: PathBuf::from(bin),
        cwd,
        timeout: Duration::from_secs(120),
    })
}

/// Removes the output directories this test created (test code only; the viewer itself never deletes anything).
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for dir in &self.0 {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn s3_fail_is_proposed_and_the_patch_is_loaded() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-s3", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec!["fixtures/ocsf/s3_public_access_fail.json".into()],
        terraform_dir: "fixtures/terraform/insecure".into(),
        output_dir: out,
        ..AnalyzeArgs::default()
    };
    let loaded = artifacts::load(&runner, &args, None, None, &AtomicBool::new(false)).unwrap();
    assert_eq!(
        (loaded.report.status.as_str(), loaded.exit_code),
        ("PROPOSED", 0)
    );
    assert!(loaded.files["nimbus.patch"].contains("aws_s3_bucket_public_access_block"));
}

#[test]
fn ambiguous_root_is_refused_with_exit_code_two() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-ambiguous", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec!["fixtures/ocsf/s3_public_access_fail.json".into()],
        terraform_dir: "fixtures/terraform/ambiguous".into(),
        output_dir: out,
        ..AnalyzeArgs::default()
    };
    let loaded = artifacts::load(&runner, &args, None, None, &AtomicBool::new(false)).unwrap();
    assert_eq!(
        (loaded.report.status.as_str(), loaded.exit_code),
        ("REFUSED", 2)
    );
    assert!(
        loaded
            .report
            .results
            .iter()
            .any(|r| r.reason_code == "AMBIGUOUS_RESOURCE")
    );
}

#[test]
fn real_scan_plan_is_verified_and_the_catalog_loads() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-real", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec!["fixtures/ocsf/real_v04.json".into()],
        terraform_dir: "fixtures/terraform/real_v04".into(),
        state: Some("fixtures/state/real_v04.json".into()),
        output_dir: out,
        ..AnalyzeArgs::default()
    };
    let plan = PathBuf::from("fixtures/plans/real_v04_plan.json");
    let loaded =
        artifacts::load(&runner, &args, Some(&plan), None, &AtomicBool::new(false)).unwrap();
    let (verdict, code) = loaded.checks.verdict.expect("verdict");
    assert_eq!((verdict.status.as_str(), code), ("PASS", 0));
    assert_eq!(verdict.reason_code, "DROP_IN_CONFIRMED");

    let rules = runner.rules(&AtomicBool::new(false)).unwrap();
    assert_eq!(rules.len(), 55);
    assert_eq!(rules.iter().map(|r| r.check_ids.len()).sum::<usize>(), 67);
}

#[test]
fn the_fast_path_loads_tier_patches_next_steps_and_a_rescan_comparison() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-fix", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec!["fixtures/ocsf/estate.json".into()],
        terraform_dir: "fixtures/terraform/estate".into(),
        state: Some("fixtures/state/estate.json".into()),
        output_dir: out,
        ..AnalyzeArgs::default()
    };
    // The untouched findings stand in for a rescan of an account where nothing was applied.
    let rescan = PathBuf::from("fixtures/ocsf/estate.json");
    let loaded =
        artifacts::load(&runner, &args, None, Some(&rescan), &AtomicBool::new(false)).unwrap();
    assert_eq!(loaded.exit_code, 2);
    assert_eq!(
        artifacts::patch_names(&loaded.files),
        [
            "nimbus.patch",
            "tiers/safe.patch",
            "tiers/maintenance.patch",
            "tiers/all.patch"
        ]
    );
    assert!(loaded.files[artifacts::NEXT].contains("Recipe A"));
    let (confirm, code) = loaded.checks.confirm.expect("confirm verdict");
    assert_eq!(
        (confirm.status.as_str(), confirm.reason_code.as_str(), code),
        ("FAIL", "RESCAN_STILL_FAILING", 2)
    );
}

/// `nimbus hints` exists from v0.7.0 on. An older engine answers with a usage error (exit code 2, no JSON); that
/// is the one outcome this test tolerates besides a real hint table.
#[test]
fn hints_are_a_reason_code_table_or_an_older_engine_without_the_command() {
    let Some(runner) = runner() else { return };
    match runner.hints(&AtomicBool::new(false)) {
        Ok(hints) => {
            assert!(hints.contains_key("NO_MATCHING_RESOURCE"), "{hints:?}");
            assert!(hints.values().all(|h| !h.is_empty()));
        }
        Err(RunError::Failed { code: Some(2), .. }) => {
            eprintln!("skipped: this nimbus has no `hints` command yet");
        }
        Err(other) => panic!("unexpected {other:?}"),
    }
}

#[test]
fn load_dir_opens_what_a_real_run_wrote_without_starting_nimbus() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-open", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec!["fixtures/ocsf/estate.json".into()],
        terraform_dir: "fixtures/terraform/estate".into(),
        state: Some("fixtures/state/estate.json".into()),
        output_dir: out.clone(),
        ..AnalyzeArgs::default()
    };
    let ran = artifacts::load(&runner, &args, None, None, &AtomicBool::new(false)).unwrap();
    let opened = artifacts::load_dir(&runner.cwd.join(&out)).unwrap();
    assert_eq!(opened.report.status, ran.report.status);
    assert_eq!(opened.report.results.len(), ran.report.results.len());
    assert_eq!(opened.files, ran.files);
    assert_eq!(
        opened.checks.verify_note.as_deref(),
        Some(artifacts::OPENED)
    );
}

/// Every flag the viewer passes through is one the real `nimbus fix` accepts, with the effect it documents.
#[test]
fn repeated_findings_filters_var_files_branches_and_html_reach_nimbus_fix() {
    let Some(runner) = runner() else { return };
    let out = PathBuf::from(format!(".nimbus-tui-test-{}-flags", std::process::id()));
    let _cleanup = Cleanup(vec![runner.cwd.join(&out)]);
    let args = AnalyzeArgs {
        findings: vec![
            "fixtures/ocsf/s3_public_access_fail.json".into(),
            "fixtures/ocsf/s3_public_access_pass.json".into(),
        ],
        terraform_dir: "fixtures/terraform/insecure".into(),
        var_files: vec!["fixtures/terraform/v07_vars/terraform.tfvars".into()],
        min_severity: Some("low".into()),
        include_checks: vec!["s3_bucket_level_public_access_block".into()],
        exclude_checks: vec!["cloudtrail_multi_region_enabled".into()],
        branch: Some("nimbus/tui-flags".into()),
        base: Some("trunk".into()),
        html: true,
        output_dir: out.clone(),
        ..AnalyzeArgs::default()
    };
    let loaded = artifacts::load(&runner, &args, None, None, &AtomicBool::new(false)).unwrap();
    assert!(
        loaded
            .report
            .results
            .iter()
            .all(|r| r.finding.check_id == "s3_bucket_level_public_access_block"),
        "--include-check filters the findings"
    );
    assert!(loaded.report.artifacts.iter().any(|a| a == artifacts::HTML));
    assert!(runner.cwd.join(&out).join(artifacts::HTML).is_file());
    assert!(
        !loaded.files.contains_key(artifacts::HTML),
        "report.html is not read"
    );
    let next = &loaded.files[artifacts::NEXT];
    assert!(next.contains("nimbus/tui-flags"), "{next}");
}
