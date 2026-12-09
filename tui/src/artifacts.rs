// SPDX-License-Identifier: Apache-2.0
//! Reads the files `nimbus` wrote to its output directory. Names come from the report, which is untrusted: only
//! short plain relative paths below the output directory are read, never through a symlink, never large files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::model::{Confirm, Verdict};
use crate::patch;
use crate::runner::{AnalyzeArgs, RunError, Runner};
use crate::sanitize;

const MAX_FILE: u64 = 4 * 1024 * 1024;
pub const PATCH: &str = "nimbus.patch";
pub const REPORT: &str = "report.json";
pub const NEXT: &str = "NEXT_STEPS.md";
pub const PR: &str = "pr.md";
pub const HTML: &str = "report.html";
/// The Verify-tab notes when no plan was given to a run, and to a run opened from disk.
pub const NO_PLAN: &str = "No plan was given.";
pub const OPENED: &str = "Opened from disk; no plan was given.";
const NOT_WRITTEN: &str = "No report.json was written (the run was refused).";

/// The disruption tiers in rollout order: safe → maintenance → all.
const TIER_ORDER: [&str; 3] = [
    "tiers/safe.patch",
    "tiers/maintenance.patch",
    "tiers/all.patch",
];

/// The patch files worth showing: the chosen `nimbus.patch` first, then the disruption tiers the report lists in
/// rollout order (safe, maintenance, all; a tier this viewer does not know comes last).
pub fn patch_names(files: &BTreeMap<String, String>) -> Vec<&str> {
    let mut tiers: Vec<&str> = files
        .keys()
        .map(String::as_str)
        .filter(|n| n.starts_with("tiers/") && n.ends_with(".patch"))
        .collect();
    tiers.sort_by_key(|n| {
        TIER_ORDER
            .iter()
            .position(|t| t == n)
            .unwrap_or(TIER_ORDER.len())
    });
    let mut names: Vec<&str> = Vec::with_capacity(tiers.len() + 1);
    if files.contains_key(PATCH) {
        names.push(PATCH);
    }
    names.extend(tiers);
    names
}

fn plain_component(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The sanitized text of `dir/name`, or `None` for anything that is not a small regular file reached without a
/// symlink.
pub fn read(dir: &Path, name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split('/').collect();
    if parts.is_empty() || parts.len() > 3 || !parts.iter().all(|c| plain_component(c)) {
        return None;
    }
    let mut path = dir.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        path.push(part);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        let last = i + 1 == parts.len();
        if last && !(meta.file_type().is_file() && meta.len() <= MAX_FILE) {
            return None;
        }
        if !last && !meta.file_type().is_dir() {
            return None;
        }
    }
    let bytes = std::fs::read(&path).ok()?;
    Some(sanitize::block(&String::from_utf8_lossy(&bytes)))
}

/// The verdicts of `verify-plan` and `confirm` for one report, or a note why there is none.
#[derive(Debug, Default)]
pub struct Checks {
    pub verdict: Option<(Verdict, i32)>,
    pub verify_note: Option<String>,
    pub confirm: Option<(Confirm, i32)>,
    pub confirm_note: Option<String>,
}

pub struct Loaded {
    pub report: crate::model::Report,
    pub exit_code: i32,
    pub output_dir: PathBuf,
    pub files: BTreeMap<String, String>,
    pub sections: BTreeMap<String, String>,
    pub checks: Checks,
}

pub fn load(
    runner: &Runner,
    args: &AnalyzeArgs,
    plan: Option<&Path>,
    rescan: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<Loaded, RunError> {
    let (report, exit_code) = runner.analyze(args, cancel)?;
    report.check_schema().map_err(RunError::BadOutput)?;

    let output_dir = runner.cwd.join(&args.output_dir);
    let (files, sections) = collect_files(&output_dir, &report);
    let checks = check(runner, &args.output_dir.join(REPORT), plan, rescan, cancel)?;
    Ok(Loaded {
        report,
        exit_code,
        output_dir,
        files,
        sections,
        checks,
    })
}

/// Runs `verify-plan` with `plan` and `confirm` with `rescan` (each only when given) against `report`, a
/// report.json path relative to the working directory. A failure becomes a note; only a cancel is an error.
pub fn check(
    runner: &Runner,
    report: &Path,
    plan: Option<&Path>,
    rescan: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<Checks, RunError> {
    let has_report =
        std::fs::symlink_metadata(runner.cwd.join(report)).is_ok_and(|m| m.file_type().is_file());
    let (verdict, verify_note) = match plan {
        None => (None, Some(NO_PLAN.to_string())),
        Some(_) if !has_report => (None, Some(NOT_WRITTEN.to_string())),
        Some(plan) => match runner.verify_plan(report, plan, cancel) {
            Ok(v) => (Some(v), None),
            Err(RunError::Cancelled) => return Err(RunError::Cancelled),
            Err(e) => (
                None,
                Some(sanitize::line(&format!("verify-plan failed: {e}"))),
            ),
        },
    };
    let (confirm, confirm_note) = match rescan {
        None => (None, None),
        Some(_) if !has_report => (None, Some(NOT_WRITTEN.to_string())),
        Some(rescan) => match runner.confirm(report, rescan, cancel) {
            Ok(v) => (Some(v), None),
            Err(RunError::Cancelled) => return Err(RunError::Cancelled),
            Err(e) => (None, Some(sanitize::line(&format!("confirm failed: {e}")))),
        },
    };
    Ok(Checks {
        verdict,
        verify_note,
        confirm,
        confirm_note,
    })
}

const MAX_REPORT: u64 = 32 * 1024 * 1024;

/// Opens a finished output directory (`dir/report.json` and the artifacts it names) without starting any process.
pub fn load_dir(dir: &Path) -> Result<Loaded, RunError> {
    let path = dir.join(REPORT);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| RunError::Open("the directory has no report.json to open".to_string()))?;
    if !meta.file_type().is_file() || meta.len() > MAX_REPORT {
        return Err(RunError::Open(
            "report.json is not a regular file of acceptable size".to_string(),
        ));
    }
    let bytes = std::fs::read(&path)
        .map_err(|e| RunError::Open(sanitize::line(&format!("cannot read report.json: {e}"))))?;
    let report: crate::model::Report = serde_json::from_slice(&bytes)
        .map_err(|e| RunError::Open(sanitize::line(&format!("report.json: {e}"))))?;
    report.check_schema().map_err(RunError::Open)?;
    let (files, sections) = collect_files(dir, &report);
    let exit_code = match report.status.as_str() {
        "REFUSED" => 2,
        _ => 0,
    };
    Ok(Loaded {
        report,
        exit_code,
        output_dir: dir.to_path_buf(),
        files,
        sections,
        checks: Checks {
            verify_note: Some(OPENED.to_string()),
            ..Checks::default()
        },
    })
}

/// The sanitized artifacts a report names (except `report.html`, which the viewer does not show), and the patch
/// split into per-file sections.
fn collect_files(
    output_dir: &Path,
    report: &crate::model::Report,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut names: Vec<&str> = report.artifacts.iter().map(String::as_str).collect();
    names.extend(
        report
            .results
            .iter()
            .flat_map(|r| r.artifacts.iter().map(String::as_str)),
    );
    let mut files = BTreeMap::new();
    for name in names.into_iter().filter(|n| *n != HTML) {
        if let Some(text) = read(output_dir, name) {
            files.insert(name.to_string(), text);
        }
    }
    let sections = patch::sections(files.get(PATCH).map_or("", String::as_str));
    (files, sections)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runner::testutil::script;
    use std::time::Duration;

    #[test]
    fn read_rejects_traversal_odd_names_and_symlinks() {
        let s = script("artifacts-read", "exit 0");
        std::fs::create_dir_all(s.dir.join("out/migrations")).unwrap();
        std::fs::write(s.dir.join("out/ok.tf"), "a\x1b[31m\tb").unwrap();
        std::fs::write(s.dir.join("out/migrations/g.md"), "# guide").unwrap();
        std::fs::write(s.dir.join("secret"), "top secret").unwrap();
        std::os::unix::fs::symlink(s.dir.join("secret"), s.dir.join("out/link.tf")).unwrap();
        std::os::unix::fs::symlink(s.dir.join("out/migrations"), s.dir.join("out/dirlink"))
            .unwrap();
        let out = s.dir.join("out");
        assert_eq!(read(&out, "ok.tf").unwrap(), "a\u{FFFD}[31m    b");
        assert_eq!(read(&out, "migrations/g.md").unwrap(), "# guide");
        for bad in [
            "../secret",
            "link.tf",
            "dirlink/g.md",
            "/etc/passwd",
            "a b",
            "",
            "a/b/c/d",
            "missing.tf",
            "migrations",
        ] {
            assert!(read(&out, bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn read_rejects_large_files() {
        let s = script("artifacts-large", "exit 0");
        std::fs::create_dir_all(s.dir.join("out")).unwrap();
        std::fs::write(
            s.dir.join("out/big.tf"),
            vec![b'a'; (MAX_FILE + 1) as usize],
        )
        .unwrap();
        assert!(read(&s.dir.join("out"), "big.tf").is_none());
    }

    #[test]
    fn load_returns_only_the_artifacts_that_exist() {
        let golden =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/expected/real_v04/report.json");
        let s = script("artifacts-load", &format!("cat '{}'", golden.display()));
        let out = s.dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join(PATCH),
            "--- a/main.tf\n+++ b/main.tf\n@@ -1 +1 @@\n-a\n+b\n",
        )
        .unwrap();
        std::fs::write(out.join("nimbus_ebs_snapshot_block.tf"), "resource {}\n").unwrap();
        std::os::unix::fs::symlink(
            s.dir.join("fake-nimbus"),
            out.join("nimbus_ec2_imds_defaults.tf"),
        )
        .unwrap();
        let runner = Runner {
            bin: s.path.clone(),
            cwd: s.dir.clone(),
            timeout: Duration::from_secs(5),
        };
        let args = AnalyzeArgs {
            findings: vec!["f".into()],
            terraform_dir: "d".into(),
            output_dir: "out".into(),
            ..AnalyzeArgs::default()
        };
        let loaded = load(&runner, &args, None, None, &AtomicBool::new(false)).unwrap();
        let names: Vec<&str> = loaded.files.keys().map(String::as_str).collect();
        assert_eq!(names, ["nimbus.patch", "nimbus_ebs_snapshot_block.tf"]);
        assert!(loaded.sections.contains_key("main.tf"));
        assert_eq!(loaded.checks.verify_note.as_deref(), Some(NO_PLAN));
        assert!(loaded.checks.verdict.is_none());
    }

    #[test]
    fn tiers_come_in_rollout_order_after_the_chosen_patch() {
        let files: BTreeMap<String, String> = [
            "tiers/all.patch",
            "tiers/zz.patch",
            "tiers/maintenance.patch",
            "tiers/safe.patch",
            "nimbus.patch",
            "tiers/notes.md",
        ]
        .map(|n| (n.to_string(), String::new()))
        .into();
        assert_eq!(
            patch_names(&files),
            [
                "nimbus.patch",
                "tiers/safe.patch",
                "tiers/maintenance.patch",
                "tiers/all.patch",
                "tiers/zz.patch"
            ]
        );
    }

    #[test]
    fn load_dir_opens_the_golden_run_with_tiers_and_next_steps_and_spawns_nothing() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/expected/real_v06");
        let loaded = load_dir(&dir).unwrap();
        assert_eq!(loaded.report.status, "PROPOSED");
        assert_eq!(loaded.checks.verify_note.as_deref(), Some(OPENED));
        assert_eq!(
            patch_names(&loaded.files),
            ["nimbus.patch", "tiers/safe.patch", "tiers/all.patch"]
        );
        assert!(loaded.files[NEXT].contains("Recipe A"));
        assert!(loaded.files[PR].contains('|'));
        assert!(loaded.checks.verdict.is_none() && loaded.checks.confirm.is_none());
    }

    #[test]
    fn load_dir_refuses_missing_symlinked_oversized_and_foreign_reports() {
        let s = script("artifacts-load-dir", "exit 0");
        let out = s.dir.join("run");
        std::fs::create_dir_all(&out).unwrap();
        assert!(matches!(load_dir(&out), Err(RunError::Open(_))));
        std::fs::write(
            s.dir.join("real.json"),
            r#"{"schema_version":"1.0.0","status":"NO_CHANGE"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(s.dir.join("real.json"), out.join(REPORT)).unwrap();
        assert!(matches!(load_dir(&out), Err(RunError::Open(_))));
        std::fs::remove_file(out.join(REPORT)).unwrap();
        std::fs::write(
            out.join(REPORT),
            r#"{"schema_version":"9.9.9","status":"NO_CHANGE"}"#,
        )
        .unwrap();
        assert!(matches!(load_dir(&out), Err(RunError::Open(_))));
        std::fs::write(out.join(REPORT), "not json").unwrap();
        assert!(matches!(load_dir(&out), Err(RunError::Open(_))));
        std::fs::write(
            out.join(REPORT),
            r#"{"schema_version":"1.0.0","status":"NO_CHANGE"}"#,
        )
        .unwrap();
        assert_eq!(load_dir(&out).unwrap().report.status, "NO_CHANGE");
    }
}
