// SPDX-License-Identifier: Apache-2.0
//! The only module that starts a process. It runs the `nimbus` CLI with an argument vector (never a shell), a
//! scrubbed environment, a closed stdin, a timeout, a cancel flag and a size cap on both output pipes. A child that
//! has to be stopped gets SIGTERM first and SIGKILL `GRACE` later.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;

use crate::model::{Confirm, Report, RuleInfo, Verdict};
use crate::sanitize;

const OUTPUT_CAP: usize = 32 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(20);
const STDERR_LIMIT: usize = 2000;
/// How long a stopped child may take to exit after SIGTERM before it is killed.
const GRACE: Duration = Duration::from_secs(5);
/// Exit codes `nimbus` documents: 0 proposal or no change, 2 refusal or usage error, 3 internal error.
const DOCUMENTED_EXITS: [i32; 3] = [0, 2, 3];

#[derive(Debug, Clone)]
pub struct Runner {
    pub bin: PathBuf,
    pub cwd: PathBuf,
    pub timeout: Duration,
}

/// What `nimbus fix` is asked to analyze. Optional values are passed only when set, so a `nimbus.toml` in the
/// working directory keeps deciding the defaults; list values become one repeated flag per entry.
#[derive(Debug, Clone, Default)]
pub struct AnalyzeArgs {
    pub findings: Vec<PathBuf>,
    pub terraform_dir: PathBuf,
    pub state: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub var_files: Vec<PathBuf>,
    pub min_severity: Option<String>,
    pub include_checks: Vec<String>,
    pub exclude_checks: Vec<String>,
    pub regions: Vec<String>,
    pub accounts: Vec<String>,
    pub branch: Option<String>,
    pub base: Option<String>,
    /// Also write `report.html`.
    pub html: bool,
    pub max_disruption: Option<String>,
    pub output_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub enum RunError {
    Spawn(String),
    Timeout,
    Cancelled,
    TooLarge,
    BadOutput(String),
    /// A finished output directory could not be opened from disk.
    Open(String),
    Failed {
        code: Option<i32>,
        stderr: String,
    },
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Spawn(m) => write!(f, "could not start nimbus: {m}"),
            RunError::Timeout => write!(f, "nimbus did not finish in time and was stopped"),
            RunError::Cancelled => write!(f, "cancelled"),
            RunError::TooLarge => {
                write!(f, "nimbus produced more output than the viewer accepts")
            }
            RunError::BadOutput(m) => write!(f, "unexpected nimbus output: {m}"),
            RunError::Open(m) => write!(f, "cannot open the run: {m}"),
            RunError::Failed { code, stderr } => {
                let code =
                    code.map_or_else(|| "a signal".to_string(), |c| format!("exit code {c}"));
                if stderr.is_empty() {
                    write!(f, "nimbus failed ({code})")
                } else {
                    write!(f, "nimbus failed ({code}): {stderr}")
                }
            }
        }
    }
}

impl std::error::Error for RunError {}

/// The only environment a child ever sees: `PATH`, `HOME`, `LANG` from the parent plus fixed plain-output
/// settings. No `AWS_*`, tokens, `GITHUB_ACTIONS` or `FORCE_COLOR` can reach it.
pub fn scrubbed_env<I: IntoIterator<Item = (OsString, OsString)>>(
    parent: I,
) -> Vec<(OsString, OsString)> {
    let mut out: Vec<(OsString, OsString)> = parent
        .into_iter()
        .filter(|(k, _)| ["PATH", "HOME", "LANG"].iter().any(|n| k == OsStr::new(n)))
        .collect();
    for (k, v) in [
        ("NO_COLOR", "1"),
        ("TERM", "dumb"),
        ("PYTHONIOENCODING", "utf-8"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ] {
        out.push((k.into(), v.into()));
    }
    out
}

fn drain<R: Read + Send + 'static>(mut pipe: R, overflow: Arc<AtomicBool>) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() + n > OUTPUT_CAP {
                        overflow.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        buf
    })
}

fn truncate_chars(s: String, limit: usize) -> String {
    match s.char_indices().nth(limit) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s,
    }
}

fn failure_text(stderr: &[u8], stdout: &[u8]) -> String {
    let source = if stderr.iter().all(u8::is_ascii_whitespace) {
        stdout
    } else {
        stderr
    };
    truncate_chars(
        sanitize::block(String::from_utf8_lossy(source).trim()),
        STDERR_LIMIT,
    )
}

impl Runner {
    fn run_json<T: DeserializeOwned>(
        &self,
        args: &[OsString],
        cancel: &AtomicBool,
    ) -> Result<(T, i32), RunError> {
        let mut child = Command::new(&self.bin)
            .args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(scrubbed_env(std::env::vars_os()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RunError::Spawn(sanitize::line(&e.to_string())))?;
        let overflow = Arc::new(AtomicBool::new(false));
        let stdout = drain(child.stdout.take().expect("piped stdout"), overflow.clone());
        let stderr = drain(child.stderr.take().expect("piped stderr"), overflow.clone());

        let started = Instant::now();
        let mut stopped: Option<RunError> = None;
        let status = loop {
            if cancel.load(Ordering::SeqCst) {
                stopped = Some(RunError::Cancelled);
            } else if started.elapsed() >= self.timeout {
                stopped = Some(RunError::Timeout);
            } else if overflow.load(Ordering::SeqCst) {
                stopped = Some(RunError::TooLarge);
            }
            if stopped.is_some() {
                stop(&mut child, GRACE);
                break None;
            }
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => thread::sleep(POLL),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RunError::Spawn(sanitize::line(&e.to_string())));
                }
            }
        };
        let out = stdout.join().unwrap_or_default();
        let err = stderr.join().unwrap_or_default();
        if overflow.load(Ordering::SeqCst) {
            return Err(RunError::TooLarge);
        }
        if let Some(e) = stopped {
            return Err(e);
        }
        let code = status.and_then(|s| s.code());
        match code {
            Some(c) if DOCUMENTED_EXITS.contains(&c) => match serde_json::from_slice::<T>(&out) {
                Ok(value) => Ok((value, c)),
                Err(e) if serde_json::from_slice::<serde_json::Value>(&out).is_ok() => {
                    Err(RunError::BadOutput(sanitize::line(&e.to_string())))
                }
                Err(_) => Err(RunError::Failed {
                    code,
                    stderr: failure_text(&err, &out),
                }),
            },
            _ => Err(RunError::Failed {
                code,
                stderr: failure_text(&err, &out),
            }),
        }
    }

    /// Runs `nimbus fix --json`: the same report as `analyze`, plus the tier patches, `pr.md` and
    /// `NEXT_STEPS.md` in the output directory. The viewer only reads those files; it runs none of the printed
    /// commands.
    pub fn analyze(&self, a: &AnalyzeArgs, cancel: &AtomicBool) -> Result<(Report, i32), RunError> {
        let mut args: Vec<OsString> = vec!["fix".into()];
        let mut flag = |name: &str, value: &OsStr| {
            args.push(name.into());
            args.push(value.into());
        };
        for findings in &a.findings {
            flag("--findings", findings.as_os_str());
        }
        flag("--terraform-dir", a.terraform_dir.as_os_str());
        if let Some(state) = &a.state {
            flag("--state", state.as_os_str());
        }
        if let Some(config) = &a.config {
            flag("--config", config.as_os_str());
        }
        for var_file in &a.var_files {
            flag("--var-file", var_file.as_os_str());
        }
        if let Some(severity) = &a.min_severity {
            flag("--min-severity", OsStr::new(severity));
        }
        for (name, values) in [
            ("--include-check", &a.include_checks),
            ("--exclude-check", &a.exclude_checks),
            ("--region", &a.regions),
            ("--account", &a.accounts),
        ] {
            for value in values {
                flag(name, OsStr::new(value));
            }
        }
        if let Some(branch) = &a.branch {
            flag("--branch", OsStr::new(branch));
        }
        if let Some(base) = &a.base {
            flag("--base", OsStr::new(base));
        }
        if let Some(max) = &a.max_disruption {
            flag("--max-disruption", OsStr::new(max));
        }
        flag("--output-dir", a.output_dir.as_os_str());
        if a.html {
            args.push("--html".into());
        }
        args.push("--json".into());
        self.run_json(&args, cancel)
    }

    pub fn confirm(
        &self,
        report: &Path,
        rescan: &Path,
        cancel: &AtomicBool,
    ) -> Result<(Confirm, i32), RunError> {
        let args: Vec<OsString> = vec![
            "confirm".into(),
            "--report".into(),
            report.into(),
            "--rescan".into(),
            rescan.into(),
        ];
        self.run_json(&args, cancel)
    }

    pub fn verify_plan(
        &self,
        report: &Path,
        plan: &Path,
        cancel: &AtomicBool,
    ) -> Result<(Verdict, i32), RunError> {
        let args: Vec<OsString> = vec![
            "verify-plan".into(),
            "--report".into(),
            report.into(),
            "--plan".into(),
            plan.into(),
        ];
        self.run_json(&args, cancel)
    }

    pub fn rules(&self, cancel: &AtomicBool) -> Result<Vec<RuleInfo>, RunError> {
        self.run_json::<Vec<RuleInfo>>(&["rules".into()], cancel)
            .map(|(rules, _)| rules)
    }

    /// `nimbus hints --json`: one sentence of advice per reason code. Older engines lack the command or the flag;
    /// the caller then shows no hint.
    pub fn hints(&self, cancel: &AtomicBool) -> Result<HashMap<String, String>, RunError> {
        self.run_json::<HashMap<String, String>>(&["hints".into(), "--json".into()], cancel)
            .map(|(hints, _)| hints)
    }
}

/// Asks the child to exit (SIGTERM), waits up to `grace`, then kills it (SIGKILL) and reaps it.
fn stop(child: &mut Child, grace: Duration) {
    if terminate(child) {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => thread::sleep(POLL),
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Sends SIGTERM; false when the signal could not be sent (the caller then kills at once).
#[cfg(unix)]
fn terminate(child: &Child) -> bool {
    // The C library's `kill(2)`, which std already links; declared here so no crate is needed for one call.
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGTERM: i32 = 15;
    let Ok(pid) = i32::try_from(child.id()) else {
        return false;
    };
    // SAFETY: `pid` is our own child, not yet reaped (we hold the `Child` and have not waited on it), so the id
    // cannot have been reused; `kill` only sends a signal and touches no memory of this process.
    unsafe { kill(pid, SIGTERM) == 0 }
}

#[cfg(not(unix))]
fn terminate(_child: &Child) -> bool {
    false
}

#[cfg(all(test, unix))]
pub(crate) mod testutil {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());

    /// Scripts are written and executed under one lock: a concurrently forked child holding the write descriptor
    /// would make `exec` fail with ETXTBSY.
    pub struct Script {
        pub path: PathBuf,
        pub dir: PathBuf,
        _guard: MutexGuard<'static, ()>,
    }

    pub fn script(name: &str, body: &str) -> Script {
        let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("nimbus-tui-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fake-nimbus");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Script {
            path,
            dir,
            _guard: guard,
        }
    }

    impl Drop for Script {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::testutil::script;
    use super::*;

    fn runner(bin: &Path, cwd: &Path, timeout: Duration) -> Runner {
        Runner {
            bin: bin.into(),
            cwd: cwd.into(),
            timeout,
        }
    }

    #[test]
    fn json_output_is_parsed_with_its_exit_code() {
        let s = script(
            "json",
            r#"printf '[{"rule_id":"X","title":"t","check_ids":["a"]}]'; exit 0"#,
        );
        let rules = runner(&s.path, &s.dir, Duration::from_secs(5))
            .rules(&AtomicBool::new(false))
            .unwrap();
        assert_eq!(rules[0].rule_id, "X");
    }

    #[test]
    fn refusal_exit_code_two_still_returns_the_report() {
        let s = script(
            "refusal",
            r#"printf '{"schema_version":"1.0.0","status":"REFUSED","reason_code":"AMBIGUOUS_RESOURCE"}'; exit 2"#,
        );
        let a = AnalyzeArgs {
            findings: vec!["f".into()],
            terraform_dir: "d".into(),
            output_dir: "o".into(),
            ..AnalyzeArgs::default()
        };
        let (report, code) = runner(&s.path, &s.dir, Duration::from_secs(5))
            .analyze(&a, &AtomicBool::new(false))
            .unwrap();
        assert_eq!((report.status.as_str(), code), ("REFUSED", 2));
    }

    #[test]
    fn a_slow_child_is_killed_at_the_timeout() {
        let s = script("slow", "exec sleep 5");
        let started = Instant::now();
        let err = runner(&s.path, &s.dir, Duration::from_millis(200))
            .rules(&AtomicBool::new(false))
            .unwrap_err();
        assert!(matches!(err, RunError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_cancel_flag_stops_the_child() {
        let s = script("cancel", "exec sleep 5");
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let setter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            flag.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let err = runner(&s.path, &s.dir, Duration::from_secs(30))
            .rules(&cancel)
            .unwrap_err();
        setter.join().unwrap();
        assert!(matches!(err, RunError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// SIGTERM comes first; a child that ignores it is killed once the grace period is over.
    #[test]
    fn stop_sends_sigterm_first_and_kills_a_child_that_ignores_it() {
        let polite = script(
            "term-polite",
            r#"trap 'echo bye > "$(dirname "$0")/term"; exit 0' TERM; while :; do sleep 0.05; done"#,
        );
        let mut child = Command::new(&polite.path).spawn().unwrap();
        thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        stop(&mut child, Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            std::fs::read_to_string(polite.dir.join("term")).unwrap(),
            "bye\n",
            "the TERM trap ran"
        );
        drop(polite);

        let stubborn = script("term-stubborn", "trap '' TERM; exec sleep 30");
        let mut child = Command::new(&stubborn.path).spawn().unwrap();
        thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        stop(&mut child, Duration::from_millis(300));
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
        assert!(child.try_wait().unwrap().is_some(), "reaped");
    }

    #[test]
    fn non_json_output_fails_with_sanitized_stderr() {
        let s = script("usage", r#"printf 'bad \033[31mflag\033[0m' >&2; exit 2"#);
        let err = runner(&s.path, &s.dir, Duration::from_secs(5))
            .rules(&AtomicBool::new(false))
            .unwrap_err();
        match err {
            RunError::Failed { code, stderr } => {
                assert_eq!(code, Some(2));
                assert!(stderr.contains("bad") && !stderr.contains('\x1b'));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn json_of_the_wrong_shape_is_bad_output() {
        let s = script("shape", r#"printf '{"hello":1}'; exit 0"#);
        let err = runner(&s.path, &s.dir, Duration::from_secs(5))
            .rules(&AtomicBool::new(false))
            .unwrap_err();
        assert!(matches!(err, RunError::BadOutput(_)));
    }

    #[test]
    fn the_child_sees_only_the_scrubbed_environment() {
        // GITHUB_ACTIONS is set in the parent on CI; the scrubbed child must not see it.
        let s = script(
            "env",
            r#"printf '[{"rule_id":"%s","title":"%s","check_ids":[]}]' "${GITHUB_ACTIONS-unset}" "$NO_COLOR""#,
        );
        let rules = runner(&s.path, &s.dir, Duration::from_secs(5))
            .rules(&AtomicBool::new(false))
            .unwrap();
        assert_eq!(rules[0].rule_id, "unset");
        assert_eq!(rules[0].title, "1");
    }

    #[test]
    fn scrubbed_env_keeps_only_the_allowlist() {
        let parent = [
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("GITHUB_TOKEN", "t"),
            ("PATH", "/bin"),
            ("HOME", "/h"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let mut keys: Vec<String> = scrubbed_env(parent)
            .into_iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "HOME",
                "NO_COLOR",
                "PATH",
                "PYTHONDONTWRITEBYTECODE",
                "PYTHONIOENCODING",
                "TERM"
            ]
        );
    }

    /// The fake executable records its argument vector; shell metacharacters stay one argument each.
    #[test]
    fn analyze_and_confirm_pass_exact_argument_vectors() {
        let s = script(
            "argv",
            r#"for a in "$@"; do printf '%s\n' "$a"; done > "$(dirname "$0")/argv"; printf '{"schema_version":"1.0.0","status":"NO_CHANGE","items":[]}'"#,
        );
        let r = runner(&s.path, &s.dir, Duration::from_secs(5));
        let a = AnalyzeArgs {
            findings: vec!["f; rm -rf x".into(), "more findings".into()],
            terraform_dir: "d d".into(),
            state: Some("s".into()),
            config: Some("nimbus.toml".into()),
            var_files: vec!["a.tfvars".into(), "b.tfvars".into()],
            min_severity: Some("high".into()),
            include_checks: vec!["c1".into(), "c2".into()],
            exclude_checks: vec!["c3".into()],
            regions: vec!["eu-west-1".into()],
            accounts: vec!["123456789012".into()],
            branch: Some("fix/x".into()),
            base: Some("main".into()),
            html: true,
            max_disruption: Some("maintenance".into()),
            output_dir: "o".into(),
        };
        r.analyze(&a, &AtomicBool::new(false)).unwrap();
        let recorded = std::fs::read_to_string(s.dir.join("argv")).unwrap();
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            [
                "fix",
                "--findings",
                "f; rm -rf x",
                "--findings",
                "more findings",
                "--terraform-dir",
                "d d",
                "--state",
                "s",
                "--config",
                "nimbus.toml",
                "--var-file",
                "a.tfvars",
                "--var-file",
                "b.tfvars",
                "--min-severity",
                "high",
                "--include-check",
                "c1",
                "--include-check",
                "c2",
                "--exclude-check",
                "c3",
                "--region",
                "eu-west-1",
                "--account",
                "123456789012",
                "--branch",
                "fix/x",
                "--base",
                "main",
                "--max-disruption",
                "maintenance",
                "--output-dir",
                "o",
                "--html",
                "--json"
            ]
        );
        let (confirm, code) = r
            .confirm(
                Path::new("o/report.json"),
                Path::new("rescan.json"),
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!((confirm.status.as_str(), code), ("NO_CHANGE", 0));
        let recorded = std::fs::read_to_string(s.dir.join("argv")).unwrap();
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            [
                "confirm",
                "--report",
                "o/report.json",
                "--rescan",
                "rescan.json"
            ]
        );
    }

    #[test]
    fn optional_flags_are_left_out_when_unset_and_hints_parse_an_object() {
        let s = script(
            "hints",
            r#"for a in "$@"; do printf '%s\n' "$a"; done > "$(dirname "$0")/argv"; printf '{"NO_MATCHING_RESOURCE":"Manage it in Terraform."}'"#,
        );
        let r = runner(&s.path, &s.dir, Duration::from_secs(5));
        let hints = r.hints(&AtomicBool::new(false)).unwrap();
        assert_eq!(hints["NO_MATCHING_RESOURCE"], "Manage it in Terraform.");
        let recorded = std::fs::read_to_string(s.dir.join("argv")).unwrap();
        assert_eq!(recorded.lines().collect::<Vec<_>>(), ["hints", "--json"]);
        let a = AnalyzeArgs {
            findings: vec!["f".into()],
            terraform_dir: "d".into(),
            output_dir: "o".into(),
            ..AnalyzeArgs::default()
        };
        let _ = r.analyze(&a, &AtomicBool::new(false));
        let recorded = std::fs::read_to_string(s.dir.join("argv")).unwrap();
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            [
                "fix",
                "--findings",
                "f",
                "--terraform-dir",
                "d",
                "--output-dir",
                "o",
                "--json"
            ]
        );
    }
}
