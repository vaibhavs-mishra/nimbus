// SPDX-License-Identifier: Apache-2.0
//! Application state and input handling. Nothing here draws; see `ui`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;
use ratatui::widgets::TableState;

use crate::artifacts::{self, Checks, Loaded};
use crate::clipboard;
use crate::demo::{self, DEMOS};
use crate::mascot::Pose;
use crate::model::{Report, ResultRow, RuleInfo};
use crate::patch;
use crate::pathcheck::{self, Want};
use crate::recipes::{self, Recipe};
use crate::runner::{AnalyzeArgs, RunError, Runner};
use crate::sanitize;
use crate::theme::ColorMode;

/// The Splash advances by itself after this many 80 ms ticks.
pub const SPLASH_TICKS: u64 = 28;
const SCROLL_PAGE: u16 = 8;
const WHEEL_STEP: u16 = 3;
const STATUS_TIME: Duration = Duration::from_secs(3);
const MAX_RUNS: usize = 20;
const MAX_REPORT_FOR_LIST: u64 = 32 * 1024 * 1024;
const MAX_FILTER: usize = 64;
const MAX_FIELD: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Splash,
    Home,
    Running,
    Results,
    Error,
    Catalog,
    Form,
}

/// The tab order shared with the web UI (D15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Findings,
    Patch,
    Pr,
    Next,
    Verify,
    Catalog,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Findings,
        Tab::Patch,
        Tab::Pr,
        Tab::Next,
        Tab::Verify,
        Tab::Catalog,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Findings => "1 Findings",
            Tab::Patch => "2 Patch",
            Tab::Pr => "3 PR",
            Tab::Next => "4 Next",
            Tab::Verify => "5 Verify",
            Tab::Catalog => "6 Catalog",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

/// The status chip of the Results table (`f`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFilter {
    All,
    Proposed,
    Refused,
    NoChange,
}

impl StatusFilter {
    pub fn label(self) -> &'static str {
        match self {
            StatusFilter::All => "ALL",
            StatusFilter::Proposed => "PROPOSED",
            StatusFilter::Refused => "REFUSED",
            StatusFilter::NoChange => "NO_CHANGE",
        }
    }

    fn next(self) -> Self {
        match self {
            StatusFilter::All => StatusFilter::Proposed,
            StatusFilter::Proposed => StatusFilter::Refused,
            StatusFilter::Refused => StatusFilter::NoChange,
            StatusFilter::NoChange => StatusFilter::All,
        }
    }

    fn accepts(self, status: &str) -> bool {
        self == StatusFilter::All || self.label() == status
    }
}

/// The table order (`s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Report,
    Severity,
    Risk,
    Status,
}

impl Sort {
    pub fn label(self) -> &'static str {
        match self {
            Sort::Report => "report",
            Sort::Severity => "severity",
            Sort::Risk => "risk",
            Sort::Status => "status",
        }
    }

    fn next(self) -> Self {
        match self {
            Sort::Report => Sort::Severity,
            Sort::Severity => Sort::Risk,
            Sort::Risk => Sort::Status,
            Sort::Status => Sort::Report,
        }
    }

    fn key(self, r: &ResultRow) -> u8 {
        match self {
            Sort::Report => 0,
            Sort::Severity => r.severity_rank(),
            Sort::Risk => match r.risk() {
                "CLIENT" => 0,
                "MAINTENANCE" => 1,
                "NONE" => 2,
                _ => 3,
            },
            Sort::Status => match r.status.as_str() {
                "PROPOSED" => 0,
                "REFUSED" => 1,
                "NO_CHANGE" => 2,
                _ => 3,
            },
        }
    }
}

#[derive(Debug)]
pub enum Catalog {
    Loading,
    Ready(Vec<RuleInfo>),
    Failed(String),
}

/// What one run analyzes.
#[derive(Clone, Debug)]
pub struct Job {
    pub label: String,
    /// `args.output_dir` is the directory asked for with `--output-dir`, or empty for `./.nimbus-tui-<millis>`;
    /// every run writes to a fresh directory derived from it (see `fresh_output_dir`).
    pub args: AnalyzeArgs,
    pub plan: Option<PathBuf>,
    /// A Prowler rescan to compare with the report (`nimbus confirm`).
    pub rescan: Option<PathBuf>,
}

/// A finished `.nimbus-*` output directory in the working directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunDir {
    pub dir: PathBuf,
    pub status: String,
}

/// One selectable line of the Home screen.
#[derive(Clone, Debug)]
pub enum HomeEntry {
    Job(Box<Job>),
    NewAnalysis,
    Open(RunDir),
}

impl HomeEntry {
    pub fn label(&self) -> String {
        match self {
            HomeEntry::Job(j) => sanitize::line(&j.label),
            HomeEntry::NewAnalysis => "New analysis…".to_string(),
            HomeEntry::Open(r) => format!(
                "Open: {} · {}",
                sanitize::line(&r.dir.to_string_lossy()),
                sanitize::line(&r.status)
            ),
        }
    }
}

pub const FORM_LABELS: [&str; 6] = [
    "Findings",
    "Terraform dir",
    "State",
    "Plan",
    "Rescan",
    "Config",
];
const FIELDS: usize = FORM_LABELS.len();
const FORM_WANT: [Want; FIELDS] = [
    Want::Either,
    Want::Dir,
    Want::File,
    Want::File,
    Want::Either,
    Want::File,
];

/// The New-analysis form. `ok[i]` is `None` for an empty field, else whether the path exists inside the working
/// directory (relative, no `..`, no symlink).
#[derive(Clone, Debug, Default)]
pub struct Form {
    pub values: [String; FIELDS],
    pub cursor: [usize; FIELDS],
    pub focus: usize,
    pub ok: [Option<bool>; FIELDS],
    /// The names the last Tab offered for the focused field when it could not complete further.
    pub matches: Vec<String>,
}

fn byte_at(s: &str, chars: usize) -> usize {
    s.char_indices().nth(chars).map_or(s.len(), |(i, _)| i)
}

impl Form {
    pub fn validate(&mut self, cwd: &Path) {
        for i in 0..FIELDS {
            self.ok[i] = if self.values[i].is_empty() {
                None
            } else {
                Some(pathcheck::is_inside(cwd, &self.values[i], FORM_WANT[i]))
            };
        }
    }

    /// Findings and Terraform dir are required and valid; the optional fields are empty or valid.
    pub fn runnable(&self) -> bool {
        self.ok[0] == Some(true)
            && self.ok[1] == Some(true)
            && self.ok[2..].iter().all(|o| *o != Some(false))
    }

    pub fn job(&self) -> Job {
        let opt = |i: usize| (!self.values[i].is_empty()).then(|| PathBuf::from(&self.values[i]));
        Job {
            label: format!("Form: {} + {}", self.values[0], self.values[1]),
            args: AnalyzeArgs {
                findings: vec![PathBuf::from(&self.values[0])],
                terraform_dir: PathBuf::from(&self.values[1]),
                state: opt(2),
                config: opt(5),
                ..AnalyzeArgs::default()
            },
            plan: opt(3),
            rescan: opt(4),
        }
    }

    /// Tab in a field: completes the path the way a shell does. True when it changed the value or listed the
    /// candidates; false when there is nothing to complete (an empty field, a finished path, or a second Tab on
    /// the same candidates), so Tab moves on to the next field.
    fn complete(&mut self, cwd: &Path) -> bool {
        let f = self.focus;
        let value = &self.values[f];
        if value.is_empty() || (self.ok[f] == Some(true) && !value.ends_with('/')) {
            return false;
        }
        let completion = pathcheck::complete(cwd, value, FORM_WANT[f]);
        let extended = completion.value != *value;
        if !extended && (completion.matches.len() < 2 || !self.matches.is_empty()) {
            return false;
        }
        if extended {
            self.values[f] = completion.value;
            self.cursor[f] = self.values[f].chars().count();
        }
        self.matches = if completion.matches.len() > 1 {
            completion.matches
        } else {
            Vec::new()
        };
        true
    }

    fn insert(&mut self, c: char) {
        let f = self.focus;
        if self.values[f].chars().count() >= MAX_FIELD {
            return;
        }
        let at = byte_at(&self.values[f], self.cursor[f]);
        self.values[f].insert(at, c);
        self.cursor[f] += 1;
    }

    fn backspace(&mut self) {
        let f = self.focus;
        if self.cursor[f] > 0 {
            self.cursor[f] -= 1;
            let at = byte_at(&self.values[f], self.cursor[f]);
            self.values[f].remove(at);
        }
    }

    fn delete(&mut self) {
        let f = self.focus;
        if self.cursor[f] < self.values[f].chars().count() {
            let at = byte_at(&self.values[f], self.cursor[f]);
            self.values[f].remove(at);
        }
    }
}

pub enum Msg {
    Loaded(u64, Result<Box<Loaded>, RunError>),
    /// The verify-plan and confirm results for a run opened from disk.
    Checked(u64, Box<Checks>),
    Rules(Result<Vec<RuleInfo>, RunError>),
    Hints(Result<HashMap<String, String>, RunError>),
}

pub struct Config {
    pub runner: Runner,
    pub mode: ColorMode,
    pub inputs: Option<Job>,
    pub force_demo: bool,
}

/// Screen rectangles of the last frame, for mouse hit tests.
#[derive(Clone, Debug, Default)]
pub struct Hit {
    pub tabs: Vec<(Rect, Tab)>,
    pub table: Rect,
    pub details: Rect,
    /// Width of the Next tab text, to turn a source line into a wrapped row.
    pub next_width: u16,
}

pub struct App {
    pub runner: Runner,
    pub mode: ColorMode,
    pub inputs: Option<Job>,
    pub auto_run: bool,
    pub demos_available: bool,
    pub screen: Screen,
    pub tab: Tab,
    pub frame: u64,
    pub home_selected: usize,
    pub runs: Vec<RunDir>,
    pub form: Form,
    pub current: Option<Job>,
    /// The directory (relative to the working directory) of a run opened from disk, for `verify_opened`.
    pub opened: Option<PathBuf>,
    pub run_started: Instant,
    pub loaded: Option<Loaded>,
    pub error: Option<String>,
    pub table: TableState,
    /// Indices into `report.results` in display order (after filter and sort); the table selection indexes this.
    pub visible: Vec<usize>,
    pub filter: String,
    pub filter_input: bool,
    pub status_filter: StatusFilter,
    pub sort: Sort,
    pub detail_scroll: u16,
    pub patch_scroll: u16,
    /// Index into `artifacts::patch_names`: 0 is the chosen patch, then the disruption tiers.
    pub patch_choice: usize,
    pub next_scroll: u16,
    pub pr_scroll: u16,
    pub recipes: Vec<Recipe>,
    pub recipe_sel: usize,
    pub catalog: Catalog,
    pub catalog_scroll: u16,
    pub hints: HashMap<String, String>,
    pub help: bool,
    pub hit: Hit,
    pub quit: bool,
    status: Option<(String, Instant)>,
    clipboard: Option<String>,
    run_id: u64,
    cancel: Arc<AtomicBool>,
    tx: Sender<Msg>,
    pub rx: Receiver<Msg>,
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// `base` when nothing exists at that path below `cwd`, else the first free `base-2`, `base-3`, …: a rerun never
/// meets the directory an earlier run wrote (`OUTPUT_CONFLICT`).
pub fn fresh_output_dir(cwd: &Path, base: &Path) -> PathBuf {
    let base: PathBuf = base
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();
    let taken = |p: &Path| std::fs::symlink_metadata(cwd.join(p)).is_ok();
    if !taken(&base) {
        return base;
    }
    (2u64..)
        .map(|n| {
            let mut name = base.clone().into_os_string();
            name.push(format!("-{n}"));
            PathBuf::from(name)
        })
        .find(|p| !taken(p))
        .expect("some counter suffix is free")
}

const CEILINGS: [&str; 3] = ["none", "maintenance", "client"];

/// The `--max-disruption` that `NEXT_STEPS.md` says `nimbus.patch` was built for: the engine's effective
/// ceiling, including one a `nimbus.toml` set.
pub fn ceiling_in(next_steps: &str) -> Option<&'static str> {
    const MARK: &str = "`--max-disruption ";
    let start = next_steps.find(MARK)? + MARK.len();
    let value = next_steps[start..].split('`').next()?;
    CEILINGS.into_iter().find(|c| *c == value)
}

/// Drop-in fixes by cumulative disruption among the PROPOSED, non-migration results: (safe, up to maintenance,
/// all).
pub fn rollout(report: &Report) -> (usize, usize, usize) {
    let (mut safe, mut maint, mut all) = (0, 0, 0);
    for r in &report.results {
        let Some(rem) = &r.remediation else { continue };
        if r.status != "PROPOSED" || rem.impact == "MIGRATION" {
            continue;
        }
        all += 1;
        match rem.disruption.as_str() {
            "NONE" => {
                safe += 1;
                maint += 1;
            }
            "MAINTENANCE_WINDOW" => maint += 1,
            _ => {}
        }
    }
    (safe, maint, all)
}

/// The `.nimbus-*` directories directly below `cwd` that hold a `report.json`, newest first.
pub fn scan_runs(cwd: &Path) -> Vec<RunDir> {
    #[derive(serde::Deserialize)]
    struct StatusOnly {
        #[serde(default)]
        status: String,
    }
    let Ok(entries) = std::fs::read_dir(cwd) else {
        return Vec::new();
    };
    let mut found: Vec<(SystemTime, RunDir)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".nimbus-")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let dir = cwd.join(&name);
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        let report = dir.join(artifacts::REPORT);
        let Ok(meta) = std::fs::symlink_metadata(&report) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_REPORT_FOR_LIST {
            continue;
        }
        let status = std::fs::read(&report)
            .ok()
            .and_then(|b| serde_json::from_slice::<StatusOnly>(&b).ok())
            .map_or_else(|| "unreadable".to_string(), |s| s.status);
        found.push((
            meta.modified().unwrap_or(UNIX_EPOCH),
            RunDir {
                dir: PathBuf::from(name),
                status,
            },
        ));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.dir.cmp(&a.1.dir)));
    found.into_iter().take(MAX_RUNS).map(|(_, r)| r).collect()
}

/// The lower-cased text the filter box matches against.
fn haystack(r: &ResultRow) -> String {
    let address = r
        .target
        .as_ref()
        .map_or("", |t| t.terraform_address.as_str());
    [
        r.finding.check_id.as_str(),
        r.finding.resource_name.as_str(),
        r.rule_id.as_str(),
        r.reason_code.as_str(),
        address,
    ]
    .iter()
    .map(|s| sanitize::line(s).to_lowercase())
    .collect::<Vec<_>>()
    .join("\u{1}")
}

/// `m`: client → maintenance → none → client.
fn next_max_disruption(current: &str) -> &'static str {
    match current {
        "maintenance" => "none",
        "none" => "client",
        _ => "maintenance",
    }
}

fn wrapped_rows(line: &str, width: u16) -> usize {
    let width = usize::from(width.max(1));
    line.chars().count().max(1).div_ceil(width)
}

impl App {
    pub fn new(config: Config) -> App {
        let (tx, rx) = channel();
        let demos_available = demo::available(&config.runner.cwd);
        let auto_run = config.inputs.is_some() && !config.force_demo;
        let runs = scan_runs(&config.runner.cwd);
        App {
            runner: config.runner,
            mode: config.mode,
            inputs: config.inputs,
            auto_run,
            demos_available,
            screen: Screen::Splash,
            tab: Tab::Findings,
            frame: 0,
            home_selected: 0,
            runs,
            form: Form::default(),
            current: None,
            opened: None,
            run_started: Instant::now(),
            loaded: None,
            error: None,
            table: TableState::default(),
            visible: Vec::new(),
            filter: String::new(),
            filter_input: false,
            status_filter: StatusFilter::All,
            sort: Sort::Report,
            detail_scroll: 0,
            patch_scroll: 0,
            patch_choice: 0,
            next_scroll: 0,
            pr_scroll: 0,
            recipes: Vec::new(),
            recipe_sel: 0,
            catalog: Catalog::Loading,
            catalog_scroll: 0,
            hints: HashMap::new(),
            help: false,
            hit: Hit::default(),
            quit: false,
            status: None,
            clipboard: None,
            run_id: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            tx,
            rx,
        }
    }

    /// Ask the engine for its rule catalog and the reason-code hints, each on a thread of its own.
    pub fn request_catalog(&self) {
        let runner = self.runner.clone();
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();
        thread::spawn(move || {
            let _ = tx.send(Msg::Rules(runner.rules(&cancel)));
            let _ = tx.send(Msg::Hints(runner.hints(&cancel)));
        });
    }

    pub fn pump(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            self.on_msg(msg);
        }
    }

    pub fn on_msg(&mut self, msg: Msg) {
        match msg {
            Msg::Rules(Ok(rules)) => self.catalog = Catalog::Ready(rules),
            Msg::Rules(Err(e)) => self.catalog = Catalog::Failed(sanitize::line(&e.to_string())),
            // An engine without `hints` simply shows no advice.
            Msg::Hints(Ok(hints)) => self.hints = hints,
            Msg::Hints(Err(_)) => {}
            Msg::Loaded(id, _) | Msg::Checked(id, _) if id != self.run_id => {}
            Msg::Checked(_, checks) => {
                if let Some(loaded) = &mut self.loaded {
                    loaded.checks = *checks;
                }
            }
            Msg::Loaded(_, Ok(loaded)) => self.show(*loaded),
            Msg::Loaded(_, Err(RunError::Cancelled)) => self.go_home(),
            Msg::Loaded(_, Err(e)) => {
                self.error = Some(sanitize::block(&e.to_string()));
                self.screen = Screen::Error;
            }
        }
    }

    pub fn show(&mut self, loaded: Loaded) {
        self.recipes = loaded
            .files
            .get(artifacts::NEXT)
            .map_or_else(Vec::new, |t| recipes::parse(t));
        self.recipe_sel = 0;
        let html = loaded.report.artifacts.iter().any(|a| a == artifacts::HTML);
        self.loaded = Some(loaded);
        self.filter.clear();
        self.filter_input = false;
        self.status_filter = StatusFilter::All;
        self.sort = Sort::Report;
        self.table.select(None);
        self.rebuild_visible();
        self.tab = Tab::Findings;
        self.detail_scroll = 0;
        self.patch_scroll = 0;
        self.patch_choice = 0;
        self.next_scroll = 0;
        self.pr_scroll = 0;
        self.screen = Screen::Results;
        if html {
            let path = self.shown_path(artifacts::HTML);
            self.set_status(format!("Wrote {path}; open it in a browser"));
        }
    }

    /// `name` inside the output directory of the shown run, relative to the working directory when it is below it.
    pub fn shown_path(&self, name: &str) -> String {
        let Some(loaded) = &self.loaded else {
            return sanitize::line(name);
        };
        let dir = loaded
            .output_dir
            .strip_prefix(&self.runner.cwd)
            .unwrap_or(&loaded.output_dir);
        sanitize::line(&dir.join(name).to_string_lossy())
    }

    /// Reads a finished output directory below the working directory; nothing is started.
    pub fn open_dir(&mut self, dir: &Path) {
        let shown = sanitize::line(&dir.to_string_lossy());
        if !pathcheck::is_inside(&self.runner.cwd, &dir.to_string_lossy(), Want::Dir) {
            self.error = Some(format!(
                "Cannot open {shown}: it must be an existing directory inside the working directory, reached without `..` or a symlink."
            ));
            self.screen = Screen::Error;
            return;
        }
        match artifacts::load_dir(&self.runner.cwd.join(dir)) {
            Ok(loaded) => {
                self.current = None;
                self.opened = Some(dir.to_path_buf());
                self.show(loaded);
            }
            Err(e) => {
                self.error = Some(sanitize::block(&e.to_string()));
                self.screen = Screen::Error;
            }
        }
    }

    /// Runs `verify-plan` and `confirm` on the run opened from disk, in the background; the Verify tab shows the
    /// results when they arrive. Does nothing without a plan or a rescan, or when no run was opened.
    pub fn verify_opened(&mut self, plan: Option<PathBuf>, rescan: Option<PathBuf>) {
        if plan.is_none() && rescan.is_none() {
            return;
        }
        let (Some(dir), Some(loaded)) = (self.opened.clone(), self.loaded.as_mut()) else {
            return;
        };
        if plan.is_some() {
            loaded.checks.verify_note = Some("Verifying the plan…".to_string());
        }
        if rescan.is_some() {
            loaded.checks.confirm_note = Some("Comparing the rescan…".to_string());
        }
        self.run_id += 1;
        let (id, runner, tx, cancel) = (
            self.run_id,
            self.runner.clone(),
            self.tx.clone(),
            self.cancel.clone(),
        );
        thread::spawn(move || {
            let report = dir.join(artifacts::REPORT);
            if let Ok(checks) = artifacts::check(
                &runner,
                &report,
                plan.as_deref(),
                rescan.as_deref(),
                &cancel,
            ) {
                let _ = tx.send(Msg::Checked(id, Box::new(checks)));
            }
        });
    }

    fn go_home(&mut self) {
        self.runs = scan_runs(&self.runner.cwd);
        self.screen = Screen::Home;
    }

    /// Called every iteration with the current animation frame.
    pub fn tick(&mut self, frame: u64) {
        self.frame = frame;
        if self.screen == Screen::Splash && frame >= SPLASH_TICKS {
            self.leave_splash();
        }
    }

    fn leave_splash(&mut self) {
        self.go_home();
        if self.auto_run {
            self.auto_run = false;
            if let Some(job) = self.inputs.clone() {
                self.start_run(job);
            }
        }
    }

    pub fn pose(&self) -> Pose {
        match self.screen {
            Screen::Splash => Pose::Happy,
            Screen::Running => Pose::Thinking,
            Screen::Error => Pose::Worried,
            Screen::Results => match self.loaded.as_ref().map(|l| l.report.status.as_str()) {
                Some("PROPOSED") => Pose::Happy,
                Some("NO_CHANGE") => Pose::Sleepy,
                Some("REFUSED") => Pose::Worried,
                _ => Pose::Normal,
            },
            Screen::Home | Screen::Catalog | Screen::Form => Pose::Normal,
        }
    }

    /// Selectable Home entries: the user's inputs, the bundled demos, the form, then finished runs on disk.
    pub fn home_entries(&self) -> Vec<HomeEntry> {
        let mut entries: Vec<HomeEntry> = self
            .inputs
            .iter()
            .map(|j| HomeEntry::Job(Box::new(j.clone())))
            .collect();
        if self.demos_available {
            entries.extend(DEMOS.iter().map(|d| {
                HomeEntry::Job(Box::new(Job {
                    label: d.label.to_string(),
                    args: AnalyzeArgs {
                        findings: vec![d.findings.into()],
                        terraform_dir: d.terraform_dir.into(),
                        state: d.state.map(Into::into),
                        ..AnalyzeArgs::default()
                    },
                    plan: d.plan.map(Into::into),
                    rescan: d.rescan.map(Into::into),
                }))
            }));
        }
        entries.push(HomeEntry::NewAnalysis);
        entries.extend(self.runs.iter().cloned().map(HomeEntry::Open));
        entries
    }

    pub fn start_run(&mut self, job: Job) {
        self.cancel.store(true, Ordering::SeqCst);
        self.cancel = Arc::new(AtomicBool::new(false));
        self.run_id += 1;
        let mut args = job.args.clone();
        let base = if args.output_dir.as_os_str().is_empty() {
            PathBuf::from(format!(".nimbus-tui-{}", unix_millis()))
        } else {
            args.output_dir.clone()
        };
        args.output_dir = fresh_output_dir(&self.runner.cwd, &base);
        let (id, runner, tx, cancel, plan, rescan) = (
            self.run_id,
            self.runner.clone(),
            self.tx.clone(),
            self.cancel.clone(),
            job.plan.clone(),
            job.rescan.clone(),
        );
        self.current = Some(job);
        self.opened = None;
        self.run_started = Instant::now();
        self.screen = Screen::Running;
        thread::spawn(move || {
            let _ = tx.send(Msg::Loaded(
                id,
                artifacts::load(&runner, &args, plan.as_deref(), rescan.as_deref(), &cancel)
                    .map(Box::new),
            ));
        });
    }

    /// The `--max-disruption` the shown run used: the one this viewer passed, else the effective ceiling its
    /// `NEXT_STEPS.md` names; `None` when neither says.
    pub fn ceiling(&self) -> Option<&str> {
        self.current
            .as_ref()
            .and_then(|j| j.args.max_disruption.as_deref())
            .or_else(|| {
                self.loaded
                    .as_ref()
                    .and_then(|l| l.files.get(artifacts::NEXT))
                    .and_then(|t| ceiling_in(t))
            })
    }

    pub fn elapsed(&self) -> Duration {
        self.run_started.elapsed()
    }

    pub fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some((sanitize::line(&text.into()), Instant::now() + STATUS_TIME));
    }

    /// The transient footer message, for three seconds after it was set.
    pub fn status_text(&self) -> Option<&str> {
        self.status
            .as_ref()
            .filter(|(_, until)| Instant::now() < *until)
            .map(|(t, _)| t.as_str())
    }

    /// The pending OSC 52 sequence, for the main loop to write to the terminal once.
    pub fn take_clipboard(&mut self) -> Option<String> {
        self.clipboard.take()
    }

    /// The report row behind the selected table line.
    pub fn selected_result(&self) -> Option<usize> {
        self.table
            .selected()
            .and_then(|p| self.visible.get(p))
            .copied()
    }

    /// Recompute `visible` from the filters and sort, keeping the same result selected when it is still shown.
    pub fn rebuild_visible(&mut self) {
        let before = self.selected_result();
        let Some(loaded) = &self.loaded else {
            self.visible.clear();
            self.table.select(None);
            return;
        };
        let results = &loaded.report.results;
        let needle = self.filter.to_lowercase();
        let mut visible: Vec<usize> = (0..results.len())
            .filter(|&i| {
                let r = &results[i];
                self.status_filter.accepts(&r.status)
                    && (needle.is_empty() || haystack(r).contains(&needle))
            })
            .collect();
        let sort = self.sort;
        visible.sort_by_key(|&i| sort.key(&results[i]));
        let position = before.and_then(|b| visible.iter().position(|&i| i == b));
        let select = position.or(if visible.is_empty() { None } else { Some(0) });
        if select != position || before.is_none() {
            self.detail_scroll = 0;
        }
        self.visible = visible;
        self.table.select(select);
        // Start from the top; the table scrolls only as far as needed to show the selected row.
        *self.table.offset_mut() = 0;
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit_now();
            return;
        }
        if self.help {
            self.help = false;
            return;
        }
        let typing = self.screen == Screen::Form || self.filter_input;
        if !typing && !ctrl && key.code == KeyCode::Char('q') {
            self.quit_now();
            return;
        }
        if !typing
            && key.code == KeyCode::Char('?')
            && matches!(
                self.screen,
                Screen::Home | Screen::Error | Screen::Catalog | Screen::Results
            )
        {
            self.help = true;
            return;
        }
        match self.screen {
            Screen::Splash => self.leave_splash(),
            Screen::Home => self.home_key(key.code),
            Screen::Running => {
                if key.code == KeyCode::Esc {
                    self.cancel.store(true, Ordering::SeqCst);
                    self.run_id += 1; // anything the cancelled run still sends is stale
                    self.go_home();
                }
            }
            Screen::Error => match key.code {
                KeyCode::Char('r') => self.rerun(),
                KeyCode::Char('h') | KeyCode::Esc => self.go_home(),
                _ => {}
            },
            Screen::Catalog => match key.code {
                KeyCode::Char('h' | 'c') | KeyCode::Esc => self.go_home(),
                code => self.scroll_key(code, true),
            },
            Screen::Form => self.form_key(key),
            Screen::Results => self.results_key(key),
        }
    }

    fn quit_now(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.quit = true;
    }

    fn rerun(&mut self) {
        if let Some(job) = self.current.clone() {
            self.start_run(job);
        } else {
            self.set_status("This run was opened from disk; start a new analysis to rerun it");
        }
    }

    fn home_key(&mut self, code: KeyCode) {
        let entries = self.home_entries();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.home_selected = self.home_selected.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.home_selected = (self.home_selected + 1).min(entries.len().saturating_sub(1));
            }
            KeyCode::Enter => match entries.get(self.home_selected) {
                Some(HomeEntry::Job(job)) => self.start_run(job.as_ref().clone()),
                Some(HomeEntry::NewAnalysis) => {
                    self.form.validate(&self.runner.cwd);
                    self.screen = Screen::Form;
                }
                Some(HomeEntry::Open(run)) => {
                    let dir = run.dir.clone();
                    self.open_dir(&dir);
                }
                None => {}
            },
            KeyCode::Char('c') => self.screen = Screen::Catalog,
            _ => {}
        }
    }

    fn form_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let f = self.form.focus;
        match key.code {
            KeyCode::Esc => {
                self.go_home();
                return;
            }
            KeyCode::Enter => {
                if self.form.runnable() {
                    let job = self.form.job();
                    self.start_run(job);
                }
                return;
            }
            KeyCode::Tab => {
                if !self.form.complete(&self.runner.cwd) {
                    self.form.focus = (f + 1) % FIELDS;
                }
            }
            KeyCode::Down => self.form.focus = (f + 1) % FIELDS,
            KeyCode::BackTab | KeyCode::Up => self.form.focus = (f + FIELDS - 1) % FIELDS,
            KeyCode::Left => self.form.cursor[f] = self.form.cursor[f].saturating_sub(1),
            KeyCode::Right => {
                self.form.cursor[f] =
                    (self.form.cursor[f] + 1).min(self.form.values[f].chars().count());
            }
            KeyCode::Home => self.form.cursor[f] = 0,
            KeyCode::End => self.form.cursor[f] = self.form.values[f].chars().count(),
            KeyCode::Backspace => self.form.backspace(),
            KeyCode::Delete => self.form.delete(),
            KeyCode::Char('u') if ctrl => {
                self.form.values[f].clear();
                self.form.cursor[f] = 0;
            }
            KeyCode::Char(c) if !ctrl && !sanitize::is_unsafe(c) => self.form.insert(c),
            _ => return,
        }
        // The candidates a Tab listed belong to that field and that text only.
        if key.code != KeyCode::Tab || self.form.focus != f {
            self.form.matches.clear();
        }
        self.form.validate(&self.runner.cwd);
    }

    fn filter_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => self.filter_input = false,
            KeyCode::Esc => {
                self.filter.clear();
                self.filter_input = false;
                self.rebuild_visible();
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.rebuild_visible();
            }
            KeyCode::Char(c)
                if !sanitize::is_unsafe(c) && self.filter.chars().count() < MAX_FILTER =>
            {
                self.filter.push(c);
                self.rebuild_visible();
            }
            _ => {}
        }
    }

    fn results_key(&mut self, key: KeyEvent) {
        if self.filter_input {
            self.filter_key(key.code);
            return;
        }
        let on_table = self.tab == Tab::Findings;
        match key.code {
            KeyCode::Char(c @ '1'..='6') => {
                self.tab = Tab::ALL[usize::from(c as u8 - b'1')];
            }
            KeyCode::Char('/') if on_table => self.filter_input = true,
            KeyCode::Char('f') if on_table => {
                self.status_filter = self.status_filter.next();
                self.rebuild_visible();
            }
            KeyCode::Char('s') if on_table => {
                self.sort = self.sort.next();
                self.rebuild_visible();
            }
            KeyCode::Char('m') => self.cycle_max_disruption(),
            KeyCode::Char('t') if self.tab == Tab::Patch => self.next_patch(),
            KeyCode::Char('n') if self.tab == Tab::Patch => self.patch_jump(true),
            KeyCode::Char('p') if self.tab == Tab::Patch => self.patch_jump(false),
            KeyCode::Char(']') if self.tab == Tab::Next => self.select_recipe(true),
            KeyCode::Char('[') if self.tab == Tab::Next => self.select_recipe(false),
            KeyCode::Char('y') if self.tab == Tab::Next => self.copy_recipe(),
            KeyCode::Char('y') if self.tab == Tab::Patch => {
                let name = self.current_patch_name();
                self.copy_file(name.unwrap_or(artifacts::PATCH).to_string());
            }
            KeyCode::Char('y') if self.tab == Tab::Pr => self.copy_file(artifacts::PR.to_string()),
            KeyCode::Tab | KeyCode::Right => self.step_tab(1),
            KeyCode::BackTab | KeyCode::Left => self.step_tab(-1),
            KeyCode::Char('h') | KeyCode::Esc => self.go_home(),
            KeyCode::Char('r') => self.rerun(),
            code => self.scroll_key(code, false),
        }
    }

    /// `m`: client → maintenance → none → client from the limit the shown run used (`ceiling`), rerunning the
    /// same inputs with the next `--max-disruption`.
    fn cycle_max_disruption(&mut self) {
        let Some(mut job) = self.current.clone() else {
            self.set_status(
                "This run was opened from disk; start a new analysis to change the limit",
            );
            return;
        };
        // An unknown limit (no NEXT_STEPS.md: nothing was proposed) is the engine default, client.
        let next = next_max_disruption(self.ceiling().unwrap_or("client"));
        job.args.max_disruption = Some(next.to_string());
        self.start_run(job);
    }

    fn select_recipe(&mut self, forward: bool) {
        let n = self.recipes.len();
        if n == 0 {
            return;
        }
        self.recipe_sel = if forward {
            (self.recipe_sel + 1) % n
        } else {
            (self.recipe_sel + n - 1) % n
        };
        let width = self.hit.next_width.max(20);
        let start = self.recipes[self.recipe_sel].first_line;
        let rows: usize = self
            .loaded
            .as_ref()
            .and_then(|l| l.files.get(artifacts::NEXT))
            .map_or(0, |t| {
                // Show the recipe from its `## ` heading when it has one.
                let lines: Vec<&str> = t.lines().collect();
                let top = (0..start.min(lines.len()))
                    .rev()
                    .find(|&n| lines[n].starts_with("## "))
                    .unwrap_or(start);
                lines[..top.min(lines.len())]
                    .iter()
                    .map(|l| wrapped_rows(l, width))
                    .sum()
            });
        self.next_scroll = rows.min(usize::from(u16::MAX)) as u16;
    }

    fn copy_recipe(&mut self) {
        let Some(recipe) = self.recipes.get(self.recipe_sel) else {
            self.set_status("No recipe to copy");
            return;
        };
        let (title, sequence) = (recipe.title.clone(), clipboard::osc52(&recipe.text));
        self.copied(&title, sequence, artifacts::NEXT);
    }

    /// `y` on the Patch tab (the patch shown) and the PR tab (`pr.md`).
    fn copy_file(&mut self, name: String) {
        let sequence = self
            .loaded
            .as_ref()
            .and_then(|l| l.files.get(&name))
            .map(|text| clipboard::osc52(text));
        match sequence {
            Some(sequence) => self.copied(&name, sequence, &name),
            None => self.set_status(format!("No {name} to copy")),
        }
    }

    /// Queues the copy, or says which file to open instead when the text is too long for one.
    fn copied(&mut self, what: &str, sequence: Option<String>, file: &str) {
        match sequence {
            Some(sequence) => {
                self.clipboard = Some(sequence);
                self.set_status(format!("Copied {what} — nothing was run"));
            }
            None => {
                let path = self.shown_path(file);
                self.set_status(format!(
                    "{what} is too long to copy (over {} KiB); open {path} instead",
                    clipboard::MAX_COPY / 1024
                ));
            }
        }
    }

    fn step_tab(&mut self, by: isize) {
        let n = Tab::ALL.len() as isize;
        self.tab = Tab::ALL[(self.tab.index() as isize + by).rem_euclid(n) as usize];
    }

    fn current_patch_name(&self) -> Option<&str> {
        let l = self.loaded.as_ref()?;
        artifacts::patch_names(&l.files)
            .get(self.patch_choice)
            .copied()
    }

    fn current_patch(&self) -> Option<&str> {
        let name = self.current_patch_name()?;
        self.loaded.as_ref()?.files.get(name).map(String::as_str)
    }

    /// `t` on the Patch tab: the chosen patch, then each disruption tier, then back.
    fn next_patch(&mut self) {
        let count = self
            .loaded
            .as_ref()
            .map_or(0, |l| artifacts::patch_names(&l.files).len());
        if count > 1 {
            self.patch_choice = (self.patch_choice + 1) % count;
            self.patch_scroll = 0;
        }
    }

    /// `n`/`p` on the Patch tab: scroll to the next or previous `--- ` file header.
    fn patch_jump(&mut self, forward: bool) {
        let Some(text) = self.current_patch() else {
            return;
        };
        let starts: Vec<usize> = patch::files(text).iter().map(|f| f.start).collect();
        let here = usize::from(self.patch_scroll);
        let target = if forward {
            starts.iter().copied().find(|&s| s > here)
        } else {
            starts.iter().copied().rev().find(|&s| s < here)
        };
        if let Some(t) = target {
            self.patch_scroll = t.min(usize::from(u16::MAX)) as u16;
        }
    }

    /// Mouse: the wheel scrolls the list or text under the pointer, a left click picks a tab or a table row.
    pub fn on_mouse(&mut self, ev: MouseEvent) {
        let inside = |r: Rect| {
            ev.column >= r.x
                && ev.column < r.x + r.width
                && ev.row >= r.y
                && ev.row < r.y + r.height
        };
        match ev.kind {
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                if self.help || self.filter_input {
                    return;
                }
                let up = ev.kind == MouseEventKind::ScrollUp;
                let code = if up { KeyCode::Up } else { KeyCode::Down };
                match self.screen {
                    Screen::Home => {
                        let n = self.home_entries().len();
                        self.home_selected = if up {
                            self.home_selected.saturating_sub(1)
                        } else {
                            (self.home_selected + 1).min(n.saturating_sub(1))
                        };
                    }
                    Screen::Catalog => self.scroll_key(code, true),
                    Screen::Results => {
                        if self.tab == Tab::Findings && inside(self.hit.details) {
                            self.detail_scroll = if up {
                                self.detail_scroll.saturating_sub(WHEEL_STEP)
                            } else {
                                self.detail_scroll.saturating_add(WHEEL_STEP)
                            };
                        } else if self.tab == Tab::Findings {
                            self.scroll_key(code, false);
                        } else {
                            for _ in 0..WHEEL_STEP {
                                self.scroll_key(code, false);
                            }
                        }
                    }
                    _ => {}
                }
            }
            MouseEventKind::Down(MouseButton::Left)
                if self.screen == Screen::Results && !self.help =>
            {
                if let Some((_, tab)) = self.hit.tabs.iter().find(|(r, _)| inside(*r)) {
                    self.tab = *tab;
                } else if self.tab == Tab::Findings && inside(self.hit.table) {
                    // Border, then the header row.
                    let first = self.hit.table.y + 2;
                    if ev.row >= first {
                        let position = self.table.offset() + usize::from(ev.row - first);
                        if position < self.visible.len() {
                            self.table.select(Some(position));
                            self.detail_scroll = 0;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Up/Down/PgUp/PgDn for whichever list or text is in front.
    fn scroll_key(&mut self, code: KeyCode, catalog_screen: bool) {
        let up = matches!(code, KeyCode::Up | KeyCode::Char('k'));
        let down = matches!(code, KeyCode::Down | KeyCode::Char('j'));
        let page_up = code == KeyCode::PageUp;
        let page_down = code == KeyCode::PageDown;
        if !(up || down || page_up || page_down) {
            return;
        }
        let tab = if catalog_screen {
            Tab::Catalog
        } else {
            self.tab
        };
        match tab {
            Tab::Findings => {
                if page_up || page_down {
                    let step = SCROLL_PAGE;
                    self.detail_scroll = if page_up {
                        self.detail_scroll.saturating_sub(step)
                    } else {
                        self.detail_scroll + step
                    };
                } else {
                    let count = self.visible.len();
                    let current = self.table.selected().unwrap_or(0);
                    let next = if up {
                        current.saturating_sub(1)
                    } else {
                        (current + 1).min(count.saturating_sub(1))
                    };
                    if count > 0 && next != current {
                        self.table.select(Some(next));
                        self.detail_scroll = 0;
                    }
                }
            }
            Tab::Patch => {
                let max = self
                    .current_patch()
                    .map_or(0, |p| p.lines().count().saturating_sub(1))
                    as u16;
                self.patch_scroll = bump(self.patch_scroll, up, down, page_up, page_down, max);
            }
            Tab::Pr | Tab::Next => {
                let (name, scroll) = if tab == Tab::Pr {
                    (artifacts::PR, &mut self.pr_scroll)
                } else {
                    (artifacts::NEXT, &mut self.next_scroll)
                };
                let max = self.loaded.as_ref().map_or(0, |l| {
                    l.files
                        .get(name)
                        .map_or(0, |p| p.lines().count().saturating_sub(1))
                }) as u16;
                *scroll = bump(*scroll, up, down, page_up, page_down, max);
            }
            Tab::Verify => {}
            Tab::Catalog => {
                let max = match &self.catalog {
                    Catalog::Ready(rules) => rules.len().saturating_sub(1) as u16,
                    _ => 0,
                };
                self.catalog_scroll = bump(self.catalog_scroll, up, down, page_up, page_down, max);
            }
        }
    }
}

fn bump(value: u16, up: bool, down: bool, page_up: bool, page_down: bool, max: u16) -> u16 {
    let next = if up {
        value.saturating_sub(1)
    } else if down {
        value.saturating_add(1)
    } else if page_up {
        value.saturating_sub(SCROLL_PAGE)
    } else if page_down {
        value.saturating_add(SCROLL_PAGE)
    } else {
        value
    };
    next.min(max)
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use crate::model::Report;
    use std::path::Path;

    /// An app in the Results screen for a report under `fixtures/expected/<name>`, loaded the way `artifacts::load`
    /// would (artifact names validated, text sanitized).
    pub fn golden_app(name: &str, cwd: &str) -> App {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/expected")
            .join(name);
        let report: Report =
            serde_json::from_str(&std::fs::read_to_string(dir.join("report.json")).unwrap())
                .unwrap();
        let mut files = std::collections::BTreeMap::new();
        let names: Vec<String> = report
            .artifacts
            .iter()
            .chain(report.results.iter().flat_map(|r| r.artifacts.iter()))
            .cloned()
            .collect();
        for n in names {
            if let Some(text) = artifacts::read(&dir, &n) {
                files.insert(n, text);
            }
        }
        let sections =
            crate::patch::sections(files.get(artifacts::PATCH).map_or("", String::as_str));
        let mut app = App::new(Config {
            runner: Runner {
                bin: "/nonexistent/nimbus".into(),
                cwd: cwd.into(),
                timeout: Duration::from_secs(1),
            },
            mode: ColorMode::TrueColor,
            inputs: None,
            force_demo: false,
        });
        app.show(Loaded {
            report,
            exit_code: 0,
            output_dir: dir,
            files,
            sections,
            checks: Checks {
                verify_note: Some(artifacts::NO_PLAN.into()),
                ..Checks::default()
            },
        });
        app
    }

    /// `golden_app` with a job that "produced" the report, as a run from the Home screen would have.
    pub fn golden_app_with_job(name: &str) -> App {
        let mut app = golden_app(name, "/nonexistent");
        app.current = Some(Job {
            label: "demo".into(),
            args: AnalyzeArgs {
                findings: vec!["f".into()],
                terraform_dir: "d".into(),
                ..AnalyzeArgs::default()
            },
            plan: None,
            rescan: None,
        });
        app
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{golden_app, golden_app_with_job};
    use super::*;

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn checks(app: &App) -> Vec<String> {
        let results = &app.loaded.as_ref().unwrap().report.results;
        app.visible
            .iter()
            .map(|&i| results[i].finding.check_id.clone())
            .collect()
    }

    #[test]
    fn quit_keys() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.quit);
        let mut app = golden_app("real_v04", "/nonexistent");
        press(&mut app, KeyCode::Char('q'));
        assert!(app.quit);
    }

    #[test]
    fn tabs_wrap_and_number_keys_select_in_the_shared_order() {
        let mut app = golden_app("real_v04", "/nonexistent");
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.tab, Tab::Catalog);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.tab, Tab::Findings);
        let titles: Vec<&str> = Tab::ALL.iter().map(|t| t.title()).collect();
        assert_eq!(
            titles,
            [
                "1 Findings",
                "2 Patch",
                "3 PR",
                "4 Next",
                "5 Verify",
                "6 Catalog"
            ]
        );
        for (key, tab) in ('1'..='6').zip(Tab::ALL) {
            press(&mut app, KeyCode::Char(key));
            assert_eq!(app.tab, tab);
        }
        press(&mut app, KeyCode::Char('7'));
        assert_eq!(app.tab, Tab::Catalog);
    }

    #[test]
    fn t_cycles_the_chosen_patch_and_the_tiers_on_the_patch_tab_only() {
        let mut app = golden_app("real_v04", "/nonexistent");
        let loaded = app.loaded.as_mut().unwrap();
        for name in [
            "tiers/all.patch",
            "tiers/maintenance.patch",
            "tiers/safe.patch",
        ] {
            loaded.files.insert(name.into(), "--- a/x\n".into());
        }
        assert_eq!(
            artifacts::patch_names(&loaded.files),
            [
                "nimbus.patch",
                "tiers/safe.patch",
                "tiers/maintenance.patch",
                "tiers/all.patch"
            ]
        );
        press(&mut app, KeyCode::Char('t'));
        assert_eq!(app.patch_choice, 0, "t does nothing outside the Patch tab");
        press(&mut app, KeyCode::Char('2'));
        app.patch_scroll = 3;
        for expected in [1, 2, 3, 0] {
            press(&mut app, KeyCode::Char('t'));
            assert_eq!((app.patch_choice, app.patch_scroll), (expected, 0));
            app.patch_scroll = 3;
        }
    }

    #[test]
    fn a_report_without_tiers_keeps_the_single_patch() {
        let mut app = golden_app("real_v04", "/nonexistent");
        press(&mut app, KeyCode::Char('2'));
        press(&mut app, KeyCode::Char('t'));
        assert_eq!(app.patch_choice, 0);
    }

    #[test]
    fn selection_moves_inside_the_list_and_resets_the_details_scroll() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.detail_scroll = 5;
        press(&mut app, KeyCode::Down);
        assert_eq!((app.table.selected(), app.detail_scroll), (Some(1), 0));
        for _ in 0..40 {
            press(&mut app, KeyCode::Down);
        }
        assert_eq!(app.table.selected(), Some(9));
        press(&mut app, KeyCode::Up);
        assert_eq!(app.table.selected(), Some(8));
    }

    #[test]
    fn stale_run_results_are_ignored() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.screen = Screen::Running;
        app.run_id = 5;
        app.on_msg(Msg::Loaded(4, Err(RunError::Timeout)));
        assert_eq!(app.screen, Screen::Running);
        app.on_msg(Msg::Loaded(5, Err(RunError::Timeout)));
        assert_eq!(app.screen, Screen::Error);
    }

    #[test]
    fn escape_on_the_running_screen_returns_home_and_drops_late_results() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.screen = Screen::Running;
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen, Screen::Home);
        app.on_msg(Msg::Loaded(app.run_id - 1, Err(RunError::Timeout)));
        assert_eq!(app.screen, Screen::Home);
    }

    #[test]
    fn the_splash_leaves_on_a_key_or_after_its_ticks() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.screen = Screen::Splash;
        app.tick(SPLASH_TICKS - 1);
        assert_eq!(app.screen, Screen::Splash);
        app.tick(SPLASH_TICKS);
        assert_eq!(app.screen, Screen::Home);
        app.screen = Screen::Splash;
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.screen, Screen::Home);
    }

    #[test]
    fn the_pose_follows_the_report_status() {
        let mut app = golden_app("real_v04", "/nonexistent");
        assert_eq!(app.pose(), Pose::Happy);
        app.loaded.as_mut().unwrap().report.status = "REFUSED".into();
        assert_eq!(app.pose(), Pose::Worried);
        app.loaded.as_mut().unwrap().report.status = "NO_CHANGE".into();
        assert_eq!(app.pose(), Pose::Sleepy);
    }

    #[test]
    fn the_filter_matches_check_resource_rule_reason_and_address_case_insensitively() {
        let mut app = golden_app("real_v06", "/nonexistent");
        assert_eq!(app.visible.len(), 24);
        press(&mut app, KeyCode::Char('/'));
        assert!(app.filter_input);
        // `q` and `f` are text while typing, not quit or a status chip.
        type_text(&mut app, "SQS");
        assert!(!app.quit && app.status_filter == StatusFilter::All);
        assert_eq!(checks(&app), ["sqs_queues_server_side_encryption_enabled"]);
        press(&mut app, KeyCode::Enter);
        assert!(!app.filter_input && app.filter == "SQS");
        // Reason code and address are searched too.
        for (text, min) in [
            ("no_matching_resource", 1),
            ("aws_s3_bucket.", 1),
            ("cog-pwd", 5),
        ] {
            app.filter = text.into();
            app.rebuild_visible();
            assert!(app.visible.len() >= min, "{text}: {}", app.visible.len());
        }
        app.filter = "zzz-nothing".into();
        app.rebuild_visible();
        assert!(app.visible.is_empty() && app.table.selected().is_none());
        assert_eq!(app.selected_result(), None);
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Esc);
        assert_eq!((app.filter.as_str(), app.visible.len()), ("", 24));
        assert_eq!(app.table.selected(), Some(0));
    }

    #[test]
    fn status_chip_and_sort_modes_reorder_the_visible_rows_and_keep_the_selection() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.status_filter, StatusFilter::Proposed);
        assert_eq!(app.visible.len(), 18);
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(
            (app.status_filter, app.visible.len()),
            (StatusFilter::Refused, 6)
        );
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.status_filter, StatusFilter::NoChange);
        assert!(app.visible.is_empty());
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.status_filter, StatusFilter::All);

        let results = app.loaded.as_ref().unwrap().report.results.clone();
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort, Sort::Severity);
        let ranks: Vec<u8> = app
            .visible
            .iter()
            .map(|&i| results[i].severity_rank())
            .collect();
        assert!(ranks.windows(2).all(|w| w[0] <= w[1]));
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort, Sort::Risk);
        let risks: Vec<&str> = app.visible.iter().map(|&i| results[i].risk()).collect();
        assert_eq!(risks.first(), Some(&"CLIENT"));
        assert_eq!(risks.last(), Some(&"-"));
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort, Sort::Status);
        assert_eq!(results[app.visible[0]].status, "PROPOSED");
        assert_eq!(results[*app.visible.last().unwrap()].status, "REFUSED");
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort, Sort::Report);
        assert_eq!(app.visible, (0..24).collect::<Vec<_>>());

        // The selected result stays selected through a re-sort, and the table position follows it.
        app.table.select(Some(7));
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.selected_result(), Some(7));
        assert_eq!(app.visible[app.table.selected().unwrap()], 7);
    }

    #[test]
    fn rollout_counts_are_cumulative_over_proposed_drop_in_fixes() {
        let app = golden_app("real_v06", "/nonexistent");
        assert_eq!(rollout(&app.loaded.as_ref().unwrap().report), (12, 12, 18));
    }

    #[test]
    fn m_cycles_the_limit_and_reruns_the_same_job() {
        let mut app = golden_app_with_job("real_v06");
        let limit = |app: &App| app.current.as_ref().unwrap().args.max_disruption.clone();
        assert_eq!(limit(&app), None);
        for expected in ["maintenance", "none", "client", "maintenance"] {
            press(&mut app, KeyCode::Char('m'));
            assert_eq!(limit(&app).as_deref(), Some(expected));
            assert_eq!(app.screen, Screen::Running);
            app.screen = Screen::Results;
        }
        let mut opened = golden_app("real_v06", "/nonexistent");
        press(&mut opened, KeyCode::Char('m'));
        assert_eq!(opened.screen, Screen::Results);
        assert!(opened.status_text().is_some());
    }

    #[test]
    fn the_form_validates_paths_and_runs_only_when_required_fields_are_good() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let mut app = golden_app("real_v06", &root);
        app.screen = Screen::Form;
        assert!(!app.form.runnable());
        type_text(&mut app, "fixtures/ocsf/real_v06.json");
        assert_eq!(app.form.ok[0], Some(true));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Form, "Terraform dir is still missing");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "../etc");
        assert_eq!(app.form.ok[1], Some(false));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Form, "a wrong path does nothing");
        app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!((app.form.values[1].as_str(), app.form.ok[1]), ("", None));
        type_text(&mut app, "fixtures/terraform/real_v06");
        assert_eq!(app.form.ok[1], Some(true));
        assert!(app.form.runnable());
        // An optional field with a bad path blocks the run; an empty one does not.
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "nope.json");
        assert_eq!(app.form.ok[2], Some(false));
        assert!(!app.form.runnable());
        for _ in 0..9 {
            press(&mut app, KeyCode::Backspace);
        }
        assert_eq!(app.form.ok[2], None);
        assert!(app.form.runnable());
        let job = app.form.job();
        assert_eq!(
            job.args.findings,
            [PathBuf::from("fixtures/ocsf/real_v06.json")]
        );
        assert!(job.args.state.is_none() && job.args.config.is_none() && job.plan.is_none());
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Running);
        // Esc leaves the form for Home; `q` types instead of quitting.
        app.screen = Screen::Form;
        press(&mut app, KeyCode::Char('q'));
        assert!(!app.quit);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen, Screen::Home);
    }

    #[test]
    fn form_editing_moves_the_cursor_and_wraps_the_focus() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.screen = Screen::Form;
        type_text(&mut app, "abd");
        press(&mut app, KeyCode::Left);
        type_text(&mut app, "c");
        assert_eq!(app.form.values[0], "abcd");
        press(&mut app, KeyCode::Delete);
        assert_eq!(app.form.values[0], "abc");
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.form.focus, 5);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.form.focus, 0);
        type_text(&mut app, "é");
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.form.values[0], "abc");
    }

    #[test]
    fn home_lists_the_form_and_previous_runs_and_opens_them() {
        let root = std::env::temp_dir().join(format!("nimbus-tui-home-{}", std::process::id()));
        let run = root.join(".nimbus-tui-1");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/expected/real_v06/report.json"),
            run.join("report.json"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join(".nimbus-empty")).unwrap();
        let mut app = golden_app("real_v04", root.to_str().unwrap());
        app.runs = scan_runs(&root);
        assert_eq!(
            app.runs,
            [RunDir {
                dir: ".nimbus-tui-1".into(),
                status: "PROPOSED".into()
            }]
        );
        let labels: Vec<String> = app.home_entries().iter().map(HomeEntry::label).collect();
        assert_eq!(labels, ["New analysis…", "Open: .nimbus-tui-1 · PROPOSED"]);
        app.screen = Screen::Home;
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, Screen::Results);
        assert_eq!(app.loaded.as_ref().unwrap().report.results.len(), 24);
        assert!(app.current.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn open_dir_refuses_paths_outside_the_working_directory() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.open_dir(Path::new("../x"));
        assert_eq!(app.screen, Screen::Error);
        app.open_dir(Path::new("/etc"));
        assert!(
            app.error
                .as_deref()
                .unwrap()
                .contains("inside the working directory")
        );
    }

    #[test]
    fn y_copies_the_selected_recipe_as_osc52_and_nothing_else() {
        let mut app = golden_app("real_v06", "/nonexistent");
        assert_eq!(app.recipes.len(), 4);
        press(&mut app, KeyCode::Char('4'));
        press(&mut app, KeyCode::Char('y'));
        let sequence = app.take_clipboard().expect("clipboard sequence");
        let text = app.recipes[0].text.clone();
        assert_eq!(
            sequence,
            format!("\x1b]52;c;{}\x07", clipboard::base64(text.as_bytes()))
        );
        assert!(app.status_text().unwrap().contains("nothing was run"));
        assert!(app.take_clipboard().is_none());
        press(&mut app, KeyCode::Char(']'));
        assert_eq!(app.recipe_sel, 1);
        assert!(app.next_scroll > 0);
        press(&mut app, KeyCode::Char('['));
        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.recipe_sel, 3, "selection wraps");
        // `y` only copies on the Next tab.
        press(&mut app, KeyCode::Char('1'));
        press(&mut app, KeyCode::Char('y'));
        assert!(app.take_clipboard().is_none());
    }

    #[test]
    fn n_and_p_jump_between_patch_file_headers() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('2'));
        let starts: Vec<usize> = patch::files(app.current_patch().unwrap())
            .iter()
            .map(|f| f.start)
            .collect();
        assert!(starts.len() >= 4, "{starts:?}");
        assert_eq!(app.patch_scroll, 0);
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(usize::from(app.patch_scroll), starts[1]);
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(usize::from(app.patch_scroll), starts[2]);
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(usize::from(app.patch_scroll), starts[1]);
        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.patch_scroll, 0);
    }

    #[test]
    fn question_mark_opens_help_and_any_key_closes_it_without_acting() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('?'));
        assert!(app.help);
        press(&mut app, KeyCode::Char('q'));
        assert!(!app.help && !app.quit);
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('?'));
        assert!(!app.help, "? is text in the filter box");
        assert_eq!(app.filter, "?");
    }

    #[test]
    fn mouse_clicks_pick_rows_and_tabs_and_the_wheel_scrolls() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.hit = Hit {
            tabs: vec![
                (Rect::new(0, 5, 11, 1), Tab::Findings),
                (Rect::new(12, 5, 9, 1), Tab::Patch),
            ],
            table: Rect::new(0, 6, 60, 12),
            details: Rect::new(60, 6, 40, 12),
            next_width: 80,
        };
        let click = |col, row| MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        };
        app.on_mouse(click(3, 6 + 2 + 4));
        assert_eq!(app.table.selected(), Some(4));
        app.on_mouse(click(3, 6 + 2 + 40));
        assert_eq!(app.table.selected(), Some(4), "below the rows does nothing");
        app.on_mouse(click(13, 5));
        assert_eq!(app.tab, Tab::Patch);
        let wheel = |kind, col, row| MouseEvent {
            kind,
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        };
        app.tab = Tab::Findings;
        app.on_mouse(wheel(MouseEventKind::ScrollDown, 70, 8));
        assert_eq!(app.detail_scroll, WHEEL_STEP);
        app.on_mouse(wheel(MouseEventKind::ScrollDown, 5, 8));
        assert_eq!(app.table.selected(), Some(5));
        app.tab = Tab::Patch;
        app.on_mouse(wheel(MouseEventKind::ScrollDown, 5, 8));
        assert_eq!(app.patch_scroll, WHEEL_STEP);
    }

    #[test]
    fn hints_arrive_as_messages_and_a_failure_leaves_none() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.on_msg(Msg::Hints(Err(RunError::Timeout)));
        assert!(app.hints.is_empty());
        app.on_msg(Msg::Hints(Ok(HashMap::from([("X".into(), "do y".into())]))));
        assert_eq!(app.hints["X"], "do y");
    }

    #[test]
    fn reruns_get_a_fresh_output_directory_with_a_counter_suffix() {
        let root = std::env::temp_dir().join(format!("nimbus-tui-fresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let fresh = |base: &str| fresh_output_dir(&root, Path::new(base));
        assert_eq!(fresh("out"), PathBuf::from("out"));
        std::fs::create_dir(root.join("out")).unwrap();
        assert_eq!(fresh("out"), PathBuf::from("out-2"));
        assert_eq!(fresh("./out/"), PathBuf::from("out-2"));
        std::fs::write(root.join("out-2"), "a file also takes the name").unwrap();
        assert_eq!(fresh("out"), PathBuf::from("out-3"));
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        assert_eq!(fresh("a/b"), PathBuf::from("a/b-2"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn m_starts_from_the_limit_the_report_names_not_an_assumed_client() {
        let next = |app: &App| app.loaded.as_ref().unwrap().files[artifacts::NEXT].clone();
        let mut app = golden_app_with_job("real_v06");
        assert_eq!(ceiling_in(&next(&app)), Some("client"));
        assert_eq!(app.ceiling(), Some("client"));
        // A nimbus.toml with `max_disruption = "none"` made the run's ceiling none: `m` goes on to client.
        let text = next(&app).replace("`--max-disruption client`", "`--max-disruption none`");
        app.loaded
            .as_mut()
            .unwrap()
            .files
            .insert(artifacts::NEXT.into(), text);
        assert_eq!(app.ceiling(), Some("none"));
        press(&mut app, KeyCode::Char('m'));
        let limit = app.current.as_ref().unwrap().args.max_disruption.clone();
        assert_eq!(limit.as_deref(), Some("client"));
        // Without NEXT_STEPS.md the engine default applies.
        let mut app = golden_app_with_job("real_v04");
        assert_eq!(app.ceiling(), None);
        press(&mut app, KeyCode::Char('m'));
        let limit = app.current.as_ref().unwrap().args.max_disruption.clone();
        assert_eq!(limit.as_deref(), Some("maintenance"));
        assert_eq!(ceiling_in("(`--max-disruption bogus`)"), None);
    }

    #[test]
    fn y_copies_the_shown_patch_and_the_pr_text_or_names_the_file_to_open() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('2'));
        press(&mut app, KeyCode::Char('t'));
        press(&mut app, KeyCode::Char('y'));
        let patch = app.loaded.as_ref().unwrap().files["tiers/safe.patch"].clone();
        assert_eq!(
            app.take_clipboard().unwrap(),
            clipboard::osc52(&patch).unwrap()
        );
        assert!(
            app.status_text()
                .unwrap()
                .contains("Copied tiers/safe.patch")
        );
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Char('y'));
        let pr = app.loaded.as_ref().unwrap().files[artifacts::PR].clone();
        assert_eq!(
            app.take_clipboard().unwrap(),
            clipboard::osc52(&pr).unwrap()
        );
        app.loaded
            .as_mut()
            .unwrap()
            .files
            .insert(artifacts::PR.into(), "x".repeat(clipboard::MAX_COPY + 1));
        press(&mut app, KeyCode::Char('y'));
        assert!(app.take_clipboard().is_none());
        let status = app.status_text().unwrap();
        assert!(
            status.contains("too long") && status.contains("pr.md"),
            "{status}"
        );
    }

    #[test]
    fn a_recipe_too_long_to_copy_points_at_next_steps() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.recipes[0].text = "x".repeat(clipboard::MAX_COPY + 1);
        press(&mut app, KeyCode::Char('4'));
        press(&mut app, KeyCode::Char('y'));
        assert!(app.take_clipboard().is_none());
        let status = app.status_text().unwrap();
        assert!(
            status.contains("open") && status.contains("NEXT_STEPS.md"),
            "{status}"
        );
    }

    #[test]
    fn tab_completes_form_paths_lists_candidates_and_then_moves_on() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let mut app = golden_app("real_v06", &root);
        app.screen = Screen::Form;
        type_text(&mut app, "fixtures/oc");
        press(&mut app, KeyCode::Tab);
        assert_eq!(
            (app.form.values[0].as_str(), app.form.focus),
            ("fixtures/ocsf/", 0)
        );
        assert_eq!(app.form.cursor[0], "fixtures/ocsf/".len());
        type_text(&mut app, "real_v0");
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.form.values[0], "fixtures/ocsf/real_v0");
        assert!(
            app.form
                .matches
                .contains(&"real_v06_rescan1.json".to_string())
        );
        assert_eq!(app.form.focus, 0);
        type_text(&mut app, "4");
        assert!(app.form.matches.is_empty(), "typing drops the list");
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.form.values[0], "fixtures/ocsf/real_v04.json");
        assert_eq!(app.form.ok[0], Some(true));
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.form.focus, 1, "a finished path lets Tab move on");
        type_text(&mut app, "fixtures/terraform/real_v0");
        press(&mut app, KeyCode::Tab);
        assert!(!app.form.matches.is_empty());
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.form.focus, 2, "a second Tab on the same list moves on");
        assert!(app.form.matches.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn an_opened_run_is_verified_against_a_plan_in_the_background() {
        let s = crate::runner::testutil::script(
            "verify-opened",
            r#"for a in "$@"; do printf '%s\n' "$a"; done > "$(dirname "$0")/argv"; printf '{"status":"PASS","reason_code":"DROP_IN_CONFIRMED","message":"ok","checks":[]}'"#,
        );
        std::fs::create_dir_all(s.dir.join("run")).unwrap();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/expected/real_v06/report.json"),
            s.dir.join("run/report.json"),
        )
        .unwrap();
        let mut app = golden_app("real_v06", s.dir.to_str().unwrap());
        app.runner.bin = s.path.clone();
        app.open_dir(Path::new("run"));
        assert_eq!(app.screen, Screen::Results);
        app.verify_opened(Some("plan.json".into()), None);
        let checks = || &app.loaded.as_ref().unwrap().checks;
        assert_eq!(checks().verify_note.as_deref(), Some("Verifying the plan…"));
        let msg = app.rx.recv_timeout(Duration::from_secs(10)).unwrap();
        app.on_msg(msg);
        let checks = &app.loaded.as_ref().unwrap().checks;
        let (verdict, code) = checks.verdict.as_ref().expect("verdict");
        assert_eq!((verdict.status.as_str(), *code), ("PASS", 0));
        let argv = std::fs::read_to_string(s.dir.join("argv")).unwrap();
        assert_eq!(
            argv.lines().collect::<Vec<_>>(),
            [
                "verify-plan",
                "--report",
                "run/report.json",
                "--plan",
                "plan.json"
            ]
        );
        // A result for an older request is dropped.
        app.on_msg(Msg::Checked(app.run_id - 1, Box::default()));
        assert!(app.loaded.as_ref().unwrap().checks.verdict.is_some());
    }
}
