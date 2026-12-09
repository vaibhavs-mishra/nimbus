// SPDX-License-Identifier: Apache-2.0
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{ArgGroup, Parser};
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};

use nimbus_tui::app::{App, Config, Job};
use nimbus_tui::runner::{AnalyzeArgs, Runner};
use nimbus_tui::theme::{ColorMode, ThemeChoice};
use nimbus_tui::ui;

const TICK: Duration = Duration::from_millis(80);

/// Terminal UI for Nimbus. It runs the `nimbus` CLI and renders its report; it never applies anything.
///
/// Run it from the directory that contains your Terraform and findings files (all paths must be inside it), or from
/// the Nimbus repository root to use the bundled demos.
#[derive(Parser, Debug)]
#[command(name = "nimbus-tui", version)]
#[command(group(ArgGroup::new("source").args(["findings", "open"])))]
struct Cli {
    /// Prowler findings: an OCSF JSON, CSV or ASFF file, or a directory of them; repeatable.
    #[arg(long, value_name = "PATH", requires = "terraform_dir")]
    findings: Vec<PathBuf>,
    /// Terraform root directory to scan.
    #[arg(long, requires = "findings")]
    terraform_dir: Option<PathBuf>,
    /// `terraform show -json` state, used to match resources by id or ARN.
    #[arg(long, requires = "findings")]
    state: Option<PathBuf>,
    /// Terraform .tfvars/.tfvars.json read (never changed) to resolve variables; repeatable.
    #[arg(long, value_name = "FILE", requires = "findings")]
    var_file: Vec<PathBuf>,
    /// Skip findings below this severity: informational, low, medium, high or critical.
    #[arg(long, value_name = "SEVERITY", requires = "findings")]
    min_severity: Option<String>,
    /// Only these Prowler check ids; repeatable.
    #[arg(long, value_name = "CHECK", requires = "findings")]
    include_check: Vec<String>,
    /// Skip these Prowler check ids; repeatable.
    #[arg(long, value_name = "CHECK", requires = "findings")]
    exclude_check: Vec<String>,
    /// Only findings in these regions; repeatable.
    #[arg(long, value_name = "REGION", requires = "findings")]
    region: Vec<String>,
    /// Only findings in these account ids; repeatable.
    #[arg(long, value_name = "ACCOUNT", requires = "findings")]
    account: Vec<String>,
    /// Branch name used in the printed git recipes.
    #[arg(long, requires = "findings")]
    branch: Option<String>,
    /// Base branch used in the printed `gh pr create` recipe.
    #[arg(long, requires = "findings")]
    base: Option<String>,
    /// Also write one self-contained report.html to the output directory.
    #[arg(long, requires = "findings")]
    html: bool,
    /// `terraform show -json` plan to verify against the proposal (of the run, or of the `--open`ed directory).
    #[arg(long, requires = "source")]
    plan: Option<PathBuf>,
    /// Prowler OCSF findings from a rescan you ran after applying; compared with the report by `nimbus confirm`.
    #[arg(long, requires = "source")]
    rescan: Option<PathBuf>,
    /// `nimbus.toml` to use instead of the one in the working directory.
    #[arg(long, requires = "findings")]
    config: Option<PathBuf>,
    /// Output directory (default: ./.nimbus-tui-<millis>). A rerun that would reuse an existing directory writes to
    /// `<dir>-2`, `<dir>-3`, … instead.
    #[arg(long)]
    output_dir: Option<PathBuf>,
    /// Open a finished output directory (it must hold a report.json); nothing is analyzed again.
    #[arg(long, value_name = "DIR")]
    open: Option<PathBuf>,
    /// Seconds each nimbus command may run; it then gets SIGTERM, and SIGKILL 5 seconds later.
    #[arg(long, value_name = "SECONDS", default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout: u64,
    /// Path of the nimbus executable.
    #[arg(long, env = "NIMBUS_BIN", default_value = "nimbus")]
    nimbus_bin: PathBuf,
    /// Colour theme. `auto` picks light when COLORFGBG names a light background; NO_COLOR always wins.
    #[arg(long, value_enum, default_value = "auto")]
    theme: ThemeChoice,
    /// Open the demo picker even when --findings is given.
    #[arg(long)]
    demo: bool,
}

fn name_of(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Pass the terminal-clipboard escape sequence of a copy through to the terminal.
fn write_clipboard(sequence: &str) {
    let mut out = std::io::stdout();
    let _ = out.write_all(sequence.as_bytes());
    let _ = out.flush();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().context("cannot read the working directory")?;
    let inputs = match (cli.findings.is_empty(), cli.terraform_dir) {
        (false, Some(terraform_dir)) => {
            let findings: Vec<String> = cli.findings.iter().map(|f| name_of(f)).collect();
            Some(Job {
                label: format!(
                    "Your inputs: {} + {}",
                    findings.join(", "),
                    name_of(&terraform_dir)
                ),
                args: AnalyzeArgs {
                    findings: cli.findings,
                    terraform_dir,
                    state: cli.state,
                    config: cli.config,
                    var_files: cli.var_file,
                    min_severity: cli.min_severity,
                    include_checks: cli.include_check,
                    exclude_checks: cli.exclude_check,
                    regions: cli.region,
                    accounts: cli.account,
                    branch: cli.branch,
                    base: cli.base,
                    html: cli.html,
                    max_disruption: None,
                    output_dir: cli.output_dir.unwrap_or_default(),
                },
                plan: cli.plan.clone(),
                rescan: cli.rescan.clone(),
            })
        }
        _ => None,
    };
    let runner = Runner {
        bin: cli.nimbus_bin,
        cwd,
        timeout: Duration::from_secs(cli.timeout),
    };
    let mut app = App::new(Config {
        runner,
        mode: ColorMode::detect(cli.theme),
        inputs,
        force_demo: cli.demo,
    });
    app.request_catalog();
    if let Some(dir) = &cli.open {
        app.open_dir(dir);
        app.verify_opened(cli.plan, cli.rescan);
    }
    // ratatui's own hook restores the screen; this one first turns mouse reporting off again.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::execute!(std::io::stdout(), DisableMouseCapture);
        previous(info);
    }));
    ratatui::run(|terminal| -> Result<()> {
        crossterm::execute!(std::io::stdout(), EnableMouseCapture)?;
        let started = Instant::now();
        let result = (|| -> Result<()> {
            while !app.quit {
                app.pump();
                app.tick((started.elapsed().as_millis() / TICK.as_millis()) as u64);
                terminal.draw(|frame| ui::draw(frame, &mut app))?;
                if event::poll(TICK)? {
                    match event::read()? {
                        Event::Key(key) => app.on_key(key),
                        Event::Mouse(mouse) => app.on_mouse(mouse),
                        _ => {}
                    }
                    if let Some(sequence) = app.take_clipboard() {
                        write_clipboard(&sequence);
                    }
                }
            }
            Ok(())
        })();
        let _ = crossterm::execute!(std::io::stdout(), DisableMouseCapture);
        result
    })
}
