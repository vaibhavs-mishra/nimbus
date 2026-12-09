// SPDX-License-Identifier: Apache-2.0
//! Drawing. `draw` never mutates anything but the table's scroll state.

mod results;
mod text;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Wrap};

use crate::app::{App, FORM_LABELS, Screen, Tab};
use crate::mascot;
use crate::sanitize::line as clean;
use crate::theme;
use text::{bold, dim};

pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 24;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const TITLE: &str = "N I M B U S";
const SUBTITLE: &str = "Findings → reviewable Terraform patches · proposal only";

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let msg = Paragraph::new(format!(
            "Terminal too small (need {MIN_WIDTH}x{MIN_HEIGHT})"
        ))
        .alignment(Alignment::Center);
        let [_, middle, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        f.render_widget(msg, middle);
        return;
    }
    match app.screen {
        Screen::Splash => splash(f, app, area),
        Screen::Home => home(f, app, area),
        Screen::Running => running(f, app, area),
        Screen::Error => error(f, app, area),
        Screen::Results => results::draw(f, app, area),
        Screen::Catalog => catalog(f, app, area),
        Screen::Form => form(f, app, area),
    }
    if app.help {
        help(f, app, area);
    }
}

fn title_line(app: &App) -> Line<'static> {
    let mut spans = theme::gradient_text(app.mode, TITLE, theme::SKY, theme::VIOLET);
    for span in &mut spans {
        span.style = span.style.patch(bold());
    }
    Line::from(spans)
}

fn mascot_lines(app: &App) -> Vec<Line<'static>> {
    mascot::lines(app.pose(), app.frame, app.mode)
}

fn splash(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    if area.height >= 17 {
        lines.extend(mascot_lines(app));
        lines.push(Line::raw(""));
    }
    lines.push(title_line(app));
    lines.push(Line::raw(SUBTITLE));
    lines.push(Line::styled(
        format!("v{} · nothing is ever applied", env!("CARGO_PKG_VERSION")),
        dim(),
    ));
    lines.push(Line::styled("press any key", dim()));
    let height = lines.len() as u16;
    let [_, middle, _] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), middle);
}

fn left_column(app: &App) -> Vec<Line<'static>> {
    let mut lines = mascot_lines(app);
    lines.push(Line::raw(""));
    lines.push(title_line(app));
    lines.push(Line::styled(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        dim(),
    ));
    lines
}

fn home(f: &mut Frame, app: &App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let [left, right] =
        Layout::horizontal([Constraint::Length(40), Constraint::Min(0)]).areas(body);
    f.render_widget(
        Paragraph::new(left_column(app)).alignment(Alignment::Center),
        left,
    );
    let entries = app.home_entries();
    let items: Vec<ListItem> = entries.iter().map(|e| ListItem::new(e.label())).collect();
    let mut state = ListState::default();
    if !entries.is_empty() {
        state.select(Some(app.home_selected.min(entries.len() - 1)));
    }
    let list = List::new(items)
        .block(Block::bordered().title(" Choose what to analyze "))
        .highlight_style(bold().add_modifier(ratatui::style::Modifier::REVERSED))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, right, &mut state);
    let footer_text = app.status_text().map_or_else(
        || "↑↓/jk select · Enter open · c catalog · ? help · q quit".to_string(),
        str::to_string,
    );
    f.render_widget(Paragraph::new(footer_text).style(dim()), footer);
}

fn running(f: &mut Frame, app: &App, area: Rect) {
    let label = app
        .current
        .as_ref()
        .map_or(String::new(), |j| clean(&j.label));
    let spinner = SPINNER[(app.frame % SPINNER.len() as u64) as usize];
    let mut lines = mascot_lines(app);
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{spinner} "),
            Style::default().fg(theme::rgb(app.mode, theme::SKY)),
        ),
        Span::raw(format!(
            "Analyzing {label}… {:.1}s",
            app.elapsed().as_secs_f32()
        )),
    ]));
    lines.push(Line::styled("Esc cancels · q quits", dim()));
    let height = lines.len() as u16;
    let [_, middle, _] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), middle);
}

fn error(f: &mut Frame, app: &App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let [left, right] =
        Layout::horizontal([Constraint::Length(40), Constraint::Min(0)]).areas(body);
    f.render_widget(
        Paragraph::new(mascot_lines(app)).alignment(Alignment::Center),
        left,
    );
    let text = app.error.as_deref().unwrap_or("unknown error");
    let lines: Vec<Line> = std::iter::once(Line::styled(
        "The run failed",
        bold().fg(theme::rgb(app.mode, theme::RED)),
    ))
    .chain(std::iter::once(Line::raw("")))
    .chain(text.lines().map(|l| Line::raw(clean(l))))
    .collect();
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(" Error ")),
        right,
    );
    f.render_widget(
        Paragraph::new("r retry · h home · q quit").style(dim()),
        footer,
    );
}

fn catalog(f: &mut Frame, app: &App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    results::catalog_table(f, app, body);
    f.render_widget(
        Paragraph::new("↑↓ PgUp/PgDn scroll · c/h/Esc back · q quit").style(dim()),
        footer,
    );
}

fn form(f: &mut Frame, app: &App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let mut lines: Vec<Line<'static>> = vec![
        Line::styled(
            "Paths are relative to the working directory: no `..`, no symlinks.",
            dim(),
        ),
        Line::raw(""),
    ];
    for (i, label) in FORM_LABELS.iter().enumerate() {
        let focused = app.form.focus == i;
        let mut value: Vec<char> = clean(&app.form.values[i]).chars().collect();
        if focused {
            value.insert(app.form.cursor[i].min(value.len()), '▏');
        }
        let value: String = value.into_iter().collect();
        let (mark, colour) = match app.form.ok[i] {
            Some(true) => ("✓", theme::GREEN),
            Some(false) => ("✗", theme::RED),
            None => (" ", theme::GREY),
        };
        let required = if i < 2 { "*" } else { " " };
        lines.push(Line::from(vec![
            Span::raw(if focused { "▶ " } else { "  " }),
            Span::styled(
                format!("{label:<14}{required} "),
                if focused { bold() } else { Style::default() },
            ),
            Span::styled(
                format!("{value:<56} "),
                if focused { bold() } else { Style::default() },
            ),
            Span::styled(mark, bold().patch(theme::fg(app.mode, colour))),
        ]));
        if focused && !app.form.matches.is_empty() {
            let names: Vec<String> = app.form.matches.iter().map(|m| clean(m)).collect();
            lines.push(Line::styled(
                format!("                  {}", names.join("  ")),
                dim(),
            ));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "* required. Findings and Rescan may be a file or a directory of Prowler output; State, Plan and Config are files.",
        dim(),
    ));
    lines.push(Line::raw(if app.form.runnable() {
        "Enter runs the analysis."
    } else {
        "Enter does nothing until Findings and Terraform dir are ✓ and no optional path is ✗."
    }));
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(" New analysis ")),
        body,
    );
    f.render_widget(
        Paragraph::new(
            "Tab complete/next field · ↑↓ field · ←→ move · Ctrl-U clear · Enter run · Esc back",
        )
        .style(dim()),
        footer,
    );
}

fn help_lines(app: &App) -> Vec<&'static str> {
    match app.screen {
        Screen::Home => vec![
            "↑↓ / j k   select an entry",
            "Enter      analyze it, open the form, or open a finished run",
            "c          rule catalog",
            "mouse      wheel moves the selection",
            "q          quit",
        ],
        Screen::Results => {
            let mut keys = vec!["1-6 / Tab / ← →   switch tab (a click works too)"];
            keys.extend(match app.tab {
                Tab::Findings => vec![
                    "↑↓ / j k           select a finding (wheel too)",
                    "PgUp PgDn          scroll the details",
                    "/                  filter (Enter keeps it, Esc clears it)",
                    "f                  cycle the status chip",
                    "s                  cycle the sort order",
                ],
                Tab::Patch => vec![
                    "t                  next patch (chosen, then tiers safe → all)",
                    "n p                next / previous file",
                    "y                  copy the patch shown (nothing is run)",
                    "↑↓ PgUp PgDn       scroll",
                ],
                Tab::Pr => vec![
                    "y                  copy pr.md (nothing is opened or sent)",
                    "↑↓ PgUp PgDn       scroll",
                ],
                Tab::Next => vec![
                    "[ ]                pick a recipe",
                    "y                  copy it (nothing is run)",
                    "↑↓ PgUp PgDn       scroll",
                ],
                Tab::Verify | Tab::Catalog => vec!["↑↓ PgUp PgDn       scroll"],
            });
            keys.extend([
                "m                  cycle max-disruption and rerun",
                "r                  rerun   h  home   q  quit",
            ]);
            keys
        }
        Screen::Catalog => vec![
            "↑↓ PgUp PgDn   scroll",
            "c h Esc        back",
            "q              quit",
        ],
        Screen::Error => vec!["r   retry", "h Esc   home", "q   quit"],
        _ => vec!["q   quit"],
    }
}

fn help(f: &mut Frame, app: &App, area: Rect) {
    let keys = help_lines(app);
    let width = 66.min(area.width);
    let height = (keys.len() as u16 + 4).min(area.height);
    let [_, row, _] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .areas(area);
    let [_, popup, _] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(width),
        Constraint::Fill(1),
    ])
    .areas(row);
    let mut lines: Vec<Line<'static>> = keys.into_iter().map(Line::raw).collect();
    lines.push(Line::raw(""));
    lines.push(Line::styled("any key closes this help", dim()));
    f.render_widget(Clear, popup);
    f.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Keys ")),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::testutil::golden_app;
    use crate::app::{Catalog, Config};
    use crate::model::RuleInfo;
    use crate::runner::Runner;
    use crate::theme::ColorMode;
    use std::time::Duration;

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn select(app: &mut App, check_id: &str) {
        let index = app
            .loaded
            .as_ref()
            .unwrap()
            .report
            .results
            .iter()
            .position(|r| r.finding.check_id == check_id);
        app.table.select(index);
    }

    #[test]
    fn results_for_the_real_scan_at_both_sizes() {
        for (w, h) in [(120, 40), (80, 24)] {
            for (check, needles) in [
                (
                    "elb_cross_zone_load_balancing_enabled",
                    ["PROPOSED", "cfxv4-elb", "aws_elb.classic"],
                ),
                (
                    "rds_instance_iam_authentication_enabled",
                    ["PROPOSED", "cfxv4-app", "MAINTENANCE"],
                ),
            ] {
                let mut app = golden_app("real_v04", "/nonexistent");
                select(&mut app, check);
                let screen = render(&mut app, w, h);
                for needle in needles {
                    assert!(
                        screen.contains(needle),
                        "{w}x{h} {check} lacks {needle}:\n{screen}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_mascot_shows_in_the_big_layout_only() {
        let body_row = mascot::plain_rows(mascot::Pose::Happy, 0)[1]
            .trim()
            .to_string();
        let mut app = golden_app("real_v04", "/nonexistent");
        app.mode = ColorMode::None;
        assert!(render(&mut app, 120, 40).contains(&body_row));
        let mut app = golden_app("real_v04", "/nonexistent");
        app.mode = ColorMode::None;
        assert!(!render(&mut app, 80, 24).contains(&body_row));
    }

    #[test]
    fn too_small_terminals_get_a_message() {
        let mut app = golden_app("real_v04", "/nonexistent");
        assert!(render(&mut app, 70, 20).contains("Terminal too small"));
    }

    #[test]
    fn home_outside_the_repository_lists_no_demos_and_no_note_about_them() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.screen = Screen::Home;
        assert!(!app.demos_available);
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("New analysis…"), "{screen}");
        assert!(!screen.contains("demo"), "{screen}");
    }

    #[test]
    fn home_inside_the_repository_lists_the_demos() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let mut app = App::new(Config {
            runner: Runner {
                bin: "x".into(),
                cwd: root.into(),
                timeout: Duration::from_secs(1),
            },
            mode: ColorMode::None,
            inputs: None,
            force_demo: false,
        });
        app.screen = Screen::Home;
        let screen = render(&mut app, 100, 30);
        assert!(
            screen.contains("Real Prowler scan 2 (sanitized)") && screen.contains("ambiguous root"),
            "{screen}"
        );
    }

    #[test]
    fn a_refused_report_shows_the_worried_face_and_its_row() {
        let mut app = golden_app("real_v03", "/nonexistent");
        select(&mut app, "ec2_instance_account_imdsv2_enabled");
        app.loaded.as_mut().unwrap().report.status = "REFUSED".into();
        let refused = app
            .loaded
            .as_ref()
            .unwrap()
            .report
            .results
            .iter()
            .position(|r| r.status == "REFUSED")
            .unwrap();
        app.table.select(Some(refused));
        let screen = render(&mut app, 80, 24);
        assert!(screen.contains(".-(•~•)-."), "{screen}");
        assert!(screen.contains("REFUSED"));
        let mut proposed = golden_app("real_v03", "/nonexistent");
        assert!(!render(&mut proposed, 80, 24).contains(".-(•~•)-."));
    }

    #[test]
    fn the_catalog_tab_shows_counts_and_loading() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.tab = crate::app::Tab::Catalog;
        assert!(render(&mut app, 100, 30).contains("Loading catalog"));
        app.catalog = Catalog::Ready(vec![RuleInfo {
            rule_id: "X-1".into(),
            title: "Title".into(),
            check_ids: vec!["a".into(), "b".into()],
        }]);
        assert!(render(&mut app, 100, 30).contains("1 rules · 2 checks"));
    }

    #[test]
    fn hostile_report_text_never_reaches_the_buffer_raw() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.loaded.as_mut().unwrap().report.message = "boom\x1b[2J\u{202e}end".into();
        let screen = render(&mut app, 100, 30);
        assert!(!screen.contains('\x1b') && !screen.contains('\u{202e}'));
    }

    #[test]
    fn the_next_tab_shows_the_steps_as_text_and_says_they_are_never_run() {
        let mut app = golden_app("real_v04", "/nonexistent");
        app.loaded.as_mut().unwrap().files.insert(
            crate::artifacts::NEXT.into(),
            crate::sanitize::block(
                "# Nimbus next steps\n\ngit -C tf apply \"$PWD\"/out/nimbus.patch\x1b[2J\n",
            ),
        );
        app.tab = crate::app::Tab::Next;
        let screen = render(&mut app, 100, 30);
        for needle in [
            "4 Next",
            "never run",
            "# Nimbus next steps",
            "git -C tf apply",
        ] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        assert!(!screen.contains('\x1b'));
        app.loaded
            .as_mut()
            .unwrap()
            .files
            .remove(crate::artifacts::NEXT);
        assert!(render(&mut app, 100, 30).contains("No next steps"));
    }

    #[test]
    fn the_patch_tab_titles_the_tier_that_is_shown() {
        let mut app = golden_app("real_v04", "/nonexistent");
        for name in ["tiers/all.patch", "tiers/safe.patch"] {
            app.loaded
                .as_mut()
                .unwrap()
                .files
                .insert(name.into(), format!("--- a/{name}\n+++ b/{name}\n"));
        }
        app.tab = crate::app::Tab::Patch;
        assert!(render(&mut app, 100, 30).contains("nimbus.patch · t: next of 3"));
        app.patch_choice = 1;
        let screen = render(&mut app, 100, 30);
        assert!(
            screen.contains("tiers/safe.patch · t: next of 3")
                && screen.contains("+++ b/tiers/safe.patch")
        );
    }

    #[test]
    fn the_verify_tab_shows_the_rescan_comparison_with_its_scope_note() {
        use crate::model::{Confirm, ConfirmItem};
        let mut app = golden_app("real_v04", "/nonexistent");
        app.tab = crate::app::Tab::Verify;
        assert!(!render(&mut app, 120, 40).contains("confirm: your rescan"));
        app.loaded.as_mut().unwrap().checks.confirm = Some((
            Confirm {
                status: "WARN".into(),
                reason_code: "RESCAN_INCOMPLETE".into(),
                message: "No finding still fails\x1b[31m".into(),
                items: vec![ConfirmItem {
                    check_id: "elb_desync_mitigation_mode".into(),
                    resource_name: "cfxv4-elb".into(),
                    verdict: "NOT_IN_RESCAN".into(),
                    note: "no rescan event has this finding_uid".into(),
                }],
            },
            0,
        ));
        let screen = render(&mut app, 120, 40);
        for needle in [
            "RESCAN_INCOMPLETE",
            "not a cloud verification",
            "NOT_IN_RESCAN",
            "cfxv4-elb",
        ] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        assert!(!screen.contains('\x1b'));
        app.loaded.as_mut().unwrap().checks.confirm = None;
        app.loaded.as_mut().unwrap().checks.confirm_note = Some("confirm failed: boom".into());
        assert!(render(&mut app, 120, 40).contains("confirm failed: boom"));
    }

    #[test]
    fn the_real_fast_path_golden_shows_its_tiers_and_recipes() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.tab = crate::app::Tab::Patch;
        assert!(render(&mut app, 120, 40).contains("nimbus.patch · t: next of 3"));
        app.on_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('t'),
            crossterm::event::KeyModifiers::NONE,
        ));
        let screen = render(&mut app, 120, 40);
        assert!(
            screen.contains("tiers/safe.patch · t: next of 3"),
            "{screen}"
        );
        assert!(
            screen.contains("deletion_protection_enabled = true"),
            "{screen}"
        );
        app.tab = crate::app::Tab::Next;
        assert!(render(&mut app, 120, 40).contains("Pick one patch"));
        app.next_scroll = 30;
        let screen = render(&mut app, 120, 40);
        for needle in [
            "Recipe A",
            "git -C fixtures/terraform/real_v06",
            "never run",
        ] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
    }

    use crate::app::testutil::golden_app_with_job;
    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    #[test]
    fn the_table_has_risk_and_severity_columns_and_the_address_from_100_terminal_columns() {
        for (w, h) in [(80, 24), (120, 40), (100, 30)] {
            let mut app = golden_app("real_v06", "/nonexistent");
            press(&mut app, KeyCode::Char('s'));
            press(&mut app, KeyCode::Char('s'));
            let screen = render(&mut app, w, h);
            for needle in ["Risk", "Sev", "High", "sort risk"] {
                assert!(screen.contains(needle), "{w}x{h} lacks {needle}:\n{screen}");
            }
            assert!(
                !screen.contains("Medi"),
                "{w}x{h} truncates Medium:\n{screen}"
            );
            let has_address = screen.contains("Terraform address");
            assert_eq!(has_address, w >= 100, "{w}x{h}:\n{screen}");
            if w >= 100 {
                assert!(screen.contains("aws_"), "{w}x{h}:\n{screen}");
            }
        }
    }

    #[test]
    fn the_title_and_footer_follow_the_filter() {
        let mut app = golden_app("real_v06", "/nonexistent");
        assert!(render(&mut app, 120, 40).contains("Findings (24/24) · filter ALL · sort report"));
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "sq");
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("/sq▏"), "{screen}");
        assert!(
            screen.contains("Findings (1/24) · filter ALL /sq"),
            "{screen}"
        );
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('s'));
        assert!(render(&mut app, 120, 40).contains("sort severity"));
        app.filter = "no such finding".into();
        app.rebuild_visible();
        assert!(render(&mut app, 120, 40).contains("No finding matches the filter"));
    }

    #[test]
    fn the_rollout_strip_shows_cumulative_counts_and_the_limit() {
        let mut app = golden_app_with_job("real_v06");
        let screen = render(&mut app, 120, 40);
        for needle in [
            "Rollout",
            "safe 12",
            "maintenance 12",
            "all 18",
            "max-disruption: client",
        ] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        press(&mut app, KeyCode::Char('m'));
        app.screen = crate::app::Screen::Results;
        assert!(render(&mut app, 80, 24).contains("max-disruption: maintenance"));
    }

    #[test]
    fn refused_rows_show_a_sanitized_hint_and_proposed_rows_do_not() {
        let mut app = golden_app("real_v06", "/nonexistent");
        let results = app.loaded.as_ref().unwrap().report.results.clone();
        let refused = results.iter().position(|r| r.status == "REFUSED").unwrap();
        let proposed = results.iter().position(|r| r.status == "PROPOSED").unwrap();
        let code = results[refused].reason_code.clone();
        app.hints.insert(
            code.clone(),
            "Manage it in Terraform.\x1b[2J\u{202e}".into(),
        );
        app.hints
            .insert(results[proposed].reason_code.clone(), "WRONGHINT".into());
        app.table.select(Some(refused));
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("What to do:"), "{screen}");
        assert!(screen.contains("Manage it in Terraform."), "{screen}");
        assert!(!screen.contains('\x1b') && !screen.contains('\u{202e}'));
        app.table.select(Some(proposed));
        let screen = render(&mut app, 120, 40);
        assert!(
            !screen.contains("What to do:") && !screen.contains("WRONGHINT"),
            "{screen}"
        );
        let mut none = golden_app("real_v06", "/nonexistent");
        none.table.select(Some(refused));
        assert!(!render(&mut none, 120, 40).contains("What to do:"));
    }

    #[test]
    fn the_help_overlay_lists_the_keys_of_the_current_tab() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('?'));
        let screen = render(&mut app, 80, 24);
        for needle in ["Keys", "filter", "any key closes"] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('2'));
        press(&mut app, KeyCode::Char('?'));
        let screen = render(&mut app, 80, 24);
        assert!(
            screen.contains("next / previous file") && !screen.contains("cycle the sort"),
            "{screen}"
        );
    }

    #[test]
    fn the_form_marks_good_and_bad_paths_and_enter_does_nothing_on_a_bad_one() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let mut app = golden_app("real_v06", &root);
        app.screen = crate::app::Screen::Form;
        type_text(&mut app, "fixtures/ocsf/estate.json");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "fixtures/terraform/nowhere");
        let screen = render(&mut app, 80, 24);
        for needle in [
            "New analysis",
            "Findings",
            "Terraform dir",
            "✓",
            "✗",
            "Enter does nothing",
        ] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.screen, crate::app::Screen::Form);
        for _ in 0..7 {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "estate");
        let screen = render(&mut app, 80, 24);
        assert!(
            screen.contains("Enter runs the analysis.") && !screen.contains('✗'),
            "{screen}"
        );
    }

    #[test]
    fn the_home_screen_lists_the_form_entry() {
        let mut app = golden_app("real_v06", "/nonexistent");
        app.screen = crate::app::Screen::Home;
        assert!(render(&mut app, 100, 30).contains("New analysis…"));
    }

    #[test]
    fn the_light_theme_draws_with_the_light_palette_only() {
        use ratatui::style::Color;
        let mut app = golden_app("real_v06", "/nonexistent");
        app.mode = ColorMode::LightTrueColor;
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let fgs: Vec<Color> = buffer.content().iter().map(|c| c.fg).collect();
        assert!(fgs.contains(&Color::Rgb(0, 125, 60)), "light green present");
        assert!(fgs.contains(&Color::Rgb(190, 30, 45)), "light red present");
        for dark in [
            (80, 220, 140),
            (255, 100, 100),
            (120, 190, 255),
            (150, 150, 160),
        ] {
            assert!(
                !fgs.contains(&Color::Rgb(dark.0, dark.1, dark.2)),
                "{dark:?}"
            );
        }
    }

    #[test]
    fn the_patch_tab_has_a_file_header_that_follows_n_and_p() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('2'));
        let first = render(&mut app, 120, 40);
        assert!(first.contains("file 1/"), "{first}");
        press(&mut app, KeyCode::Char('n'));
        let second = render(&mut app, 120, 40);
        assert!(
            second.contains("file 2/") && second.contains("+"),
            "{second}"
        );
        press(&mut app, KeyCode::Char('p'));
        assert!(render(&mut app, 120, 40).contains("file 1/"));
    }

    #[test]
    fn the_next_tab_marks_the_picked_recipe_and_reports_a_copy_without_running_anything() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('4'));
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("recipe 1/4"), "{screen}");
        // Picking a recipe scrolls it into view and inverts its fences.
        press(&mut app, KeyCode::Char(']'));
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let row_of = |needle: &str| {
            (0..40u16).find(|&y| {
                (0..120u16)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
                    .contains(needle)
            })
        };
        let fence = row_of("```sh").expect("picked recipe is on screen");
        let x = (0..120u16)
            .find(|&x| buffer[(x, fence)].symbol() == "`")
            .unwrap();
        assert!(
            buffer[(x, fence)]
                .modifier
                .contains(ratatui::style::Modifier::REVERSED)
        );
        let screen: String = (0..40u16)
            .map(|y| {
                (0..120u16)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(screen.contains("recipe 2/4"), "{screen}");
        press(&mut app, KeyCode::Char('y'));
        let screen = render(&mut app, 120, 40);
        assert!(
            screen.contains("Copied Recipe B") && screen.contains("nothing was run"),
            "{screen}"
        );
        assert!(app.take_clipboard().unwrap().starts_with("\x1b]52;c;"));
        // The escape sequence goes to the terminal, never into the drawn buffer.
        assert!(!screen.contains('\x1b'));
    }

    #[test]
    fn clicking_a_drawn_tab_or_row_works_with_the_rectangles_of_the_last_frame() {
        let mut app = golden_app("real_v06", "/nonexistent");
        render(&mut app, 120, 40);
        let click = |app: &mut App, column, row| {
            app.on_mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row,
                modifiers: KeyModifiers::NONE,
            });
        };
        let (rect, tab) = app.hit.tabs[1];
        click(&mut app, rect.x + 2, rect.y);
        assert_eq!(app.tab, tab);
        press(&mut app, KeyCode::Char('1'));
        render(&mut app, 120, 40);
        let table = app.hit.table;
        click(&mut app, table.x + 3, table.y + 2 + 2);
        assert_eq!(app.table.selected(), Some(2));
    }

    #[test]
    fn confirm_items_the_engine_did_not_evaluate_stay_readable() {
        use crate::model::{Confirm, ConfirmItem};
        let mut app = golden_app("real_v06", "/nonexistent");
        app.tab = crate::app::Tab::Verify;
        app.loaded.as_mut().unwrap().checks.confirm = Some((
            Confirm {
                status: "PASS".into(),
                reason_code: "RESCAN_CONFIRMED".into(),
                message: "ok".into(),
                items: vec![ConfirmItem {
                    check_id: "a_check".into(),
                    resource_name: "res".into(),
                    verdict: "NOT_EVALUATED".into(),
                    note: "accepted by exception".into(),
                }],
            },
            0,
        ));
        assert!(render(&mut app, 120, 40).contains("NOT_EVALUATED"));
    }

    fn fg_of(app: &mut App, w: u16, h: u16, needle: &str) -> Option<ratatui::style::Color> {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..h {
            let row: String = (0..w).map(|x| buffer[(x, y)].symbol()).collect();
            if let Some(at) = row.find(needle) {
                let lead = needle.chars().take_while(|c| *c == ' ').count();
                let x = (row[..at].chars().count() + lead) as u16;
                return buffer[(x, y)].fg.into();
            }
        }
        None
    }

    /// The shared table (D14): MIGRATION violet, MAINTENANCE amber, CLIENT orange, REFUSED red.
    #[test]
    fn impacts_and_disruptions_use_the_shared_colours() {
        use ratatui::style::Color;
        let rgb = |c: theme::Rgb| Some(Color::Rgb(c.0, c.1, c.2));
        // Select the first row matching `pred` so it is on screen in the table and the details.
        let pick = |name: &str, pred: &dyn Fn(&crate::model::ResultRow) -> bool| {
            let mut app = golden_app(name, "/nonexistent");
            let at = app
                .loaded
                .as_ref()
                .unwrap()
                .report
                .results
                .iter()
                .position(pred);
            app.table.select(Some(at.expect("a matching row")));
            app
        };
        let disruption = |d: &'static str| {
            move |r: &crate::model::ResultRow| {
                r.remediation.as_ref().is_some_and(|m| m.disruption == d)
            }
        };
        let mut app = pick("real_v04", &disruption("MAINTENANCE_WINDOW"));
        assert_eq!(fg_of(&mut app, 120, 40, "MAINTENANCE"), rgb(theme::AMBER));
        let mut app = pick("real_v03", &|r| {
            r.remediation
                .as_ref()
                .is_some_and(|m| m.impact == "MIGRATION")
        });
        assert_eq!(fg_of(&mut app, 160, 40, "MIGRATION"), rgb(theme::VIOLET));
        let mut app = pick("real_v06", &disruption("CLIENT_IMPACT"));
        assert_eq!(fg_of(&mut app, 160, 40, "CLIENT "), rgb(theme::ORANGE));
        let mut app = pick("real_v06", &|r| r.status == "REFUSED");
        assert_eq!(fg_of(&mut app, 160, 40, " REFUSED"), rgb(theme::RED));
    }

    #[test]
    fn the_pr_tab_shows_pr_md_sanitized_or_says_there_is_none() {
        let mut app = golden_app("real_v06", "/nonexistent");
        press(&mut app, KeyCode::Char('3'));
        assert_eq!(app.tab, crate::app::Tab::Pr);
        app.loaded.as_mut().unwrap().files.insert(
            crate::artifacts::PR.into(),
            "# Nimbus fixes\x1b[2J\u{200f}\n\n| Disruption | Fixes |\n".into(),
        );
        let screen = render(&mut app, 120, 40);
        for needle in ["3 PR", "pr.md", "# Nimbus fixes", "| Disruption | Fixes |"] {
            assert!(screen.contains(needle), "lacks {needle}:\n{screen}");
        }
        assert!(!screen.contains('\x1b') && !screen.contains('\u{200f}'));
        app.loaded
            .as_mut()
            .unwrap()
            .files
            .remove(crate::artifacts::PR);
        assert!(render(&mut app, 120, 40).contains("No PR text"));
    }

    #[test]
    fn the_form_lists_the_candidates_a_tab_found() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let mut app = golden_app("real_v06", &root);
        app.screen = crate::app::Screen::Form;
        type_text(&mut app, "fixtures/ocsf/real_v0");
        press(&mut app, KeyCode::Tab);
        let screen = render(&mut app, 120, 40);
        assert!(
            screen.contains("real_v03.json") && screen.contains("real_v06_rescan1.json"),
            "{screen}"
        );
    }

    #[test]
    fn an_opened_run_points_at_open_with_plan_for_verification() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/expected/real_v06");
        let mut app = golden_app("real_v06", "/nonexistent");
        app.show(crate::artifacts::load_dir(&dir).unwrap());
        app.tab = crate::app::Tab::Verify;
        let screen = render(&mut app, 120, 40);
        assert!(screen.contains("--open <dir> --plan <file>"), "{screen}");
    }
}
