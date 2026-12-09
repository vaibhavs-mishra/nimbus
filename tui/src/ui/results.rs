// SPDX-License-Identifier: Apache-2.0
//! The Results screen: banner, counters, tabs, and the four tab bodies.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Block, Cell, Paragraph, Row, Table, Tabs, Wrap};

use super::text::{bold, details, diff_lines, dim, markdown_lines};
use crate::app::{App, Catalog, Tab, rollout};
use crate::artifacts::{self, Loaded};
use crate::mascot;
use crate::patch;
use crate::sanitize::line as clean;
use crate::theme;

pub fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let big = area.width >= 120 && area.height >= 36;
    let main = if big {
        let [side, main] =
            Layout::horizontal([Constraint::Length(36), Constraint::Min(0)]).areas(body);
        sidebar(f, app, side);
        main
    } else {
        body
    };
    let [banner, counters, tabs, content] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(main);
    self::banner(f, app, banner, !big);
    self::counters(f, app, counters);
    let selected = Tab::ALL.iter().position(|t| *t == app.tab).unwrap_or(0);
    f.render_widget(
        Tabs::new(Tab::ALL.iter().map(|t| t.title()))
            .select(selected)
            .highlight_style(bold().add_modifier(Modifier::REVERSED))
            .divider("│"),
        tabs,
    );
    // Each title is drawn with one space of padding on both sides, followed by the one-column divider.
    let mut x = tabs.x;
    app.hit.tabs.clear();
    for tab in Tab::ALL {
        let width = tab.title().chars().count() as u16 + 2;
        app.hit.tabs.push((Rect::new(x, tabs.y, width, 1), tab));
        x += width + 1;
    }
    match app.tab {
        Tab::Findings => results_tab(f, app, content, area.width),
        Tab::Patch => patch_tab(f, app, content),
        Tab::Pr => pr_tab(f, app, content),
        Tab::Next => next_tab(f, app, content),
        Tab::Verify => verify_tab(f, app, content),
        Tab::Catalog => catalog_table(f, app, content),
    }
    if app.filter_input {
        f.render_widget(Paragraph::new(format!("/{}▏", clean(&app.filter))), footer);
    } else if let Some(status) = app.status_text() {
        f.render_widget(
            Paragraph::new(status.to_string())
                .style(bold().patch(theme::fg(app.mode, theme::GREEN))),
            footer,
        );
    } else {
        f.render_widget(Paragraph::new(footer_hints(app.tab)).style(dim()), footer);
    }
}

fn footer_hints(tab: Tab) -> &'static str {
    match tab {
        Tab::Findings => {
            "↑↓ select · / filter · f status · s sort · m limit · r rerun · ? help · q quit"
        }
        Tab::Patch => {
            "t tier · n/p file · y copy · ↑↓ PgUp/PgDn scroll · m limit · ? help · h home · q quit"
        }
        Tab::Pr => "y copy · ↑↓ PgUp/PgDn scroll · 1-6/Tab tabs · ? help · h home · q quit",
        Tab::Verify => "1-6/Tab tabs · ? help · h home · q quit · --plan / --rescan add verdicts",
        Tab::Catalog => "1-6/Tab tabs · ↑↓ PgUp/PgDn scroll · ? help · h home · q quit",
        Tab::Next => "[ ] pick · y copy · ↑↓ PgUp/PgDn scroll · m limit · ? help · h home · q quit",
    }
}

fn loaded(app: &App) -> &Loaded {
    app.loaded
        .as_ref()
        .expect("the Results screen always has a report")
}

fn sidebar(f: &mut Frame, app: &App, area: Rect) {
    let [face, chart] = Layout::vertical([
        Constraint::Length(mascot::ROWS as u16 + 1),
        Constraint::Min(0),
    ])
    .areas(area);
    f.render_widget(
        Paragraph::new(mascot::lines(app.pose(), app.frame, app.mode)).alignment(Alignment::Center),
        face,
    );
    let s = &loaded(app).report.summary;
    let bar = |label: &'static str, value: u32, rgb: theme::Rgb| {
        Bar::default()
            .label(label)
            .value(u64::from(value))
            .style(theme::fg(app.mode, rgb))
            .value_style(bold())
    };
    let group = BarGroup::new(vec![
        bar("Drop-in", s.proposed, theme::GREEN),
        bar("Migr.", s.migration, theme::VIOLET),
        bar("No chg", s.no_change, theme::GREY),
        bar("Refused", s.refused, theme::RED),
    ]);
    f.render_widget(
        BarChart::default()
            .block(Block::bordered().title(" Findings "))
            .data(group)
            .bar_width(7)
            .bar_gap(1),
        chart,
    );
}

fn banner(f: &mut Frame, app: &App, area: Rect, show_face: bool) {
    let report = &loaded(app).report;
    let colour = theme::status_color(app.mode, &report.status);
    let mut head = Vec::new();
    if show_face {
        head.push(Span::styled(
            format!("{}  ", mascot::compact(app.pose())),
            Style::default().fg(colour),
        ));
    }
    head.push(Span::styled(
        format!("{} · {}", clean(&report.status), clean(&report.reason_code)),
        bold().fg(colour),
    ));
    let block = Block::bordered().border_style(Style::default().fg(colour));
    f.render_widget(
        Paragraph::new(vec![Line::from(head), Line::raw(clean(&report.message))]).block(block),
        area,
    );
}

fn counters(f: &mut Frame, app: &App, area: Rect) {
    let s = &loaded(app).report.summary;
    let narrow = area.width < 100;
    let items = [
        (
            if narrow { "Found" } else { "Findings" },
            s.findings_total,
            theme::SKY,
        ),
        (
            if narrow { "Elig." } else { "Eligible" },
            s.eligible,
            theme::SKY,
        ),
        ("Drop-in", s.proposed, theme::GREEN),
        (
            if narrow { "Migr." } else { "Migration" },
            s.migration,
            theme::VIOLET,
        ),
        ("No change", s.no_change, theme::GREY),
        ("Refused", s.refused, theme::RED),
        (
            if narrow { "Unsupp." } else { "Unsupported" },
            s.skipped_unsupported,
            theme::GREY,
        ),
    ];
    let mut spans = Vec::new();
    for (i, (label, value, rgb)) in items.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", dim()));
        }
        spans.push(Span::raw(format!("{label} ")));
        spans.push(Span::styled(
            value.to_string(),
            bold().fg(theme::rgb(app.mode, rgb)),
        ));
    }
    let (safe, maintenance, all) = rollout(&loaded(app).report);
    let limit = app.ceiling().unwrap_or("default");
    let mut strip = vec![Span::styled("Rollout  ", bold())];
    for (n, (label, value, rgb)) in [
        ("safe", safe, theme::disruption_rgb("NONE")),
        (
            "maintenance",
            maintenance,
            theme::disruption_rgb("MAINTENANCE_WINDOW"),
        ),
        ("all", all, theme::disruption_rgb("CLIENT_IMPACT")),
    ]
    .into_iter()
    .enumerate()
    {
        if n > 0 {
            strip.push(Span::styled(" · ", dim()));
        }
        strip.push(Span::raw(format!("{label} ")));
        strip.push(Span::styled(
            value.to_string(),
            bold().fg(theme::rgb(app.mode, rgb)),
        ));
    }
    strip.push(Span::raw(format!("   max-disruption: {limit}")));
    strip.push(Span::styled("  (m cycles)", dim()));
    f.render_widget(
        Paragraph::new(vec![Line::from(spans), Line::from(strip)]),
        area,
    );
}

/// Terraform addresses are shown when the terminal is at least this wide.
const ADDRESS_MIN_WIDTH: u16 = 100;

fn results_tab(f: &mut Frame, app: &mut App, area: Rect, terminal_width: u16) {
    // Side by side only when both panes stay readable; the address column needs the full width below that.
    let (table_area, details_area) = if area.width >= 140 {
        let [a, b] = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)])
            .areas(area);
        (a, b)
    } else {
        let [a, b] =
            Layout::vertical([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(area);
        (a, b)
    };
    app.hit.table = table_area;
    app.hit.details = details_area;
    let mode = app.mode;
    let with_address = terminal_width >= ADDRESS_MIN_WIDTH;
    // The details pane shows the impact; the column makes way for the address when the table is narrow.
    let with_impact = !with_address || table_area.width >= 100;
    let report = &app.loaded.as_ref().expect("report").report;
    let mut head = vec!["Check", "Resource", "Status"];
    if with_impact {
        head.push("Impact");
    }
    head.extend(["Risk", "Sev"]);
    if with_address {
        head.push("Terraform address");
    }
    let header = Row::new(head.into_iter().map(|h| Cell::from(h).style(bold())));
    let rows: Vec<Row> = app
        .visible
        .iter()
        .map(|&i| {
            let r = &report.results[i];
            let impact = r
                .remediation
                .as_ref()
                .map_or(String::new(), |m| clean(&m.impact));
            let risk = r.risk();
            let mut cells = vec![
                Cell::from(clean(&r.finding.check_id)),
                Cell::from(clean(&r.finding.resource_name)),
                Cell::from(clean(&r.status))
                    .style(Style::default().fg(theme::status_color(mode, &r.status))),
            ];
            if with_impact {
                cells.push(
                    Cell::from(impact.clone())
                        .style(Style::default().fg(theme::impact_color(mode, &impact))),
                );
            }
            cells.push(Cell::from(risk).style(Style::default().fg(risk_color(mode, risk))));
            cells.push(Cell::from(clean(&r.severity_short())));
            if with_address {
                cells.push(Cell::from(
                    r.target
                        .as_ref()
                        .map_or(String::new(), |t| clean(&t.terraform_address)),
                ));
            }
            Row::new(cells)
        })
        .collect();
    let mut widths = vec![
        Constraint::Fill(3),
        Constraint::Fill(2),
        Constraint::Length(9),
    ];
    if with_impact {
        widths.push(Constraint::Length(9));
    }
    widths.extend([Constraint::Length(11), Constraint::Length(4)]);
    if with_address {
        widths.push(Constraint::Fill(3));
    }
    let filter = if app.filter.is_empty() {
        app.status_filter.label().to_string()
    } else {
        format!("{} /{}", app.status_filter.label(), clean(&app.filter))
    };
    let title = format!(
        " Findings ({}/{}) · filter {} · sort {} ",
        app.visible.len(),
        report.results.len(),
        filter,
        app.sort.label()
    );
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::bordered().title(title))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(table, table_area, &mut app.table);

    let loaded = loaded(app);
    let lines = match app
        .selected_result()
        .and_then(|i| loaded.report.results.get(i))
    {
        Some(r) => details(r, loaded, mode, &app.hints),
        None if loaded.report.results.is_empty() => vec![Line::raw("No findings.")],
        None => vec![Line::raw(
            "No finding matches the filter (Esc in the filter box clears it).",
        )],
    };
    let max = lines.len().saturating_sub(1) as u16;
    f.render_widget(
        Paragraph::new(lines)
            .block(Block::bordered().title(" Details "))
            .wrap(Wrap { trim: false })
            .scroll((app.detail_scroll.min(max), 0)),
        details_area,
    );
}

fn risk_color(mode: theme::ColorMode, risk: &str) -> ratatui::style::Color {
    theme::rgb(
        mode,
        match risk {
            "NONE" => theme::GREEN,
            "MAINTENANCE" => theme::AMBER,
            "CLIENT" => theme::ORANGE,
            _ => theme::GREY,
        },
    )
}

fn patch_tab(f: &mut Frame, app: &App, area: Rect) {
    let loaded = loaded(app);
    let names = artifacts::patch_names(&loaded.files);
    let name = names.get(app.patch_choice).copied();
    let patch_text = name.and_then(|n| loaded.files.get(n));
    let title = match (name, names.len()) {
        (Some(n), more) if more > 1 => format!(" {n} · t: next of {more} "),
        (Some(n), _) => format!(" {n} "),
        _ => " patch ".to_string(),
    };
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [header, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
    let Some(text) = patch_text else {
        f.render_widget(Paragraph::new("No patch was generated."), inner);
        return;
    };
    let files = patch::files(text);
    let here = usize::from(app.patch_scroll);
    let header_line = match files
        .iter()
        .rposition(|d| d.start <= here)
        .or(Some(0))
        .filter(|_| !files.is_empty())
    {
        Some(k) => {
            let d = &files[k];
            Line::from(vec![
                Span::styled(
                    format!(
                        "file {}/{} · +{} −{}",
                        k + 1,
                        files.len(),
                        d.added,
                        d.removed
                    ),
                    bold(),
                ),
                Span::styled(
                    format!(" · {}  (n/p: next/previous file)", clean(&d.path)),
                    dim(),
                ),
            ])
        }
        None => Line::styled("no file headers in this patch", dim()),
    };
    f.render_widget(Paragraph::new(header_line), header);
    f.render_widget(
        Paragraph::new(diff_lines(text, app.mode)).scroll((app.patch_scroll, 0)),
        body,
    );
}

fn next_tab(f: &mut Frame, app: &mut App, area: Rect) {
    app.hit.next_width = area.width.saturating_sub(2);
    let mode = app.mode;
    let Some(text) = loaded(app).files.get(artifacts::NEXT) else {
        f.render_widget(
            Paragraph::new("No next steps: nothing was proposed.")
                .block(Block::bordered().title(" NEXT_STEPS.md · shown here, never run ")),
            area,
        );
        return;
    };
    let selected = app.recipes.get(app.recipe_sel);
    let lines: Vec<Line<'static>> = markdown_lines(text)
        .into_iter()
        .enumerate()
        .map(|(n, line)| {
            let Some(r) = selected.filter(|r| (r.first_line..=r.last_line).contains(&n)) else {
                return line;
            };
            // The fences of the picked recipe are inverted, its commands bold: visible without any colour.
            let mark = if n == r.first_line || n == r.last_line {
                Modifier::REVERSED
            } else {
                Modifier::BOLD
            };
            line.patch_style(theme::fg(mode, theme::SKY).add_modifier(mark))
        })
        .collect();
    let title = if app.recipes.is_empty() {
        " NEXT_STEPS.md · shown here, never run ".to_string()
    } else {
        format!(
            " NEXT_STEPS.md · shown here, never run · recipe {}/{} · [ ] pick · y copy ",
            app.recipe_sel + 1,
            app.recipes.len()
        )
    };
    f.render_widget(
        Paragraph::new(lines)
            .block(Block::bordered().title(title))
            .wrap(Wrap { trim: false })
            .scroll((app.next_scroll, 0)),
        area,
    );
}

fn pr_tab(f: &mut Frame, app: &App, area: Rect) {
    let title = " pr.md · the pull-request text · y copy (nothing is opened or sent) ";
    let Some(text) = loaded(app).files.get(artifacts::PR) else {
        f.render_widget(
            Paragraph::new("No PR text: nothing was proposed.")
                .block(Block::bordered().title(title)),
            area,
        );
        return;
    };
    f.render_widget(
        Paragraph::new(markdown_lines(text))
            .block(Block::bordered().title(title))
            .wrap(Wrap { trim: false })
            .scroll((app.pr_scroll, 0)),
        area,
    );
}

fn verify_tab(f: &mut Frame, app: &App, area: Rect) {
    let loaded = loaded(app);
    if loaded.checks.confirm.is_none() && loaded.checks.confirm_note.is_none() {
        plan_panel(f, app, area);
        return;
    }
    let [top, bottom] =
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(area);
    plan_panel(f, app, top);
    confirm_panel(f, app, bottom);
}

fn confirm_panel(f: &mut Frame, app: &App, area: Rect) {
    let loaded = loaded(app);
    let block = Block::bordered().title(" confirm: your rescan vs the report ");
    let Some((confirm, _)) = &loaded.checks.confirm else {
        let note = loaded
            .checks
            .confirm_note
            .as_deref()
            .unwrap_or("No rescan was given.");
        f.render_widget(Paragraph::new(clean(note)).block(block), area);
        return;
    };
    let colour = theme::verdict_color(app.mode, &confirm.status);
    let [head, table_area] =
        Layout::vertical([Constraint::Length(5), Constraint::Min(0)]).areas(area);
    f.render_widget(
        Paragraph::new(vec![
            Line::styled(
                format!(
                    "{} · {}",
                    clean(&confirm.status),
                    clean(&confirm.reason_code)
                ),
                bold().fg(colour),
            ),
            Line::raw(clean(&confirm.message)),
            Line::styled(
                "Compares two files you produced; not a cloud verification.",
                dim(),
            ),
        ])
        .block(block.border_style(Style::default().fg(colour))),
        head,
    );
    // What still needs attention comes first; the order inside each group is the report's.
    let mut items: Vec<_> = confirm.items.iter().collect();
    items.sort_by_key(|i| match i.verdict.as_str() {
        "RESCAN_FAIL" => 0,
        "NOT_IN_RESCAN" | "RESCAN_OTHER" => 1,
        _ => 2,
    });
    let rows: Vec<Row> = items
        .into_iter()
        .map(|i| {
            let tone = match i.verdict.as_str() {
                "RESCAN_PASS" => "PASS",
                "RESCAN_FAIL" => "FAIL",
                "NOT_IN_RESCAN" | "RESCAN_OTHER" => "WARN",
                _ => "",
            };
            Row::new([
                Cell::from(clean(&i.check_id)),
                Cell::from(clean(&i.resource_name)),
                Cell::from(clean(&i.verdict))
                    .style(Style::default().fg(theme::verdict_color(app.mode, tone))),
                Cell::from(clean(&i.note)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Fill(3),
            Constraint::Fill(2),
            Constraint::Length(14),
            Constraint::Fill(4),
        ],
    )
    .header(Row::new(
        ["Check", "Resource", "Verdict", "Note"].map(|h| Cell::from(h).style(bold())),
    ))
    .block(Block::bordered().title(" Findings "));
    f.render_widget(table, table_area);
}

fn plan_panel(f: &mut Frame, app: &App, area: Rect) {
    let loaded = loaded(app);
    let block = Block::bordered().title(" verify-plan ");
    let Some((verdict, _)) = &loaded.checks.verdict else {
        let note = loaded
            .checks
            .verify_note
            .as_deref()
            .unwrap_or(artifacts::NO_PLAN);
        let mut lines = vec![Line::raw(clean(note))];
        let hint = match note {
            artifacts::NO_PLAN => Some("Start with --plan <file> to verify a plan."),
            artifacts::OPENED => Some("Start with --open <dir> --plan <file> to verify this run."),
            _ => None,
        };
        if let Some(hint) = hint {
            lines.push(Line::styled(hint, dim()));
        }
        f.render_widget(Paragraph::new(lines).block(block), area);
        return;
    };
    let colour = theme::verdict_color(app.mode, &verdict.status);
    let [head, table_area] =
        Layout::vertical([Constraint::Length(4), Constraint::Min(0)]).areas(area);
    f.render_widget(
        Paragraph::new(vec![
            Line::styled(
                format!(
                    "{} · {}",
                    clean(&verdict.status),
                    clean(&verdict.reason_code)
                ),
                bold().fg(colour),
            ),
            Line::raw(clean(&verdict.message)),
        ])
        .block(block.border_style(Style::default().fg(colour))),
        head,
    );
    let rows: Vec<Row> = verdict
        .checks
        .iter()
        .map(|c| {
            Row::new([
                Cell::from(clean(&c.address)),
                Cell::from(clean(&c.actions.join(", "))),
                Cell::from(clean(&c.expected.join(", "))),
                Cell::from(clean(&c.verdict))
                    .style(Style::default().fg(theme::verdict_color(app.mode, &c.verdict))),
                Cell::from(clean(&c.note)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Fill(3),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Fill(3),
        ],
    )
    .header(Row::new(
        ["Address", "Actions", "Expected", "Verdict", "Note"].map(|h| Cell::from(h).style(bold())),
    ))
    .block(Block::bordered().title(" Plan changes "));
    f.render_widget(table, table_area);
}

/// The rule catalog, shared by the Catalog tab and the Catalog screen.
pub fn catalog_table(f: &mut Frame, app: &App, area: Rect) {
    match &app.catalog {
        Catalog::Loading => {
            f.render_widget(
                Paragraph::new("Loading catalog…").block(Block::bordered().title(" Catalog ")),
                area,
            );
        }
        Catalog::Failed(e) => {
            f.render_widget(
                Paragraph::new(clean(e))
                    .wrap(Wrap { trim: false })
                    .block(Block::bordered().title(" Catalog ")),
                area,
            );
        }
        Catalog::Ready(rules) => {
            let checks: usize = rules.iter().map(|r| r.check_ids.len()).sum();
            let rows: Vec<Row> = rules
                .iter()
                .skip(usize::from(app.catalog_scroll))
                .map(|r| {
                    Row::new([
                        Cell::from(clean(&r.rule_id)).style(bold()),
                        Cell::from(clean(&r.title)),
                        Cell::from(
                            r.check_ids
                                .iter()
                                .map(|c| clean(c))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    ])
                })
                .collect();
            let table = Table::new(
                rows,
                [
                    Constraint::Length(12),
                    Constraint::Fill(2),
                    Constraint::Fill(3),
                ],
            )
            .header(Row::new(
                ["Rule", "Title", "Checks"].map(|h| Cell::from(h).style(bold())),
            ))
            .block(Block::bordered().title(format!(" {} rules · {checks} checks ", rules.len())));
            f.render_widget(table, area);
        }
    }
}
