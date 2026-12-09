// SPDX-License-Identifier: Apache-2.0
//! Turns report data into styled lines. Every piece of report text passes through `sanitize` first.

use std::collections::HashMap;

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::artifacts::Loaded;
use crate::model::ResultRow;
use crate::patch;
use crate::sanitize::line as clean;
use crate::theme::{self, ColorMode};

pub fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}

pub fn dim() -> Style {
    Style::default().add_modifier(Modifier::DIM)
}

/// Unified-diff colouring: `+` green, `-` red, `@@` cyan, file headers bold.
pub fn diff_lines(text: &str, mode: ColorMode) -> Vec<Line<'static>> {
    text.lines()
        .map(|raw| {
            let l = clean(raw);
            let style = if l.starts_with("+++") || l.starts_with("---") {
                bold()
            } else if l.starts_with("@@") {
                theme::fg(mode, theme::SKY)
            } else if l.starts_with('+') {
                theme::fg(mode, theme::GREEN)
            } else if l.starts_with('-') {
                theme::fg(mode, theme::RED)
            } else {
                Style::default()
            };
            Line::styled(l, style)
        })
        .collect()
}

pub fn markdown_lines(text: &str) -> Vec<Line<'static>> {
    text.lines()
        .map(|raw| {
            let l = clean(raw);
            let style = if l.starts_with('#') {
                bold()
            } else {
                Style::default()
            };
            Line::styled(l, style)
        })
        .collect()
}

fn titled(head: &str, rest: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(head.to_string(), bold()),
        Span::raw(rest),
    ])
}

/// The details pane for one result. `hints` maps a reason code to one sentence of advice; it is shown under
/// "What to do" for results that were refused or needed no change.
pub fn details(
    r: &ResultRow,
    loaded: &Loaded,
    mode: ColorMode,
    hints: &HashMap<String, String>,
) -> Vec<Line<'static>> {
    let rule = if r.rule_id.is_empty() {
        "policy".to_string()
    } else {
        clean(&r.rule_id)
    };
    let mut out = vec![
        Line::from(vec![
            Span::styled(format!("{rule} · "), bold()),
            Span::styled(
                clean(&r.status),
                bold().fg(theme::status_color(mode, &r.status)),
            ),
            Span::styled(format!(" · {}", clean(&r.reason_code)), dim()),
        ]),
        titled(
            "Check: ",
            format!(
                "{} · resource {} · {}",
                clean(&r.finding.check_id),
                clean(&r.finding.resource_name),
                clean(&r.finding.region)
            ),
        ),
        Line::raw(clean(&r.message)),
    ];
    if matches!(r.status.as_str(), "REFUSED" | "NO_CHANGE")
        && let Some(hint) = hints.get(&r.reason_code)
    {
        out.push(titled("What to do: ", clean(hint)));
    }
    out.push(Line::raw(""));
    if let Some(t) = &r.target {
        let module = match &t.module_path {
            Some(serde_json::Value::String(m)) if !m.is_empty() => {
                format!("; module: {}", clean(m))
            }
            _ => String::new(),
        };
        out.push(titled(
            "Terraform target: ",
            format!(
                "{} ({}); match: {}{module}",
                clean(&t.terraform_address),
                clean(&t.source_file),
                clean(&t.match_basis)
            ),
        ));
    }
    let Some(rem) = &r.remediation else {
        out.push(Line::raw(
            "No patch or guide was generated for this finding.",
        ));
        return out;
    };
    out.push(Line::from(vec![
        Span::styled("Impact: ", bold()),
        Span::styled(
            clean(&rem.impact),
            theme::fg(mode, theme::impact_rgb(&rem.impact)),
        ),
        Span::raw(" · disruption: "),
        Span::styled(
            clean(theme::disruption_label(&rem.disruption)),
            theme::fg(mode, theme::disruption_rgb(&rem.disruption)),
        ),
        Span::raw(format!(
            " · redeploy required: {}",
            if rem.redeploy_required { "yes" } else { "no" }
        )),
    ]));
    if rem.remote_overwrite {
        out.push(Line::styled(
            "Applying this replaces settings configured outside Terraform (remote overwrite).",
            theme::fg(mode, theme::ORANGE),
        ));
    }
    if !rem.notes.is_empty() {
        out.push(Line::raw(""));
        out.extend(
            rem.notes
                .iter()
                .map(|n| Line::raw(format!("- {}", clean(n)))),
        );
    }
    if !rem.expected_plan.is_empty() {
        out.push(Line::raw(""));
        out.push(Line::styled("Expected terraform plan actions:", bold()));
        out.extend(rem.expected_plan.iter().map(|p| {
            Line::raw(format!(
                "  {}: {}",
                clean(&p.address),
                clean(&p.actions.join(", "))
            ))
        }));
    }
    out.push(Line::raw(""));
    if rem.impact == "MIGRATION" {
        for name in r.artifacts.iter().filter(|a| a.starts_with("migrations/")) {
            match loaded.files.get(name) {
                Some(text) => out.extend(markdown_lines(text)),
                None => out.push(Line::styled(
                    format!("(guide {} was not readable)", clean(name)),
                    dim(),
                )),
            }
        }
    } else {
        out.extend(diff_lines(&patch::result_diff(r, &loaded.sections), mode));
    }
    out
}
