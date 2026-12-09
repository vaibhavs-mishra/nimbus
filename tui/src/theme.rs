// SPDX-License-Identifier: Apache-2.0
//! Colour handling: true colour when the terminal says so, the 256-colour cube otherwise, nothing with `NO_COLOR`.
//! Every colour in the code is a dark-theme constant; the light schemes translate it in `rgb`, so call sites do not
//! care which theme is active.

use clap::ValueEnum;
use ratatui::style::{Color, Style};
use ratatui::text::Span;

pub type Rgb = (u8, u8, u8);

pub const SKY: Rgb = (120, 190, 255);
pub const VIOLET: Rgb = (200, 150, 255);
pub const NAVY: Rgb = (30, 41, 82);
pub const BLUSH: Rgb = (255, 150, 175);
pub const DROP: Rgb = (70, 130, 255);
pub const SPARK: Rgb = (255, 224, 102);
pub const GREEN: Rgb = (80, 220, 140);
pub const BLUE: Rgb = (100, 170, 255);
pub const ORANGE: Rgb = (255, 170, 70);
pub const RED: Rgb = (255, 100, 100);
pub const GREY: Rgb = (150, 150, 160);
/// Disruption MAINTENANCE_WINDOW (the web's `#f0c84a`).
pub const AMBER: Rgb = (240, 200, 74);

/// The light-theme counterparts of the main colours (contrast of at least 4.5:1 on white).
pub const LIGHT_SKY: Rgb = (0, 95, 175);
pub const LIGHT_GREEN: Rgb = (0, 125, 60);
pub const LIGHT_RED: Rgb = (190, 30, 45);
pub const LIGHT_ORANGE: Rgb = (185, 95, 0);
pub const LIGHT_GREY: Rgb = (90, 90, 90);
pub const LIGHT_VIOLET: Rgb = (110, 60, 190);
/// The web's light `#7a5c00`.
pub const LIGHT_AMBER: Rgb = (122, 92, 0);

/// `--theme`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ThemeChoice {
    Auto,
    Dark,
    Light,
    Mono,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    TrueColor,
    Indexed,
    LightTrueColor,
    LightIndexed,
    None,
}

/// Light when `COLORFGBG` (`fg;bg`) names a light background colour index: 7 or 9..=15.
fn light_background(colorfgbg: &str) -> bool {
    colorfgbg
        .rsplit(';')
        .next()
        .and_then(|bg| bg.trim().parse::<u8>().ok())
        .is_some_and(|bg| bg == 7 || (9..=15).contains(&bg))
}

fn adapt_light(c: Rgb) -> Rgb {
    match c {
        SKY => LIGHT_SKY,
        GREEN => LIGHT_GREEN,
        RED => LIGHT_RED,
        ORANGE => LIGHT_ORANGE,
        GREY => LIGHT_GREY,
        VIOLET => LIGHT_VIOLET,
        AMBER => LIGHT_AMBER,
        BLUE => (0, 80, 190),
        SPARK => (160, 110, 0),
        // The mascot's body: white would vanish on a light background.
        (255, 255, 255) => (110, 150, 215),
        (150, 190, 250) => (60, 110, 190),
        other => other,
    }
}

impl ColorMode {
    pub fn detect(theme: ThemeChoice) -> Self {
        Self::resolve(theme, |name| std::env::var(name).ok())
    }

    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        Self::resolve(ThemeChoice::Auto, get)
    }

    pub fn resolve(theme: ThemeChoice, get: impl Fn(&str) -> Option<String>) -> Self {
        if theme == ThemeChoice::Mono || get("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            return ColorMode::None;
        }
        let true_colour =
            matches!(get("COLORTERM"), Some(v) if v.contains("truecolor") || v.contains("24bit"));
        let light = match theme {
            ThemeChoice::Light => true,
            ThemeChoice::Auto => get("COLORFGBG").is_some_and(|v| light_background(&v)),
            _ => false,
        };
        match (light, true_colour) {
            (false, true) => ColorMode::TrueColor,
            (false, false) => ColorMode::Indexed,
            (true, true) => ColorMode::LightTrueColor,
            (true, false) => ColorMode::LightIndexed,
        }
    }

    pub fn is_light(self) -> bool {
        matches!(self, ColorMode::LightTrueColor | ColorMode::LightIndexed)
    }
}

fn c6(x: u8) -> u8 {
    (f32::from(x) / 255.0 * 5.0).round() as u8
}

fn depth(mode: ColorMode, (r, g, b): Rgb) -> Color {
    match mode {
        ColorMode::TrueColor | ColorMode::LightTrueColor => Color::Rgb(r, g, b),
        ColorMode::Indexed | ColorMode::LightIndexed => {
            Color::Indexed(16 + 36 * c6(r) + 6 * c6(g) + c6(b))
        }
        ColorMode::None => Color::Reset,
    }
}

/// The colour to draw `c` (a dark-theme constant) with in this mode.
pub fn palette(mode: ColorMode, c: Rgb) -> Rgb {
    if mode.is_light() { adapt_light(c) } else { c }
}

pub fn rgb(mode: ColorMode, c: Rgb) -> Color {
    depth(mode, palette(mode, c))
}

pub fn fg(mode: ColorMode, c: Rgb) -> Style {
    match mode {
        ColorMode::None => Style::default(),
        _ => Style::default().fg(rgb(mode, c)),
    }
}

pub fn lerp(from: Rgb, to: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let mix = |a: u8, b: u8| (f32::from(a) + (f32::from(b) - f32::from(a)) * t).round() as u8;
    (mix(from.0, to.0), mix(from.1, to.1), mix(from.2, to.2))
}

/// One span per character, coloured along a linear gradient.
pub fn gradient_text(mode: ColorMode, text: &str, from: Rgb, to: Rgb) -> Vec<Span<'static>> {
    let (from, to) = (palette(mode, from), palette(mode, to));
    let n = text.chars().count().max(2) - 1;
    text.chars()
        .enumerate()
        .map(|(i, ch)| {
            let c = lerp(from, to, i as f32 / n as f32);
            let style = match mode {
                ColorMode::None => Style::default(),
                _ => Style::default().fg(depth(mode, c)),
            };
            Span::styled(ch.to_string(), style)
        })
        .collect()
}

pub fn status_rgb(status: &str) -> Rgb {
    match status {
        "PROPOSED" => GREEN,
        "REFUSED" => RED,
        _ => GREY,
    }
}

pub fn impact_rgb(impact: &str) -> Rgb {
    match impact {
        "ADDITIVE" => GREEN,
        "IN_PLACE" => BLUE,
        "MIGRATION" => VIOLET,
        _ => GREY,
    }
}

/// The shared status colour table (D14): NONE green, MAINTENANCE_WINDOW amber, CLIENT_IMPACT orange.
pub fn disruption_rgb(disruption: &str) -> Rgb {
    match disruption {
        "NONE" => GREEN,
        "MAINTENANCE_WINDOW" => AMBER,
        "CLIENT_IMPACT" => ORANGE,
        _ => GREY,
    }
}

/// The one label of a disruption (D18): MAINTENANCE_WINDOW reads "MAINTENANCE"; the others are their value.
pub fn disruption_label(disruption: &str) -> &str {
    match disruption {
        "MAINTENANCE_WINDOW" => "MAINTENANCE",
        other => other,
    }
}

pub fn verdict_rgb(verdict: &str) -> Rgb {
    match verdict {
        "PASS" => GREEN,
        "WARN" => ORANGE,
        "FAIL" | "REFUSED" => RED,
        _ => GREY,
    }
}

pub fn status_color(mode: ColorMode, status: &str) -> Color {
    rgb(mode, status_rgb(status))
}

pub fn impact_color(mode: ColorMode, impact: &str) -> Color {
    rgb(mode, impact_rgb(impact))
}

pub fn verdict_color(mode: ColorMode, verdict: &str) -> Color {
    rgb(mode, verdict_rgb(verdict))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn no_color_wins_over_colorterm() {
        let mode = ColorMode::from_env(env(&[("NO_COLOR", "1"), ("COLORTERM", "truecolor")]));
        assert_eq!(mode, ColorMode::None);
    }

    #[test]
    fn empty_no_color_is_ignored() {
        assert_eq!(
            ColorMode::from_env(env(&[("NO_COLOR", ""), ("COLORTERM", "24bit")])),
            ColorMode::TrueColor
        );
    }

    #[test]
    fn colorterm_selects_truecolor_else_indexed() {
        assert_eq!(
            ColorMode::from_env(env(&[("COLORTERM", "truecolor")])),
            ColorMode::TrueColor
        );
        assert_eq!(ColorMode::from_env(env(&[])), ColorMode::Indexed);
    }

    #[test]
    fn indexed_colours_use_the_cube() {
        assert_eq!(rgb(ColorMode::Indexed, (0, 0, 0)), Color::Indexed(16));
        assert_eq!(
            rgb(ColorMode::Indexed, (255, 255, 255)),
            Color::Indexed(231)
        );
        assert_eq!(rgb(ColorMode::TrueColor, (1, 2, 3)), Color::Rgb(1, 2, 3));
        assert_eq!(rgb(ColorMode::None, (1, 2, 3)), Color::Reset);
    }

    #[test]
    fn gradient_hits_both_ends_and_unknown_is_grey() {
        let spans = gradient_text(ColorMode::TrueColor, "ab", SKY, VIOLET);
        assert_eq!(spans[0].style.fg, Some(Color::Rgb(SKY.0, SKY.1, SKY.2)));
        assert_eq!(
            spans[1].style.fg,
            Some(Color::Rgb(VIOLET.0, VIOLET.1, VIOLET.2))
        );
        assert_eq!(status_rgb("???"), GREY);
        assert_eq!(impact_rgb("???"), GREY);
        assert_eq!(verdict_rgb("???"), GREY);
    }

    #[test]
    fn theme_choice_and_colorfgbg_select_the_scheme() {
        let light =
            |pairs: &'static [(&'static str, &'static str)], t| ColorMode::resolve(t, env(pairs));
        assert_eq!(
            light(&[("COLORFGBG", "0;15")], ThemeChoice::Auto),
            ColorMode::LightIndexed
        );
        assert_eq!(
            light(
                &[("COLORFGBG", "0;7"), ("COLORTERM", "truecolor")],
                ThemeChoice::Auto
            ),
            ColorMode::LightTrueColor
        );
        assert_eq!(
            light(&[("COLORFGBG", "15;0")], ThemeChoice::Auto),
            ColorMode::Indexed
        );
        assert_eq!(
            light(&[("COLORFGBG", "15;8")], ThemeChoice::Auto),
            ColorMode::Indexed
        );
        assert_eq!(
            light(&[("COLORFGBG", "15;0")], ThemeChoice::Light),
            ColorMode::LightIndexed
        );
        assert_eq!(
            light(&[("COLORFGBG", "0;15")], ThemeChoice::Dark),
            ColorMode::Indexed
        );
        assert_eq!(light(&[], ThemeChoice::Mono), ColorMode::None);
        assert_eq!(
            light(&[("NO_COLOR", "1")], ThemeChoice::Light),
            ColorMode::None
        );
    }

    #[test]
    fn the_light_palette_differs_from_the_dark_one_and_stays_dark_enough() {
        for dark in [SKY, GREEN, RED, ORANGE, GREY, VIOLET, AMBER] {
            let light = palette(ColorMode::LightTrueColor, dark);
            assert_ne!(light, dark);
            assert_eq!(palette(ColorMode::TrueColor, dark), dark);
            // Relative luminance well below white keeps text readable on a light background.
            let lum = |(r, g, b): Rgb| {
                0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)
            };
            assert!(lum(light) < 130.0, "{light:?}");
        }
        assert_eq!(rgb(ColorMode::LightTrueColor, SKY), Color::Rgb(0, 95, 175));
        let spans = gradient_text(ColorMode::LightTrueColor, "ab", SKY, VIOLET);
        assert_eq!(spans[0].style.fg, Some(Color::Rgb(0, 95, 175)));
    }

    /// The status colour table shared with the web UI and report.html (D14).
    #[test]
    fn statuses_impacts_and_disruptions_follow_the_shared_table() {
        assert_eq!(status_rgb("PROPOSED"), GREEN);
        assert_eq!(status_rgb("NO_CHANGE"), GREY);
        assert_eq!(status_rgb("REFUSED"), RED);
        assert_eq!(impact_rgb("ADDITIVE"), GREEN);
        assert_eq!(impact_rgb("IN_PLACE"), BLUE);
        assert_eq!(impact_rgb("MIGRATION"), VIOLET);
        assert_eq!(disruption_rgb("NONE"), GREEN);
        assert_eq!(disruption_rgb("MAINTENANCE_WINDOW"), (240, 200, 74));
        assert_eq!(disruption_rgb("CLIENT_IMPACT"), ORANGE);
        assert_eq!(disruption_label("MAINTENANCE_WINDOW"), "MAINTENANCE");
        assert_eq!(disruption_label("CLIENT_IMPACT"), "CLIENT_IMPACT");
        for (verdict, colour) in [
            ("PASS", GREEN),
            ("WARN", ORANGE),
            ("FAIL", RED),
            ("REFUSED", RED),
        ] {
            assert_eq!(verdict_rgb(verdict), colour);
        }
        assert_eq!(palette(ColorMode::LightTrueColor, AMBER), (122, 92, 0));
    }
}
