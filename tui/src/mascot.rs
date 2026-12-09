// SPDX-License-Identifier: Apache-2.0
//! "Nimbus", the cloud mascot: half-block pixel art on a 34x22 pixel canvas (11 terminal rows), five poses,
//! bobbing and blinking. Everything here is pure: `frame` counts 80 ms ticks.
//!
//! With colours off the output is plain and deterministic: the body is drawn, eyes and mouth are holes, and every
//! decoration is omitted.

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::theme::{self, ColorMode, Rgb};

pub const W: usize = 34;
pub const H: usize = 22;
pub const ROWS: usize = H / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pose {
    Normal,
    Happy,
    Worried,
    Sleepy,
    Thinking,
}

type Px = (i32, i32);

const BOB: [i32; 8] = [0, 0, 1, 1, 1, 0, -1, -1];
const CIRCLES: [(f32, f32, f32); 3] = [(10.0, 12.0, 6.2), (17.0, 8.0, 8.0), (24.0, 12.0, 6.2)];
const TOP: Rgb = (255, 255, 255);
const BOTTOM: Rgb = (150, 190, 250);

const E_NORMAL: [Px; 8] = [
    (13, 11),
    (14, 11),
    (13, 12),
    (14, 12),
    (20, 11),
    (21, 11),
    (20, 12),
    (21, 12),
];
const E_BLINK: [Px; 4] = [(13, 12), (14, 12), (20, 12), (21, 12)];
const E_HAPPY: [Px; 8] = [
    (12, 12),
    (13, 11),
    (14, 11),
    (15, 12),
    (19, 12),
    (20, 11),
    (21, 11),
    (22, 12),
];
const E_UP: [Px; 8] = [
    (13, 10),
    (14, 10),
    (13, 11),
    (14, 11),
    (20, 10),
    (21, 10),
    (20, 11),
    (21, 11),
];
const M_SMILE: [Px; 5] = [(15, 14), (16, 15), (17, 15), (18, 15), (19, 14)];
const M_WIDE: [Px; 7] = [
    (14, 14),
    (15, 15),
    (16, 15),
    (17, 15),
    (18, 15),
    (19, 15),
    (20, 14),
];
const M_FROWN: [Px; 5] = [(15, 15), (16, 14), (17, 14), (18, 14), (19, 15)];
const M_SMALL: [Px; 3] = [(16, 15), (17, 15), (18, 15)];
const M_O: [Px; 2] = [(17, 14), (17, 15)];
const CHEEKS: [Px; 4] = [(10, 14), (11, 14), (23, 14), (24, 14)];
const SWEAT: [Px; 2] = [(27, 8), (27, 9)];
const SPARKLES: [Px; 3] = [(3, 3), (31, 5), (29, 19)];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Body,
    Feature,
    Deco,
}

type Grid = [[Option<(Rgb, Kind)>; W]; H];
type Body = [[bool; W]; H];

fn inside(x: usize, y: usize) -> bool {
    let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
    CIRCLES
        .iter()
        .any(|&(cx, cy, r)| (px - cx).powi(2) + (py - cy).powi(2) <= r * r)
        || ((10.0..=24.0).contains(&px) && (12.0..=17.5).contains(&py))
}

fn put(grid: &mut Grid, x: i32, y: i32, rgb: Rgb, kind: Kind) {
    if (0..W as i32).contains(&x) && (0..H as i32).contains(&y) {
        grid[y as usize][x as usize] = Some((rgb, kind));
    }
}

fn blinking(pose: Pose, frame: u64) -> bool {
    matches!(pose, Pose::Normal | Pose::Happy) && frame % 48 >= 46
}

fn build(pose: Pose, frame: u64) -> (Grid, Body) {
    let mut grid: Grid = [[None; W]; H];
    let mut body: Body = [[false; W]; H];
    let bob = BOB[(frame / 4 % 8) as usize];
    let shift = 2 + bob;
    for y in 0..18usize {
        let colour = theme::lerp(TOP, BOTTOM, y as f32 / 17.0);
        let row = (y as i32 + shift) as usize;
        for (x, solid) in body[row].iter_mut().enumerate() {
            if inside(x, y) {
                put(&mut grid, x as i32, row as i32, colour, Kind::Body);
                *solid = true;
            }
        }
    }
    let face = |grid: &mut Grid, pixels: &[Px], rgb: Rgb, kind: Kind| {
        for &(x, y) in pixels {
            put(grid, x, y + shift, rgb, kind);
        }
    };
    let blink = blinking(pose, frame);
    let eyes: &[Px] = match pose {
        Pose::Normal | Pose::Worried if !blink => &E_NORMAL,
        Pose::Happy if !blink => &E_HAPPY,
        Pose::Thinking => &E_UP,
        _ => &E_BLINK,
    };
    let mouth: &[Px] = match pose {
        Pose::Normal => &M_SMILE,
        Pose::Happy => &M_WIDE,
        Pose::Worried => &M_FROWN,
        Pose::Sleepy => &M_SMALL,
        Pose::Thinking => &M_O,
    };
    if matches!(pose, Pose::Normal | Pose::Happy | Pose::Sleepy) {
        face(&mut grid, &CHEEKS, theme::BLUSH, Kind::Deco);
    }
    if pose == Pose::Worried {
        face(&mut grid, &SWEAT, theme::DROP, Kind::Deco);
    }
    face(&mut grid, eyes, theme::NAVY, Kind::Feature);
    face(&mut grid, mouth, theme::NAVY, Kind::Feature);
    // Decorations live in canvas coordinates: they do not bob with the cloud.
    if pose == Pose::Happy {
        for (i, &(x, y)) in SPARKLES.iter().enumerate() {
            if matches!((frame / 5 + i as u64) % 3, 1 | 2) {
                put(&mut grid, x, y, theme::SPARK, Kind::Deco);
            }
        }
    }
    if pose == Pose::Thinking {
        let a = frame as f32 * 0.35;
        let x = (17.0 + 15.0 * a.cos()).round() as i32;
        let y = (11.0 + 10.0 * a.sin()).round() as i32;
        put(&mut grid, x, y, theme::SPARK, Kind::Deco);
    }
    (grid, body)
}

/// Colours off: the body is opaque, eyes and mouth are holes, decorations are dropped.
fn plain_cell(top: bool, bottom: bool) -> char {
    match (top, bottom) {
        (false, false) => ' ',
        (true, false) => '▀',
        (false, true) => '▄',
        (true, true) => '█',
    }
}

pub fn plain_rows(pose: Pose, frame: u64) -> Vec<String> {
    let (grid, body) = build(pose, frame);
    let solid = |x: usize, y: usize| body[y][x] && !matches!(grid[y][x], Some((_, Kind::Feature)));
    (0..ROWS)
        .map(|r| {
            let row: String = (0..W)
                .map(|x| plain_cell(solid(x, 2 * r), solid(x, 2 * r + 1)))
                .collect();
            row.trim_end().to_string()
        })
        .collect()
}

fn overlay(pose: Pose, frame: u64) -> Vec<(usize, usize, char)> {
    if pose != Pose::Sleepy {
        return Vec::new();
    }
    let phase = frame / 10 % 3;
    let mut out = Vec::new();
    if phase >= 1 {
        out.push((29, 1, 'z'));
    }
    if phase == 2 {
        out.push((31, 0, 'Z'));
    }
    out
}

pub fn lines(pose: Pose, frame: u64, mode: ColorMode) -> Vec<Line<'static>> {
    if mode == ColorMode::None {
        return plain_rows(pose, frame)
            .into_iter()
            .map(|row| Line::from(format!("{row:<W$}")))
            .collect();
    }
    let (grid, _) = build(pose, frame);
    let marks = overlay(pose, frame);
    let colour = |c: Rgb| theme::rgb(mode, c);
    (0..ROWS)
        .map(|r| {
            let spans: Vec<Span<'static>> = (0..W)
                .map(|x| {
                    if let Some(&(_, _, ch)) = marks.iter().find(|&&(cx, cy, _)| cx == x && cy == r)
                    {
                        return Span::styled(
                            ch.to_string(),
                            Style::default().fg(colour(theme::VIOLET)),
                        );
                    }
                    match (grid[2 * r][x], grid[2 * r + 1][x]) {
                        (None, None) => Span::raw(" "),
                        (Some((t, _)), None) => Span::styled("▀", Style::default().fg(colour(t))),
                        (None, Some((b, _))) => Span::styled("▄", Style::default().fg(colour(b))),
                        (Some((t, _)), Some((b, _))) => {
                            Span::styled("▀", Style::default().fg(colour(t)).bg(colour(b)))
                        }
                    }
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

/// The one-line face for layouts too small for the full mascot.
pub fn compact(pose: Pose) -> &'static str {
    match pose {
        Pose::Normal => ".-(•‿•)-.",
        Pose::Happy => ".-(^‿^)-.",
        Pose::Worried => ".-(•~•)-.",
        Pose::Sleepy => ".-(-_-)-. z",
        Pose::Thinking => ".-(•_•)-.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Color;

    const POSES: [Pose; 5] = [
        Pose::Normal,
        Pose::Happy,
        Pose::Worried,
        Pose::Sleepy,
        Pose::Thinking,
    ];

    #[test]
    fn golden_plain_rows_for_the_normal_pose() {
        let expected = [
            "",
            "            ▄▄██████▄▄",
            "          ▄████████████▄",
            "         ▄██████████████▄",
            "      ▄████████████████████▄",
            "    ▄████████████████████████▄",
            "    █████████▀▀█████▀▀████████",
            "    █████████▄▄█████▄▄████████",
            "    ▀██████████▄▀▀▀▄█████████▀",
            "      ▀████████████████████▀",
            "",
        ];
        assert_eq!(plain_rows(Pose::Normal, 0), expected);
    }

    #[test]
    fn poses_differ() {
        for (i, a) in POSES.iter().enumerate() {
            for b in &POSES[i + 1..] {
                assert_ne!(plain_rows(*a, 0), plain_rows(*b, 0), "{a:?} vs {b:?}");
            }
        }
    }

    #[test]
    fn blinking_only_changes_the_eye_rows() {
        // frames 44 and 46 share the same bob offset; only 46 blinks
        let (open, shut) = (plain_rows(Pose::Normal, 44), plain_rows(Pose::Normal, 46));
        let differing: Vec<usize> = (0..ROWS).filter(|&r| open[r] != shut[r]).collect();
        assert!(
            !differing.is_empty() && differing.iter().all(|r| (6..=7).contains(r)),
            "{differing:?}"
        );
    }

    #[test]
    fn every_frame_and_pose_renders_eleven_full_width_lines() {
        for mode in [ColorMode::TrueColor, ColorMode::Indexed, ColorMode::None] {
            for pose in POSES {
                for frame in 0..200 {
                    let rendered = lines(pose, frame, mode);
                    assert_eq!(rendered.len(), ROWS);
                    for line in &rendered {
                        let cells: usize =
                            line.spans.iter().map(|s| s.content.chars().count()).sum();
                        assert_eq!(cells, W, "{pose:?} frame {frame}");
                    }
                }
            }
        }
    }

    #[test]
    fn truecolor_frame_zero_uses_body_and_face_colours() {
        let colours: Vec<Color> = lines(Pose::Normal, 0, ColorMode::TrueColor)
            .iter()
            .flat_map(|l| l.spans.iter().flat_map(|s| [s.style.fg, s.style.bg]))
            .flatten()
            .collect();
        assert!(colours.contains(&Color::Rgb(255, 255, 255)));
        assert!(colours.contains(&Color::Rgb(30, 41, 82)));
    }

    #[test]
    fn no_colour_output_carries_no_styles() {
        let rendered = lines(Pose::Happy, 7, ColorMode::None);
        assert!(
            rendered
                .iter()
                .flat_map(|l| &l.spans)
                .all(|s| s.style == Style::default())
        );
    }

    #[test]
    fn compact_faces() {
        assert_eq!(compact(Pose::Worried), ".-(•~•)-.");
    }
}
