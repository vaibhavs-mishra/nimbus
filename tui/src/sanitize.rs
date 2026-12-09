// SPDX-License-Identifier: Apache-2.0
//! Untrusted text (findings, messages, resource names, patch and guide files, subprocess stderr) must never reach
//! the terminal raw: a control sequence in a resource name could rewrite the screen.

const REPLACEMENT: char = '\u{FFFD}';

/// Every Unicode format character (category Cf, Unicode 16), which includes the bidi controls U+061C, U+200E/F,
/// U+202A-E and U+2066-9 and the zero-width characters. The same set as `nimbus.safe_io.has_control`.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// A C0, DEL or C1 control or a Unicode format character: what `nimbus.safe_io.has_control` detects.
pub fn is_unsafe(c: char) -> bool {
    c.is_control() || is_format(c)
}

/// Single-line text: whitespace controls become spaces, every other unsafe character becomes U+FFFD.
pub fn line(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => ' ',
            c if is_unsafe(c) => REPLACEMENT,
            c => c,
        })
        .collect()
}

/// Multi-line text: keeps `\n`, expands tabs, drops `\r`, replaces every other unsafe character.
pub fn block(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push('\n'),
            '\t' => out.push_str("    "),
            '\r' => {}
            c if is_unsafe(c) => out.push(REPLACEMENT),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_do_not_survive() {
        let cleaned = line("a\x1b[31mred");
        assert!(!cleaned.contains('\x1b'));
        assert!(!block("a\x1b]0;title\x07b").contains('\x1b'));
    }

    #[test]
    fn c1_controls_are_replaced() {
        assert!(!line("\u{9b}31m").contains('\u{9b}'));
        assert!(!block("\u{9b}31m").contains('\u{9b}'));
    }

    #[test]
    fn bidi_controls_are_replaced() {
        assert_eq!(line("a\u{202E}b"), "a\u{FFFD}b");
        assert_eq!(block("a\u{2066}b"), "a\u{FFFD}b");
    }

    /// The characters `nimbus.safe_io` names explicitly, the ends of each of its ranges, and the marks the old
    /// bidi-only check missed.
    #[test]
    fn the_python_control_set_is_replaced() {
        for c in [
            '\u{0}',
            '\u{1F}',
            '\u{7F}',
            '\u{9F}',
            '\u{AD}',
            '\u{600}',
            '\u{605}',
            '\u{61C}',
            '\u{6DD}',
            '\u{70F}',
            '\u{890}',
            '\u{891}',
            '\u{8E2}',
            '\u{180E}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2064}',
            '\u{2066}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E007F}',
        ] {
            assert!(is_unsafe(c), "U+{:04X}", u32::from(c));
            assert_eq!(
                block(&format!("a{c}b")),
                "a\u{FFFD}b",
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn neighbours_of_the_ranges_and_ordinary_text_are_kept() {
        for c in [
            '\u{A0}',
            '\u{AE}',
            '\u{606}',
            '\u{2010}',
            '\u{2065}',
            '\u{2070}',
            '\u{FFFC}',
            'é',
            '→',
            '☁',
            '\u{E0080}',
        ] {
            assert!(!is_unsafe(c), "U+{:04X}", u32::from(c));
        }
        assert_eq!(line("Nimbus → ☁ é"), "Nimbus → ☁ é");
    }

    #[test]
    fn line_flattens_whitespace_controls() {
        assert_eq!(line("a\nb"), "a b");
    }

    #[test]
    fn block_keeps_lines_and_expands_tabs() {
        assert_eq!(block("a\r\n\tb"), "a\n    b");
    }
}
