// SPDX-License-Identifier: Apache-2.0
//! The terminal clipboard: an OSC 52 escape carries the text, so no process is started and nothing is written to disk.

/// Longest text accepted for one copy: room for a whole `pr.md` or patch. Some terminals cap OSC 52 lower and
/// drop a longer copy silently; the file itself is always on disk.
pub const MAX_COPY: usize = 64 * 1024;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `ESC ] 52 ; c ; <base64> BEL`, or `None` when the text is empty, too long or holds an unsafe character other
/// than newline (the callers pass text that went through `sanitize`).
pub fn osc52(text: &str) -> Option<String> {
    if text.is_empty()
        || text.len() > MAX_COPY
        || text
            .chars()
            .any(|c| crate::sanitize::is_unsafe(c) && c != '\n')
    {
        return None;
    }
    Some(format!("\x1b]52;c;{}\x07", base64(text.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn osc52_wraps_the_payload_and_refuses_unsafe_text() {
        assert_eq!(osc52("hi\n").unwrap(), "\x1b]52;c;aGkK\x07");
        assert!(osc52("").is_none());
        assert!(osc52("a\x1bb").is_none());
        assert!(osc52(&"a".repeat(MAX_COPY + 1)).is_none());
        assert!(osc52(&"a".repeat(MAX_COPY)).is_some());
    }
}
