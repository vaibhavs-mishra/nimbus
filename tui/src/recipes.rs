// SPDX-License-Identifier: Apache-2.0
//! The copy-paste command blocks of `NEXT_STEPS.md`. The viewer only parses them to let the user copy one; it never
//! runs them.

/// One fenced `sh` block with the `## ` heading above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub title: String,
    /// The commands, one per line, with a trailing newline.
    pub text: String,
    /// Index of the opening fence line and of the closing fence line in the document.
    pub first_line: usize,
    pub last_line: usize,
}

/// Parses already sanitized `NEXT_STEPS.md` text.
pub fn parse(text: &str) -> Vec<Recipe> {
    let mut out = Vec::new();
    let mut title = String::new();
    let mut open: Option<(usize, String)> = None;
    for (n, line) in text.lines().enumerate() {
        match &mut open {
            None => {
                if let Some(h) = line.strip_prefix("## ") {
                    title = h.trim().to_string();
                } else if line.trim_end() == "```sh" {
                    open = Some((n, String::new()));
                }
            }
            Some((first, body)) => {
                if line.trim_end() == "```" {
                    out.push(Recipe {
                        title: title.clone(),
                        text: std::mem::take(body),
                        first_line: *first,
                        last_line: n,
                    });
                    open = None;
                } else {
                    body.push_str(line);
                    body.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_every_sh_fence_with_its_heading() {
        let doc = "# T\n\n## Recipe A: one\n\ntext\n```sh\na b\nc\n```\n## After\n```sh\nz\n```\n```\nnot sh\n```\n";
        let r = parse(doc);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].title, "Recipe A: one");
        assert_eq!(r[0].text, "a b\nc\n");
        assert_eq!((r[0].first_line, r[0].last_line), (5, 8));
        assert_eq!(r[1].title, "After");
        assert_eq!(r[1].text, "z\n");
    }

    #[test]
    fn an_unclosed_fence_yields_nothing() {
        assert!(parse("## A\n```sh\nx\n").is_empty());
    }

    #[test]
    fn the_real_next_steps_golden_has_four_recipes() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/expected/real_v06/NEXT_STEPS.md");
        let r = parse(&std::fs::read_to_string(path).unwrap());
        assert_eq!(r.len(), 4);
        assert!(r[0].title.starts_with("Recipe A"));
        assert!(r[0].text.starts_with(
            "# once, if the root is not initialized yet: terraform -chdir=fixtures/terraform/real_v06 init\n"
        ));
        assert!(
            r[0].text
                .contains("\ngit -C fixtures/terraform/real_v06 apply --check")
        );
    }
}
