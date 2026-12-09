// SPDX-License-Identifier: Apache-2.0
//! Unified-diff helpers; a port of `src/nimbus/ui.py::patch_sections` / `result_diff`.

use std::collections::{BTreeMap, HashSet};

use crate::model::ResultRow;

/// `@@ -a[,b] +c[,d] @@` → (old count, new count); a missing count means 1.
fn hunk_counts(line: &str) -> Option<(i64, i64)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(' ')?;
    let rest = rest.strip_prefix('+')?;
    let (new, tail) = rest.split_once(' ')?;
    if !tail.starts_with("@@") {
        return None;
    }
    let count = |range: &str| -> Option<i64> {
        let mut parts = range.splitn(2, ',');
        parts.next()?.parse::<i64>().ok()?;
        match parts.next() {
            Some(c) => c.parse::<i64>().ok(),
            None => Some(1),
        }
    };
    Some((count(old)?, count(new)?))
}

/// One file of a unified diff: its path, the line range `start..end` it covers and its added/removed line counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    pub path: String,
    pub start: usize,
    pub end: usize,
    pub added: usize,
    pub removed: usize,
}

/// The files of a unified diff in order (hunk-count aware, so a content line such as `--- removed = 1` inside a
/// hunk cannot start a new file).
pub fn files(patch: &str) -> Vec<FileDiff> {
    let mut out = Vec::new();
    let lines: Vec<&str> = patch.split_inclusive('\n').collect();
    let mut n = 0;
    while n + 1 < lines.len() {
        if !(lines[n].starts_with("--- ") && lines[n + 1].starts_with("+++ b/")) {
            n += 1;
            continue;
        }
        let path = lines[n + 1]["+++ b/".len()..]
            .trim_end_matches('\n')
            .to_string();
        let start = n;
        let (mut added, mut removed) = (0, 0);
        n += 2;
        while n < lines.len() {
            let Some((mut old, mut new)) = hunk_counts(lines[n]) else {
                break;
            };
            n += 1;
            while n < lines.len() && (old > 0 || new > 0 || lines[n].starts_with('\\')) {
                match lines[n].as_bytes().first() {
                    Some(b' ') => {
                        old -= 1;
                        new -= 1;
                    }
                    Some(b'-') => {
                        old -= 1;
                        removed += 1;
                    }
                    Some(b'+') => {
                        new -= 1;
                        added += 1;
                    }
                    _ => {}
                }
                n += 1;
            }
        }
        out.push(FileDiff {
            path,
            start,
            end: n,
            added,
            removed,
        });
    }
    out
}

/// Split a unified diff into per-file sections keyed by root-relative path.
pub fn sections(patch: &str) -> BTreeMap<String, String> {
    let lines: Vec<&str> = patch.split_inclusive('\n').collect();
    files(patch)
        .into_iter()
        .map(|f| (f.path, lines[f.start..f.end].concat()))
        .collect()
}

/// The patch sections for the files a drop-in result creates or updates (empty for migrations).
pub fn result_diff(r: &ResultRow, sections: &BTreeMap<String, String>) -> String {
    let Some(rem) = &r.remediation else {
        return String::new();
    };
    if rem.impact == "MIGRATION" {
        return String::new();
    }
    let mut paths: Vec<&str> = Vec::new();
    if let Some(t) = &r.target
        && rem
            .expected_plan
            .iter()
            .any(|p| p.actions.iter().any(|a| a == "update"))
    {
        paths.push(&t.source_file);
    }
    paths.extend(
        r.artifacts
            .iter()
            .filter(|a| a.ends_with(".tf"))
            .map(String::as_str),
    );
    let mut seen = HashSet::new();
    paths
        .into_iter()
        .filter(|p| seen.insert(*p))
        .filter_map(|p| sections.get(p).map(String::as_str))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATCH: &str = "--- a/main.tf\n+++ b/main.tf\n@@ -1,2 +1,2 @@\n a\n--- removed = 1\n+++ added = 2\n--- /dev/null\n+++ b/nimbus_new.tf\n@@ -0,0 +1,2 @@\n+x\n+y\n";

    #[test]
    fn a_content_line_that_looks_like_a_header_does_not_split() {
        let s = sections(PATCH);
        let keys: Vec<&str> = s.keys().map(String::as_str).collect();
        assert_eq!(keys, ["main.tf", "nimbus_new.tf"]);
        assert!(s["main.tf"].contains("--- removed = 1"));
        let joined: String = ["main.tf", "nimbus_new.tf"]
            .iter()
            .map(|k| s[*k].as_str())
            .collect();
        assert_eq!(joined, PATCH);
    }

    #[test]
    fn omitted_hunk_counts_default_to_one() {
        let p = "--- a/x.tf\n+++ b/x.tf\n@@ -1 +1 @@\n-old\n+new\n";
        assert_eq!(sections(p)["x.tf"], p);
    }

    #[test]
    fn migrations_have_no_diff() {
        let r = ResultRow {
            remediation: Some(crate::model::Remediation {
                impact: "MIGRATION".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(result_diff(&r, &sections(PATCH)), "");
    }

    #[test]
    fn files_report_line_ranges_and_added_and_removed_counts() {
        let f = files(PATCH);
        assert_eq!(f.len(), 2);
        assert_eq!(
            (f[0].path.as_str(), f[0].start, f[0].end),
            ("main.tf", 0, 6)
        );
        // The two content lines that look like headers count as a removal and an addition.
        assert_eq!((f[0].added, f[0].removed), (1, 1));
        assert_eq!(
            (f[1].path.as_str(), f[1].start, f[1].added),
            ("nimbus_new.tf", 6, 2)
        );
    }
}
