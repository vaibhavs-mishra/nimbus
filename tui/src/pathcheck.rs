// SPDX-License-Identifier: Apache-2.0
//! Paths typed into the New-analysis form or given to `--open` must be relative, stay inside the working directory,
//! contain no `..` and pass through no symlink. Nothing is read here but directory listings for completion; the
//! checks only stat.

use std::path::{Component, Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    File,
    Dir,
    Either,
}

/// True when `raw` names an existing entry of the wanted kind below `cwd` without leaving it.
pub fn is_inside(cwd: &Path, raw: &str, want: Want) -> bool {
    if raw.is_empty() || raw.chars().any(crate::sanitize::is_unsafe) {
        return false;
    }
    let mut path = cwd.to_path_buf();
    let mut last = None;
    for component in Path::new(raw).components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(part) => path.push(part),
            _ => return false,
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_symlink() => last = Some(meta),
            _ => return false,
        }
    }
    match last {
        Some(meta) => match want {
            Want::File => meta.is_file(),
            Want::Dir => meta.is_dir(),
            Want::Either => meta.is_file() || meta.is_dir(),
        },
        None => std::fs::metadata(cwd).is_ok_and(|m| want != Want::File && m.is_dir()),
    }
}

/// Most directory entries read for one completion, and most names kept to show.
const MAX_SCAN: usize = 4096;
const MAX_MATCHES: usize = 64;

/// The result of completing a typed path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Completion {
    /// The typed text extended by the longest common prefix of the matching names.
    pub value: String,
    /// The matching names of the last component, sorted (directories end in `/`; at most `MAX_MATCHES`).
    pub matches: Vec<String>,
}

/// Completes the last component of `raw` from its directory below `cwd`. Only names `is_inside` would accept are
/// offered: no symlinks, no names with unsafe characters, hidden names only when a `.` was typed, and directories
/// only when `want` is `Dir`.
pub fn complete(cwd: &Path, raw: &str, want: Want) -> Completion {
    let (dir, stem) = match raw.rfind('/') {
        Some(i) => (&raw[..=i], &raw[i + 1..]),
        None => ("", raw),
    };
    let none = || Completion {
        value: raw.to_string(),
        matches: Vec::new(),
    };
    if !(dir.is_empty() || is_inside(cwd, dir, Want::Dir)) {
        return none();
    }
    let Ok(entries) = std::fs::read_dir(cwd.join(dir)) else {
        return none();
    };
    let mut matches = Vec::new();
    for entry in entries.take(MAX_SCAN).flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.starts_with(stem)
            || (name.starts_with('.') && !stem.starts_with('.'))
            || name.chars().any(crate::sanitize::is_unsafe)
        {
            continue;
        }
        // `file_type` does not follow a symlink, so a link is neither a file nor a directory here.
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => matches.push(format!("{name}/")),
            Ok(kind) if kind.is_file() && want != Want::Dir => matches.push(name),
            _ => {}
        }
    }
    matches.sort();
    let Some(first) = matches.first() else {
        return none();
    };
    let mut common = first.len();
    for other in &matches[1..] {
        let same = first
            .bytes()
            .zip(other.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        common = common.min(same);
    }
    while !first.is_char_boundary(common) {
        common -= 1;
    }
    let value = format!("{dir}{}", &first[..common]);
    matches.truncate(MAX_MATCHES);
    Completion { value, matches }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_existing_relative_paths_without_symlinks() {
        let dir = std::env::temp_dir().join(format!("nimbus-tui-pathcheck-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/f.json"), "{}").unwrap();
        std::fs::write(dir.join("outside"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("sub/link")).unwrap();
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("dirlink")).unwrap();
        let ok = |p: &str, w| is_inside(&dir, p, w);
        assert!(ok("sub/f.json", Want::File));
        assert!(ok("./sub/f.json", Want::Either));
        assert!(ok("sub", Want::Dir));
        assert!(!ok("sub", Want::File));
        assert!(!ok("sub/f.json", Want::Dir));
        for bad in [
            "",
            "missing",
            "../x",
            "sub/../outside",
            "/etc/passwd",
            "sub/link",
            "dirlink/f.json",
            "sub/f.json\n",
            "./missing",
        ] {
            assert!(!ok(bad, Want::Either), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_working_directory_itself_is_a_valid_directory() {
        let dir =
            std::env::temp_dir().join(format!("nimbus-tui-pathcheck-dot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(is_inside(&dir, ".", Want::Dir));
        assert!(is_inside(&dir, "./", Want::Either));
        assert!(!is_inside(&dir, ".", Want::File));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn completion_extends_to_the_common_prefix_and_never_offers_links_or_outside_paths() {
        let dir = std::env::temp_dir().join(format!(
            "nimbus-tui-pathcheck-complete-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("fixtures/ocsf")).unwrap();
        std::fs::create_dir_all(dir.join("fixtures/terraform")).unwrap();
        std::fs::create_dir_all(dir.join(".hidden")).unwrap();
        for f in ["real_v06.json", "real_v06_rescan1.json", "estate.json"] {
            std::fs::write(dir.join("fixtures/ocsf").join(f), "{}").unwrap();
        }
        std::os::unix::fs::symlink(dir.join("fixtures/ocsf"), dir.join("fixtures/link")).unwrap();
        let c = |raw: &str, want| complete(&dir, raw, want);
        assert_eq!(c("fix", Want::File).value, "fixtures/");
        let both = c("fixtures/", Want::Either);
        assert_eq!(both.value, "fixtures/");
        assert_eq!(both.matches, ["ocsf/", "terraform/"], "no symlink");
        assert_eq!(c("fixtures/o", Want::Dir).value, "fixtures/ocsf/");
        let ocsf = c("fixtures/ocsf/r", Want::File);
        assert_eq!(ocsf.value, "fixtures/ocsf/real_v06");
        assert_eq!(ocsf.matches, ["real_v06.json", "real_v06_rescan1.json"]);
        assert!(
            c("fixtures/ocsf/", Want::Dir).matches.is_empty(),
            "no files"
        );
        assert!(
            !c("", Want::Either)
                .matches
                .contains(&".hidden/".to_string())
        );
        assert_eq!(c(".h", Want::Dir).value, ".hidden/");
        for outside in ["../", "/etc/", "fixtures/link/", "fixtures/../fixtures/o"] {
            let got = c(outside, Want::Either);
            assert!(got.matches.is_empty() && got.value == outside, "{outside}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
