// SPDX-License-Identifier: Apache-2.0
//! The bundled demos: fixed argument sets for the fixtures that ship in the Nimbus repository. Paths are relative
//! to the working directory, which must be the repository root.

use std::path::Path;

pub struct Demo {
    pub label: &'static str,
    pub findings: &'static str,
    pub terraform_dir: &'static str,
    pub state: Option<&'static str>,
    pub plan: Option<&'static str>,
    pub rescan: Option<&'static str>,
}

pub const DEMOS: [Demo; 8] = [
    Demo {
        label: "Demo estate",
        findings: "fixtures/ocsf/estate.json",
        terraform_dir: "fixtures/terraform/estate",
        state: Some("fixtures/state/estate.json"),
        plan: None,
        rescan: None,
    },
    Demo {
        label: "Real Prowler scan (sanitized)",
        findings: "fixtures/ocsf/real_v03.json",
        terraform_dir: "fixtures/terraform/real_v03",
        state: Some("fixtures/state/real_v03.json"),
        plan: Some("fixtures/plans/real_v03_plan.json"),
        rescan: None,
    },
    Demo {
        label: "Real Prowler scan 2 (sanitized)",
        findings: "fixtures/ocsf/real_v04.json",
        terraform_dir: "fixtures/terraform/real_v04",
        state: Some("fixtures/state/real_v04.json"),
        plan: Some("fixtures/plans/real_v04_plan.json"),
        rescan: None,
    },
    Demo {
        label: "Real scan 3: tiers and rescan (sanitized)",
        findings: "fixtures/ocsf/real_v06.json",
        terraform_dir: "fixtures/terraform/real_v06",
        state: Some("fixtures/state/real_v06.json"),
        plan: None,
        rescan: Some("fixtures/ocsf/real_v06_rescan1.json"),
    },
    Demo {
        label: "S3 public access: FAIL",
        findings: "fixtures/ocsf/s3_public_access_fail.json",
        terraform_dir: "fixtures/terraform/insecure",
        state: None,
        plan: Some("fixtures/plans/create_only.json"),
        rescan: None,
    },
    Demo {
        label: "S3 public access: PASS",
        findings: "fixtures/ocsf/s3_public_access_pass.json",
        terraform_dir: "fixtures/terraform/insecure",
        state: None,
        plan: None,
        rescan: None,
    },
    Demo {
        label: "S3 public access: suppressed",
        findings: "fixtures/ocsf/s3_public_access_suppressed.json",
        terraform_dir: "fixtures/terraform/insecure",
        state: None,
        plan: None,
        rescan: None,
    },
    Demo {
        label: "S3 public access: ambiguous root",
        findings: "fixtures/ocsf/s3_public_access_fail.json",
        terraform_dir: "fixtures/terraform/ambiguous",
        state: None,
        plan: None,
        rescan: None,
    },
];

/// The demos exist only inside a Nimbus checkout.
pub fn available(cwd: &Path) -> bool {
    cwd.join("fixtures/ocsf/estate.json").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_demo_path_exists_in_the_repository() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert!(available(&root));
        for d in &DEMOS {
            assert!(root.join(d.findings).is_file(), "{}", d.findings);
            assert!(root.join(d.terraform_dir).is_dir(), "{}", d.terraform_dir);
            for p in d.state.iter().chain(d.plan.iter()).chain(d.rescan.iter()) {
                assert!(root.join(p).is_file(), "{p}");
            }
        }
    }

    #[test]
    fn not_available_elsewhere() {
        assert!(!available(Path::new("/nonexistent")));
    }
}
