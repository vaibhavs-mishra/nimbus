// SPDX-License-Identifier: Apache-2.0
//! Typed view of the JSON the `nimbus` CLI prints. Unknown fields are ignored; enumerations stay strings so a
//! newer engine cannot crash the viewer (unknown values render grey).

use serde::Deserialize;

pub const SUPPORTED_SCHEMA: &str = "1.0.0";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub findings_total: u32,
    pub eligible: u32,
    pub proposed: u32,
    pub migration: u32,
    pub no_change: u32,
    pub refused: u32,
    pub skipped_unsupported: u32,
}

/// `null` (as the engine writes for an absent `rule_id` or severity) reads as the empty string.
fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Finding {
    #[serde(deserialize_with = "null_as_empty")]
    pub check_id: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub check_result: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub resource_name: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub resource_uid: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub finding_uid: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub severity: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub region: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Target {
    pub terraform_address: String,
    pub source_file: String,
    pub module_path: Option<serde_json::Value>,
    pub match_basis: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PlanAction {
    pub address: String,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Remediation {
    pub impact: String,
    pub redeploy_required: bool,
    pub disruption: String,
    pub remote_overwrite: bool,
    pub notes: Vec<String>,
    pub expected_plan: Vec<PlanAction>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ResultRow {
    pub finding: Finding,
    #[serde(deserialize_with = "null_as_empty")]
    pub rule_id: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub status: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub reason_code: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub message: String,
    pub target: Option<Target>,
    pub remediation: Option<Remediation>,
    pub artifacts: Vec<String>,
}

impl ResultRow {
    /// Disruption in the short form the table shows: `-` without a remediation, else NONE, MAINTENANCE (D18) or
    /// CLIENT.
    pub fn risk(&self) -> &'static str {
        match self.remediation.as_ref().map(|r| r.disruption.as_str()) {
            Some("NONE") => "NONE",
            Some("MAINTENANCE_WINDOW") => "MAINTENANCE",
            Some("CLIENT_IMPACT") => "CLIENT",
            _ => "-",
        }
    }

    /// 0 (most urgent) to 5 (unknown) for sorting by severity.
    pub fn severity_rank(&self) -> u8 {
        match self.finding.severity.to_ascii_lowercase().as_str() {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            "informational" => 4,
            _ => 5,
        }
    }

    /// Severity label for the four-column table cell (`Med`, not a truncated `Medi`).
    pub fn severity_short(&self) -> String {
        short_severity(&self.finding.severity)
    }
}

fn short_severity(severity: &str) -> String {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => "Crit".into(),
        "high" => "High".into(),
        "medium" => "Med".into(),
        "low" => "Low".into(),
        "informational" => "Info".into(),
        _ => severity.chars().take(4).collect(),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Validation {
    pub syntax: String,
    pub details: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub status: String,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub summary: Summary,
    #[serde(default)]
    pub results: Vec<ResultRow>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub validation: Validation,
    #[serde(default)]
    pub caveats: Vec<String>,
}

impl Report {
    pub fn check_schema(&self) -> Result<(), String> {
        if self.schema_version == SUPPORTED_SCHEMA {
            Ok(())
        } else {
            Err(format!(
                "unsupported report schema_version {:?} (this viewer understands {SUPPORTED_SCHEMA})",
                crate::sanitize::line(&self.schema_version)
            ))
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PlanCheck {
    pub address: String,
    pub actions: Vec<String>,
    pub expected: Vec<String>,
    pub verdict: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Verdict {
    pub status: String,
    pub reason_code: String,
    pub message: String,
    pub checks: Vec<PlanCheck>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ConfirmItem {
    pub check_id: String,
    pub resource_name: String,
    pub verdict: String,
    pub note: String,
}

/// What `nimbus confirm` prints: a comparison of two files, never a cloud verification.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Confirm {
    pub status: String,
    pub reason_code: String,
    pub message: String,
    pub items: Vec<ConfirmItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuleInfo {
    pub rule_id: String,
    pub title: String,
    pub check_ids: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn golden(name: &str) -> Report {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/expected")
            .join(name)
            .join("report.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn parses_real_v04_golden() {
        let r = golden("real_v04");
        assert!(r.check_schema().is_ok());
        assert_eq!(r.results.len(), 10);
        assert_eq!(r.summary.proposed, 10);
        assert_eq!(r.results[0].rule_id, "EBS-SNAP");
    }

    #[test]
    fn parses_real_v03_golden_with_refusal_and_migrations() {
        let r = golden("real_v03");
        assert_eq!(r.summary.migration, 3);
        assert!(r.results.iter().any(|x| x.status == "REFUSED"));
    }

    #[test]
    fn severity_labels_are_short_words_not_truncations() {
        for (severity, label) in [
            ("Critical", "Crit"),
            ("HIGH", "High"),
            ("Medium", "Med"),
            ("low", "Low"),
            ("Informational", "Info"),
            ("Weird", "Weir"),
            ("", ""),
        ] {
            assert_eq!(short_severity(severity), label, "{severity}");
        }
    }

    #[test]
    fn rejects_other_schema_versions() {
        let r: Report =
            serde_json::from_str(r#"{"schema_version":"9.9.9","status":"PROPOSED"}"#).unwrap();
        assert!(r.check_schema().is_err());
    }

    #[test]
    fn unknown_fields_and_missing_optionals_are_tolerated() {
        let r: Report =
            serde_json::from_str(r#"{"schema_version":"1.0.0","status":"NO_CHANGE","extra":1}"#)
                .unwrap();
        assert!(r.results.is_empty());
    }
}
