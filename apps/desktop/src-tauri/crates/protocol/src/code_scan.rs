//! Code Scan report and cancellation types shared by the module and host.

use crate::engine_abi::Refusal;
use crate::skipped_scopes::CodeScanSkippedScopes;
use crate::vocab::{IssueConfidence, Severity};
use serde::{Deserialize, Serialize};

mod abi;
pub use self::abi::audit_issue_at;

/// Internal finding. The CLI resolves its display category from the rule metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeIssue {
    pub id: String,
    /// Canonical check ID shared by findings from the same rule.
    #[serde(default)]
    pub check_id: String,
    /// The category recorded by the detector.
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub relative_path: String,
    pub absolute_path: String,
    pub line: Option<u32>,
    pub evidence: Option<String>,
    pub why_now: Option<String>,
    pub likely_fix: Option<String>,
    #[serde(default)]
    pub confidence: IssueConfidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_reason: Option<String>,
    pub verify_hint: Option<String>,
}

/// Internal report carrying findings before the CLI formats them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeScanReport {
    pub checked_at: String,
    pub framework: Option<String>,
    pub issue_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub issues: Vec<CodeIssue>,
    #[serde(default)]
    pub skipped_scopes: CodeScanSkippedScopes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<CodeScanCoverageEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeScanCoverageEntry {
    pub relative_path: String,
    pub reason: Refusal,
}

/// Error surfaced by `run_code_scan_internal` and its callers.
#[derive(Debug)]
pub enum CodeScanError {
    /// The text is matched by `scan-error.ts`.
    Cancelled,
    /// Engine or infrastructure failure, sanitized before wrapping.
    Failed(String),
    /// A worker could not return all findings for this file.
    FileAnalysisTooLarge(CodeScanCoverageEntry),
}

impl std::fmt::Display for CodeScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Code scan cancelled."),
            Self::Failed(message) => f.write_str(message),
            Self::FileAnalysisTooLarge(entry) => write!(
                f,
                "Code Scan stopped with incomplete coverage for {:?}. The file analysis answer exceeds the module answer limit.",
                entry.relative_path
            ),
        }
    }
}

impl std::error::Error for CodeScanError {}

/// Lift plain engine messages into the general failure arm.
impl From<String> for CodeScanError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

#[derive(Debug, Clone)]
pub struct CodeScanAuditProgress {
    pub check_id: &'static str,
    pub status: &'static str,
    pub results_count: usize,
    pub checks_done: usize,
    pub checks_total: usize,
}

impl From<CodeScanError> for crate::engine_abi::AuditFailure {
    fn from(error: CodeScanError) -> Self {
        match error {
            CodeScanError::Cancelled => Self::Cancelled,
            CodeScanError::Failed(message) => Self::AnalysisFailed(message),
            error @ CodeScanError::FileAnalysisTooLarge(_) => {
                Self::AnalysisFailed(error.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_issue() -> CodeIssue {
        CodeIssue {
            id: "fixture".into(),
            check_id: "fixture".into(),
            category: "Security".into(),
            severity: Severity::High,
            title: "Fixture finding".into(),
            description: "Fixture description".into(),
            relative_path: "app.rs".into(),
            absolute_path: "/project/app.rs".into(),
            line: Some(7),
            evidence: None,
            why_now: None,
            likely_fix: None,
            confidence: IssueConfidence::High,
            confidence_reason: None,
            verify_hint: None,
        }
    }

    #[test]
    fn code_issue_wire_output_omits_source_excerpts() {
        let public_issue = serde_json::json!({
            "id": "fixture",
            "checkId": "fixture",
            "category": "Security",
            "severity": "high",
            "title": "Fixture finding",
            "description": "Fixture description",
            "relativePath": "app.rs",
            "absolutePath": "/project/app.rs",
            "line": 7,
            "evidence": null,
            "whyNow": null,
            "likelyFix": null,
            "confidence": "high",
            "verifyHint": null
        });

        assert_eq!(serde_json::to_value(fixture_issue()).unwrap(), public_issue);
    }

    #[test]
    fn code_scan_report_wire_output_omits_source_excerpts() {
        let issue = fixture_issue();
        let issue_json = serde_json::to_value(&issue).unwrap();
        let report = CodeScanReport {
            checked_at: "2026-01-01T00:00:00Z".into(),
            framework: None,
            issue_count: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            issues: vec![issue],
            skipped_scopes: Default::default(),
            coverage: vec![CodeScanCoverageEntry {
                relative_path: "large.rs".into(),
                reason: Refusal::TooLarge,
            }],
        };

        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::json!({
                "checkedAt": "2026-01-01T00:00:00Z",
                "framework": null,
                "issueCount": 1,
                "criticalCount": 0,
                "highCount": 1,
                "mediumCount": 0,
                "lowCount": 0,
                "issues": [issue_json],
                "skippedScopes": {
                    "nestedRepositories": 0,
                    "gitignoredDirectories": 0,
                    "sampleNames": []
                },
                "coverage": [{"relativePath": "large.rs", "reason": "too_large"}]
            })
        );
    }

    #[test]
    fn cancelled_display_matches_frontend_contract() {
        let rendered = CodeScanError::Cancelled.to_string();
        assert_eq!(
            rendered, "Code scan cancelled.",
            "wire text must stay byte-identical to the legacy literal"
        );
        assert!(
            rendered.to_lowercase().contains("cancelled"),
            "scan-error.ts keys on this substring: {rendered}"
        );
    }

    #[test]
    fn failed_display_is_message_passthrough() {
        let rendered = CodeScanError::Failed("Code scan task failed: boom".to_string()).to_string();
        assert_eq!(rendered, "Code scan task failed: boom");
    }
}
