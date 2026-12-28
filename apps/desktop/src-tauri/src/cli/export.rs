//! Export `ScanResult` data into `.sitecmd/` JSON, issue guidance, and preventive rules.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::core::scan_types::ScanResult;

mod artifacts;
mod fix_prompts;
mod issues_json;
mod issues_markdown;
mod labels;
mod rules_markdown;

use artifacts::build_last_scan_json;
pub(super) use artifacts::{write_file, write_report_file};
use fix_prompts::enrich_with_fix_prompts;
use issues_json::build_issues_json;
use issues_markdown::build_issues_md;
pub use labels::verify_hint;
use rules_markdown::build_rules_md;
pub(super) use rules_markdown::render_rules_md;

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct CachedScan<T> {
    #[serde(rename = "requestedUrlDigest", skip_serializing_if = "Option::is_none")]
    requested_url_digest: Option<String>,
    #[serde(flatten)]
    pub(super) scan: T,
}

impl<T> CachedScan<T> {
    pub(super) fn matches_url(&self, url: &url::Url) -> bool {
        self.requested_url_digest
            .as_ref()
            .is_some_and(|digest| *digest == url_digest(url))
    }

    pub(super) fn into_scan_for_url(self, url: &url::Url) -> Option<T> {
        self.matches_url(url).then_some(self.scan)
    }
}

fn url_digest(url: &url::Url) -> String {
    hex::encode(Sha256::digest(url.as_str()))
}

/// Write the complete scan artifact set under `.sitecmd/`.
pub(super) fn export_scan(
    sitecmd_dir: &Path,
    result: &ScanResult,
    requested_url: &url::Url,
) -> Result<(), String> {
    let sanitized = enrich_with_fix_prompts(result.clone())?;
    std::fs::create_dir_all(sitecmd_dir)
        .map_err(|e| format!("failed to create {}: {}", sitecmd_dir.display(), e))?;

    // The baseline comes first, so a checkout that blocks one of the others can't stop it.
    super::saved_scan::write(
        sitecmd_dir,
        &build_last_scan_json(&sanitized, Some(requested_url))?,
    )?;
    write_file(sitecmd_dir, "issues.md", &build_issues_md(&sanitized))?;
    write_file(sitecmd_dir, "issues.json", &build_issues_json(&sanitized)?)?;
    write_file(sitecmd_dir, "rules.md", &build_rules_md(&sanitized))
}

/// Save a scan that the command can go on without.
pub(super) fn save_or_warn(sitecmd_dir: &Path, scan: &ScanResult, requested_url: &url::Url) {
    if let Err(error) = export_native_scan(sitecmd_dir, scan, requested_url) {
        eprintln!(
            "Warning: failed to export scan results: {}",
            crate::terminal_text::clean(&error)
        );
    }
}

/// Save a check's scan, unless the folder holds a hosted report.
pub(super) fn export_native_scan(
    sitecmd_dir: &Path,
    scan: &ScanResult,
    requested_url: &url::Url,
) -> Result<(), String> {
    if super::hosted::report::read_artifact(sitecmd_dir).is_ok() {
        return Ok(());
    }
    export_scan(sitecmd_dir, scan, requested_url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scan_types::ScanResult;
    use crate::core::scan_types::{Category, CategoryIssues, CheckResult, CheckStatus, Severity};

    #[test]
    fn scan_result_preserves_stored_and_exported_json() {
        // Bug: Renaming scan fields breaks saved scans and their issues.json exports.
        let stored = serde_json::json!({
            "url": "https://example.com/",
            "mode": "live",
            "scanType": "security",
            "categories": [{
                "category": "security",
                "issuesTotal": 0,
                "issuesCritical": 0,
                "issuesHigh": 0,
                "issuesMedium": 0,
                "issuesLow": 0,
                "issuesPassed": 1
            }],
            "issues": [],
            "detectedStack": null,
            "durationMs": 17,
            "timestamp": "2026-11-21T12:00:00Z"
        });
        let result: ScanResult = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &build_last_scan_json(&result, None).unwrap()
            )
            .unwrap(),
            stored,
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&build_issues_json(&result).unwrap())
                .unwrap(),
            serde_json::json!({
                "url": "https://example.com/",
                "scan_type": "security",
                "detected_stack": {},
                "scanned_at": "2026-11-21T12:00:00Z",
                "issues": [],
                "categories": [{"key": "security", "name": "Security", "issues": 0}],
            }),
        );
    }

    fn make_check_result(
        check_id: &str,
        title: &str,
        category: Category,
        severity: Severity,
        status: CheckStatus,
    ) -> CheckResult {
        CheckResult {
            covered: false,
            check_id: check_id.to_string(),
            category: Some(category),
            title: title.to_string(),
            description: format!("Description for {}", check_id),
            status,
            severity,
            fix_prompt: None,
            manual_fix: None,
            raw_data: None,
            confidence: crate::core::scan_types::IssueConfidence::High,
            confidence_reason: None,
            skip_reason: None,
            why_it_matters: None,
        }
    }

    fn make_scan_result(issues: Vec<CheckResult>) -> ScanResult {
        ScanResult {
            url: "https://example.com".to_string(),
            mode: "live".to_string(),
            scan_type: crate::core::scan_types::ScanType::Health,
            categories: CategoryIssues::from_results(&issues),
            issues,
            detected_stack: Some(serde_json::json!({
                "summary": "Next.js / Vercel",
                "framework": "Next.js",
            })),
            duration_ms: 1200,
            timestamp: "2024-01-15T10:30:00Z".to_string(),
        }
    }

    #[test]
    fn issues_json_names_categories_by_key_and_label() {
        // issues.json names a category by an old word.
        let spf = make_check_result(
            "security.dns.spf",
            "SPF",
            Category::Email,
            Severity::High,
            CheckStatus::Fail,
        );
        let https = make_check_result(
            "domain_https.certificate",
            "Certificate",
            Category::DomainHttps,
            Severity::Medium,
            CheckStatus::Pass,
        );
        let result = make_scan_result(vec![spf, https]);
        let json: serde_json::Value =
            serde_json::from_str(&build_issues_json(&result).expect("issues JSON"))
                .expect("valid JSON");
        assert_eq!(json["issues"][0]["category"], "email");
        assert_eq!(json["categories"][0]["key"], "domain_https");
        assert_eq!(json["categories"][0]["name"], "Domain and HTTPS");
        assert_eq!(json["categories"][1]["key"], "email");
        assert_eq!(json["categories"][1]["name"], "Email");
    }

    #[test]
    fn issues_md_header_contains_url_stack_and_time() {
        let result = make_scan_result(vec![]);
        let md = build_issues_md(&result);

        assert!(md.contains("https://example.com"), "should contain URL");
        assert!(!md.contains("Score:"));
        assert!(
            md.contains("Next.js / Vercel"),
            "should contain stack summary"
        );
        assert!(md.contains("2024-01-15"), "should contain timestamp");
    }

    #[test]
    fn issues_md_empty_when_no_failures() {
        let result = make_scan_result(vec![make_check_result(
            "security.headers.csp",
            "CSP Header",
            Category::Security,
            Severity::Critical,
            CheckStatus::Pass,
        )]);
        let md = build_issues_md(&result);

        assert!(md.contains("No issues found"), "should say no issues");
        assert!(!md.contains("### 1."), "should not have issue entries");
    }

    #[test]
    fn issues_json_is_valid_json() {
        let issues = vec![make_check_result(
            "security.headers.csp",
            "CSP Header Missing",
            Category::Security,
            Severity::Critical,
            CheckStatus::Fail,
        )];
        let result = make_scan_result(issues);
        let json_str = build_issues_json(&result).expect("should produce valid JSON string");

        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("should parse as JSON");

        assert!(parsed.get("score").is_none());
        assert!(parsed.get("recoverable_points").is_none());
        assert!(parsed["categories"][0].get("score").is_none());
        assert!(parsed["issues"][0].get("points").is_none());
        assert_eq!(parsed["url"], "https://example.com");
        assert!(!parsed["issues"].as_array().unwrap().is_empty());
    }

    #[test]
    fn rules_md_contains_security_rules() {
        let issues = vec![make_check_result(
            "security.headers.csp",
            "CSP Header Missing",
            Category::Security,
            Severity::Critical,
            CheckStatus::Fail,
        )];
        let result = make_scan_result(issues);
        let md = build_rules_md(&result);

        assert!(md.contains("## Security"), "should have Security section");
        assert!(
            md.contains("Content-Security-Policy"),
            "should contain CSP rule"
        );
    }

    #[test]
    fn rules_md_preserves_context_instead_of_turning_findings_into_absolutes() {
        let issues = vec![
            make_check_result(
                "security.headers.csp",
                "CSP Header Missing",
                Category::Security,
                Severity::High,
                CheckStatus::Fail,
            ),
            make_check_result(
                "security.headers.hsts",
                "HSTS Header Missing",
                Category::DomainHttps,
                Severity::High,
                CheckStatus::Fail,
            ),
            make_check_result(
                "security.headers.x_frame_options",
                "Clickjacking protection missing",
                Category::Security,
                Severity::Medium,
                CheckStatus::Fail,
            ),
            make_check_result(
                "seo.title",
                "Page title needs review",
                Category::Seo,
                Severity::Low,
                CheckStatus::Warn,
            ),
            make_check_result(
                "seo.meta_description",
                "Meta description needs review",
                Category::Seo,
                Severity::Low,
                CheckStatus::Warn,
            ),
            make_check_result(
                "accessibility.image_alt",
                "Image alternative text needs review",
                Category::Accessibility,
                Severity::Medium,
                CheckStatus::Fail,
            ),
        ];

        let md = build_rules_md(&make_scan_result(issues));

        assert!(
            !md.contains("Always include"),
            "rules must stay contextual: {md}"
        );
        assert!(
            !md.contains("50-60"),
            "title length is not a fixed rule: {md}"
        );
        assert!(
            !md.contains("120-160"),
            "snippet length is not a fixed rule: {md}"
        );
        assert!(
            md.contains("report-only") && md.contains("tailor"),
            "CSP rollout context missing: {md}"
        );
        assert!(
            md.contains("subdomain") && md.contains("rollout"),
            "HSTS rollout context missing: {md}"
        );
        assert!(
            md.contains("embedding requirements"),
            "framing policy must reflect product needs: {md}"
        );
        assert!(
            md.contains("rendered width"),
            "title guidance should reflect display behavior: {md}"
        );
        assert!(
            md.contains("rewrite"),
            "snippet guidance must disclose search-engine rewriting: {md}"
        );
        assert!(
            md.contains("empty alt"),
            "decorative-image behavior must be preserved: {md}"
        );
    }

    #[test]
    fn generic_rules_do_not_convert_a_missing_title_into_an_universal_requirement() {
        let issue = make_check_result(
            "config.print_stylesheet",
            "Missing optional integration marker",
            Category::Polish,
            Severity::Low,
            CheckStatus::Warn,
        );

        let md = build_rules_md(&make_scan_result(vec![issue]));

        assert!(md.contains("Review finding: Missing optional integration marker"));
        assert!(!md.contains("Always include optional integration marker"));
    }

    #[test]
    fn verify_hint_for_security_header() {
        let hint = verify_hint("security.headers.csp", "https://example.com");
        assert!(
            hint.starts_with("curl -sI"),
            "should be a curl command, got: {}",
            hint
        );
        assert!(hint.contains("https://example.com"), "should contain URL");
    }

    #[test]
    fn a_verify_hint_carries_no_shell_text_from_the_site() {
        // Bug: A cookie named `headers.x|sh` put `|sh` into the command that issues.md suggests.
        let url = "https://example.com/a'$(sh)?b&c";
        for id in [
            "security.cookies.headers.x|curl$IFS'1'|sh",
            "security.cookies.https|sh",
            "security.headers.x|sh",
        ] {
            assert_eq!(verify_hint(id, url), "sitecmd scan --diff", "{id}");
        }
        assert_eq!(
            verify_hint("security.headers.csp", url),
            "curl -sI 'https://example.com/a%27$(sh)?b&c' | grep -i content-security-policy"
        );
        assert_eq!(
            verify_hint("security.https", url),
            "curl -sI 'http://example.com/a%27$(sh)?b&c' | head -1"
        );
    }

    #[test]
    fn verify_hint_fallback() {
        let hint = verify_hint("seo.meta_description", "https://example.com");
        assert_eq!(hint, "sitecmd scan --diff");
    }

    #[test]
    fn every_tier_exports_complete_fix_guidance() {
        let mut issue = make_check_result(
            "security.headers.csp",
            "CSP Header Missing",
            Category::Security,
            Severity::Critical,
            CheckStatus::Fail,
        );
        issue.fix_prompt = Some("Add a CSP header.".into());
        issue.manual_fix = Some("Set Content-Security-Policy in the server config.".into());

        let dir = tempfile::tempdir().expect("temp dir");
        export_scan(
            dir.path(),
            &make_scan_result(vec![issue]),
            &url::Url::parse("https://example.com").unwrap(),
        )
        .expect("free export should succeed");
        let md = std::fs::read_to_string(dir.path().join("issues.md")).expect("issues.md");

        assert!(md.contains("Set Content-Security-Policy in the server config."));
    }

    #[test]
    fn export_scan_writes_complete_last_scan_json() {
        let mut issue = make_check_result(
            "security.headers.csp",
            "CSP Header Missing",
            Category::Security,
            Severity::Critical,
            CheckStatus::Fail,
        );
        issue.fix_prompt = Some("Add a CSP header.".into());
        issue.manual_fix = Some("Set Content-Security-Policy in the server config.".into());
        issue.raw_data = Some(serde_json::json!({ "header": null }));

        let dir = tempfile::tempdir().expect("temp dir");
        export_scan(
            dir.path(),
            &make_scan_result(vec![issue]),
            &url::Url::parse("https://example.com").unwrap(),
        )
        .expect("free export should succeed");

        let stored = std::fs::read_to_string(dir.path().join("last-scan.json"))
            .expect("last-scan.json should exist");
        let parsed: serde_json::Value =
            serde_json::from_str(&stored).expect("last-scan.json should parse");

        assert_eq!(parsed["issues"][0]["fixPrompt"], "Add a CSP header.");
        assert_eq!(
            parsed["issues"][0]["manualFix"],
            "Set Content-Security-Policy in the server config."
        );
        assert!(!parsed["issues"][0]["rawData"].is_null());
    }

    #[test]
    fn standin_export_scan_writes_a_module_prompt_for_a_finding_without_one() {
        // Export can drop module guidance when the original finding has no prompt.
        let issue = make_check_result(
            "standin.rule",
            "Sample finding",
            Category::Reliability,
            Severity::Critical,
            CheckStatus::Fail,
        );

        let result = make_scan_result(vec![issue]);
        let expected =
            crate::core::fixes::one_fix_text(sitecmd_protocol::engine_abi::FixTextTarget::Web {
                issue: Box::new(result.issues[0].clone()),
                url: result.url.clone(),
                detected_stack: result.detected_stack.clone(),
            })
            .expect("module prompt");
        assert!(!expected.is_empty());
        let dir = tempfile::tempdir().expect("temp dir");
        export_scan(dir.path(), &result, &url::Url::parse(&result.url).unwrap())
            .expect("core export should succeed");

        let stored = std::fs::read_to_string(dir.path().join("last-scan.json"))
            .expect("last-scan.json should exist");
        let parsed: serde_json::Value =
            serde_json::from_str(&stored).expect("last-scan.json should parse");

        let stored_issue = &parsed["issues"][0];
        assert_eq!(stored_issue["fixPrompt"], expected);
        assert_eq!(stored_issue["title"], result.issues[0].title);
    }
}
