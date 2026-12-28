use super::*;
use crate::core::scan_types::{CategoryIssues, CheckResult, CheckStatus};

fn issue(check_id: &str, severity: Severity, status: CheckStatus) -> CheckResult {
    CheckResult {
        covered: false,
        check_id: check_id.to_string(),
        category: Some(Category::Security),
        title: format!("Title for {}", check_id),
        description: String::new(),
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

fn scan(issues: Vec<CheckResult>) -> ScanResult {
    ScanResult {
        url: "https://example.com".to_string(),
        mode: "live".to_string(),
        scan_type: ScanType::Health,
        categories: vec![],
        issues,
        detected_stack: None,
        duration_ms: 100,
        timestamp: "2026-01-05T10:00:00Z".to_string(),
    }
}

fn args() -> ScanArgs {
    ScanArgs {
        url: None,
        fail_on: None,
        json: false,
        timeout: None,
        categories: None,
        diff: false,
        env_name: None,
        latest: false,
        connect_origin: None,
    }
}

#[test]
fn only_actionable_results_count_in_cli_output() {
    // A covered summary or passing check can enter the scan diff and issue ranking.
    let previous = scan(vec![]);
    let detail = "security.env_leak";
    let current = scan(vec![
        CheckResult {
            covered: true,
            ..issue("summary", Severity::Critical, CheckStatus::Fail)
        },
        issue(detail, Severity::Critical, CheckStatus::Fail),
        issue(
            "security.source_maps",
            Severity::Critical,
            CheckStatus::Pass,
        ),
    ]);
    let diff = hosted::report::local_diff(&current, &previous);
    assert_eq!(diff.introduced.len(), 1);
    assert_eq!(diff.introduced[0].check_id, detail);
    assert_eq!(introduced_critical_count(&previous, &current), 1);
    let ranked = crate::cli::impact::rank_issues(&current.issues, None);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].issue.check_id, detail);
}

#[test]
fn human_output_lists_open_issues_at_all_four_severities() {
    let issues = [
        Severity::Low,
        Severity::Critical,
        Severity::Medium,
        Severity::High,
    ]
    .map(|severity| issue(severity.as_str(), severity, CheckStatus::Fail));
    let mut current = scan(issues.to_vec());
    current.categories = CategoryIssues::from_results(&current.issues);

    let counts = "1 critical, 1 high, 1 medium, 1 low";
    assert!(diff_header(&scan(vec![]), &current)
        .lines()
        .any(|line| line == format!("Open issues: {counts}")));
    assert!(category_table(&current).lines().any(|line| {
        line.strip_prefix("Security")
            .is_some_and(|row| row.trim_start() == counts)
    }));
}

#[test]
fn printed_paths_and_addresses_leave_out_escapes_and_queries() {
    // Bug: A folder name's escape sequences reached the terminal, and a redirect's token reached
    // the CI log.
    let snippet = claude_snippet(std::path::Path::new("a\u{1b}[2Jb/.sitecmd"));
    assert!(!snippet.contains('\u{1b}'), "{snippet:?}");
    let mut page = scan(vec![]);
    page.url = "http://localhost:3000/a?token=synthetic#b".into();
    assert!(diff_header(&page, &page).starts_with("SiteCMD diff - http://localhost:3000/a\n"));
}

#[test]
fn the_category_table_prints_labels_in_order() {
    // The terminal prints a Rust variant name as a category.
    let mut result = scan(vec![]);
    let issues =
        [Category::Seo, Category::Email, Category::DomainHttps].map(|category| CheckResult {
            category: Some(category),
            ..issue(category.key(), Severity::High, CheckStatus::Fail)
        });
    result.categories = CategoryIssues::from_results(&issues);
    let table = category_table(&result);
    assert!(
        table.find("Domain and HTTPS").expect("domain label")
            < table.find("Email").expect("email label")
    );
    assert!(table.find("Email").expect("email label") < table.find("SEO").expect("SEO label"));
    assert!(!table.contains("DomainHttps"));
    assert!(table.contains("SEO"));
    assert!(!table.contains("Seo"));
    assert!(table.contains("1 high"));
}

#[tokio::test]
async fn filtered_diff_is_refused_before_resolving_a_target_or_reading_a_baseline() {
    // A filtered diff compares a partial scan with a complete baseline.
    let args = ScanArgs {
        categories: Some(vec![Category::Email]),
        diff: true,
        ..args()
    };
    let Err(ScanFailure::Local(error)) = run(args).await else {
        panic!("a filtered diff must be refused locally");
    };
    assert_eq!(
        error,
        "--diff cannot be combined with --categories. Run an unfiltered scan --diff to compare the same scope."
    );
}

#[test]
fn diff_gate_counts_only_new_failing_criticals() {
    let old = scan(vec![
        issue("already.failing", Severity::Critical, CheckStatus::Fail),
        issue("was.passing", Severity::Critical, CheckStatus::Pass),
    ]);
    let new = scan(vec![
        issue("already.failing", Severity::Critical, CheckStatus::Fail),
        issue("was.passing", Severity::Critical, CheckStatus::Fail),
        issue("new.but.high", Severity::High, CheckStatus::Fail),
    ]);
    // "was.passing" flipped to failing: one new critical. The pre-existing
    // critical and the new high do not count.
    assert_eq!(introduced_critical_count(&old, &new), 1);
}

#[test]
fn diff_exit_code_fails_on_a_new_critical_without_a_severity_gate() {
    let args = ScanArgs {
        diff: true,
        ..args()
    };
    let old = scan(vec![]);
    let new = scan(vec![issue(
        "fresh.critical",
        Severity::Critical,
        CheckStatus::Fail,
    )]);
    assert_eq!(diff_exit_code(&old, &new, &args), 1);
    assert_eq!(diff_exit_code(&old, &old, &args), 0);
}

#[test]
fn diff_gate_is_zero_when_nothing_new_fails() {
    let old = scan(vec![issue("a", Severity::Critical, CheckStatus::Fail)]);
    let new = scan(vec![issue("a", Severity::Critical, CheckStatus::Warn)]);
    assert_eq!(introduced_critical_count(&old, &new), 0);
}

#[test]
fn json_mode_skips_the_file_export_entirely() {
    let dir = tempfile::tempdir().expect("tempdir");
    let result = scan(vec![]);
    let exported = export_scan_files(
        &result,
        &url::Url::parse(&result.url).unwrap(),
        true,
        None,
        Some(dir.path().to_path_buf()),
    );
    assert!(exported.is_none(), "--json must not export");
    assert!(
        !dir.path().join("last-scan.json").exists(),
        "--json must leave .sitecmd/ untouched"
    );
}

#[test]
fn non_json_mode_writes_the_sitecmd_artifacts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let result = scan(vec![]);
    let exported = export_scan_files(
        &result,
        &url::Url::parse(&result.url).unwrap(),
        false,
        None,
        Some(dir.path().to_path_buf()),
    );
    assert!(exported.is_some(), "normal mode exports");
    for artifact in ["last-scan.json", "issues.md", "issues.json", "rules.md"] {
        assert!(
            dir.path().join(artifact).exists(),
            "{artifact} should be written"
        );
    }
}

#[test]
fn fail_on_exits_one_for_a_failing_issue_at_or_above_the_severity() {
    let mut args = ScanArgs {
        fail_on: Some(Severity::High),
        ..args()
    };
    let failing_high = scan(vec![issue("a", Severity::High, CheckStatus::Fail)]);
    assert_eq!(check_severity_gate(&failing_high, &args), 1);
    let passing_high = scan(vec![issue("a", Severity::High, CheckStatus::Pass)]);
    assert_eq!(check_severity_gate(&passing_high, &args), 0);
    let failing_low = scan(vec![issue("b", Severity::Low, CheckStatus::Fail)]);
    assert_eq!(check_severity_gate(&failing_low, &args), 0);
    args.fail_on = None;
    assert_eq!(check_severity_gate(&failing_high, &args), 0);
}

#[test]
fn filtered_scan_preserves_the_complete_baseline() {
    // A filtered scan overwrites the full baseline consumed by diff and check.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("last-scan.json");
    let baseline = serde_json::to_string(&scan(vec![issue(
        "security.headers.csp",
        Severity::High,
        CheckStatus::Fail,
    )]))
    .unwrap();
    std::fs::write(&path, &baseline).unwrap();
    export_scan_files(
        &scan(vec![]),
        &url::Url::parse("http://localhost").unwrap(),
        false,
        Some(&[Category::Email]),
        Some(dir.path().into()),
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), baseline);
}

#[test]
fn diff_cache_with_retired_categories_explains_how_to_refresh() {
    // Diff refuses an old category without telling the user how to refresh the cache.
    let dir = tempfile::tempdir().expect("tempdir");
    crate::cli::saved_scan::write(dir.path(), &serde_json::json!({
        "url": "https://example.com", "mode": "live", "scanType": "health",
        "categories": [{"category": "compliance", "issuesTotal": 1,
            "issuesCritical": 0, "issuesHigh": 1, "issuesMedium": 0, "issuesLow": 0, "issuesPassed": 0}],
        "issues": [], "durationMs": 1, "timestamp": "2026-11-14T00:00:00Z"
    }).to_string()).unwrap();
    let url = url::Url::parse("http://127.0.0.1/").unwrap();
    let error = load_diff_baseline(dir.path(), &url).unwrap_err();
    assert!(error.contains("unknown variant"));
    assert!(error.contains("last-scan.json"));
    assert!(error.contains("Run `sitecmd scan` to refresh the cache."));
}

#[test]
fn scan_diff_baseline_refuses_oversized_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::File::create(dir.path().join("last-scan.json"))
        .unwrap()
        .set_len(crate::constants::MAX_CLI_SCAN_BYTES + 1)
        .unwrap();

    let url = url::Url::parse("http://127.0.0.1/").unwrap();
    let error = load_diff_baseline(dir.path(), &url).unwrap_err();
    assert!(error.contains("too large"), "{error}");
}

#[test]
fn local_titles_and_stack_summaries_cannot_write_terminal_controls() {
    let text = "before\u{1b}after";
    assert_eq!(
        issue_line(&Severity::High, "fixture", text),
        "  HIGH fixture - beforeafter"
    );
    assert_eq!(stack_line(text), "Stack: beforeafter");

    // Bug: The parse error of a crafted cache repeats its escape sequences.
    let dir = tempfile::tempdir().unwrap();
    let cache = r#"{"mode":"live","scanType":"\u001b[2J\u202e"}"#;
    crate::cli::saved_scan::write(dir.path(), cache).unwrap();
    let url = url::Url::parse("http://127.0.0.1/").unwrap();
    let error = load_diff_baseline(dir.path(), &url).unwrap_err();
    assert!(error.contains("unknown variant"), "{error}");
    assert!(!error.contains(['\u{1b}', '\u{202e}']), "{error:?}");
}
