use super::session_host::{report::native_report, SessionReport};
use super::{published_issue, CodeIssue, ProjectListing};
use crate::core::project_listing::list_project;
use sitecmd_protocol::engine_abi::{AuditFailure, AuditIssue, AuditReport};
use sitecmd_protocol::vocab::{IssueConfidence, Severity};

fn populated_issue() -> CodeIssue {
    CodeIssue {
        id: "example-rule:src/lib.rs:23".into(),
        check_id: "code_scan.example-rule".into(),
        category: "security".into(),
        severity: Severity::High,
        title: "Finding title".into(),
        description: "Finding description".into(),
        relative_path: "src/lib.rs".into(),
        absolute_path: "/workspace/src/lib.rs".into(),
        line: Some(23),
        evidence: Some("Observed value".into()),
        why_now: Some("Finding impact".into()),
        likely_fix: Some("Suggested change".into()),
        confidence: IssueConfidence::Confirmed,
        confidence_reason: Some("Observed directly".into()),
        verify_hint: Some("Run the check again".into()),
    }
}

fn report_with_issue() -> (tempfile::TempDir, ProjectListing, SessionReport) {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "fn main() {}").unwrap();
    let listing = list_project(root.path()).unwrap();
    let mut issue = populated_issue();
    issue.id = "standin.rule:src/lib.rs:23".into();
    issue.check_id = "code_scan.standin.rule".into();
    let report = SessionReport {
        report: AuditReport {
            checked_at: "1970-01-01T00:00:00+00:00".into(),
            framework: None,
            issue_count: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            issues: vec![AuditIssue::try_from(issue).unwrap()],
            skipped_scopes: Default::default(),
            coverage: vec![],
        },
        left_out: Default::default(),
        files: vec![],
    };
    (root, listing, report)
}

#[test]
fn an_issue_with_an_unlisted_rule_is_refused() {
    // A module answer the host prints without checking.
    let (_root, listing, report) = report_with_issue();
    let mut info = sitecmd_engine_host::load().unwrap().info().clone();
    info.code_rules.clear();
    assert_eq!(
        native_report(report, &listing, 0, &info).unwrap_err(),
        AuditFailure::AnalysisFailed("The engine reported an unknown Code Scan rule.".into())
    );
}

#[test]
fn an_issue_whose_check_id_differs_from_its_rule_is_refused() {
    // A module answer the host prints without checking.
    let (_root, listing, mut report) = report_with_issue();
    let mut info = sitecmd_engine_host::load().unwrap().info().clone();
    let mut rule = info.code_rules[0].clone();
    rule.id = report.report.issues[0].rule_id.clone();
    rule.check_id = report.report.issues[0].check_id.clone();
    info.code_rules = vec![rule];
    report.report.issues[0].check_id = "code_scan.example-rule".into();
    assert_eq!(
        native_report(report, &listing, 0, &info).unwrap_err(),
        AuditFailure::AnalysisFailed("The engine reported an inconsistent Code Scan rule.".into())
    );
}

#[cfg(unix)]
#[test]
fn a_backslash_in_a_reported_path_is_not_a_folder() {
    // Bug: A finding and a coverage gap in `src\lib.rs` were reported for `src/lib.rs`.
    use sitecmd_protocol::engine_abi::{
        AuditFileKind, AuditFileOffer, AuditFileRefusal, DisplayPath, FileLocation, Refusal,
    };
    let (_root, listing, mut report) = report_with_issue();
    let name = "src\\lib.rs";
    report.files = vec![AuditFileOffer {
        id: 0,
        path: DisplayPath::parse(name).unwrap(),
        kind: AuditFileKind::Inventory {
            ignored: false,
            walk_index: 0,
        },
        size: 1,
    }];
    let issue = &mut report.report.issues[0];
    issue.path = FileLocation::Offer { id: 0 };
    report.report.coverage = vec![AuditFileRefusal {
        path: FileLocation::Offer { id: 0 },
        reason: Refusal::TooLarge,
    }];
    let mut info = sitecmd_engine_host::load().unwrap().info().clone();
    let mut rule = info.code_rules[0].clone();
    rule.id = issue.rule_id.clone();
    rule.check_id = issue.check_id.clone();
    info.code_rules = vec![rule];
    let native = native_report(report, &listing, 0, &info).unwrap();
    assert_eq!(native.issues[0].relative_path, name);
    assert_eq!(native.coverage[0].relative_path, name);
    let fingerprint = |path| super::fingerprints::fingerprint("rule", path, 0);
    assert_ne!(fingerprint(name), fingerprint("src/lib.rs"));
}

#[test]
fn published_issue_takes_category_and_rationale_from_engine_info() {
    // A module answer the host prints without checking.
    let issue = populated_issue();
    let mut info = sitecmd_engine_host::load().unwrap().info().clone();
    let rule = &mut info.code_rules[0];
    rule.id = "example-rule".into();
    rule.check_id = issue.check_id.clone();
    rule.category = sitecmd_protocol::vocab::Category::Email;
    rule.rationale = Some("Module rationale.".into());
    let published = published_issue(&issue, &info).unwrap();
    assert_eq!(published.category, "email");
    assert_eq!(published.description, "Module rationale.");
}

#[test]
fn standin_a_project_past_the_source_limit_has_a_coverage_gap() {
    // Bug: The engine module dropped every file past its limit, and the report said nothing. The
    // stand-in asks for each file but the config.
    use sitecmd_protocol::engine_abi::{Refusal, AUDIT_MAX_FILES};
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join(".sitecmd")).unwrap();
    std::fs::write(root.path().join(".sitecmd/config.json"), "{}").unwrap();
    for index in 0..AUDIT_MAX_FILES {
        std::fs::write(root.path().join(format!("{index}.ts")), "").unwrap();
    }
    let report = super::audit_project(root.path(), Default::default()).unwrap();
    let [gap] = report.coverage.as_slice() else {
        panic!("{:?}", report.coverage.len());
    };
    assert_eq!(gap.relative_path, ".sitecmd/config.json");
    assert_eq!(gap.reason, Refusal::BudgetSpent);
}

#[test]
fn every_source_file_that_the_module_leaves_out_is_in_the_report() {
    // Bug: One NUL byte, one long line, some padding or the word `min` in its name kept a source
    // file from every rule, and the report called the scan complete. Runs with the pinned module.
    use sitecmd_protocol::engine_abi::{Refusal, AUDIT_MAX_FILE_BYTES};
    const CODE: &str = "export const answer = 42;\n";
    let root = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| std::fs::write(root.path().join(name), text).unwrap();
    write("package.json", "{\"name\":\"fixture\"}".into());
    write(
        "big.js",
        CODE.repeat(AUDIT_MAX_FILE_BYTES as usize / CODE.len() + 1),
    );
    write("lib.min.js", CODE.into());
    write("nul.js", format!("{CODE}//\0\n"));
    write("padded.js", format!("{CODE}// {}\n", "x".repeat(2_000)));
    write("read.js", CODE.into());
    let report = super::audit_project(root.path(), Default::default()).unwrap();
    let mut gaps: Vec<_> = report
        .coverage
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry.reason))
        .collect();
    gaps.sort_unstable_by_key(|gap| gap.0);
    assert_eq!(
        gaps,
        [("big.js", Refusal::TooLarge), ("nul.js", Refusal::NotText)]
    );
    assert_eq!(report.skipped_scopes.library_files, ["padded.js"]);
    assert_eq!(
        report.skipped_scopes.sources_skipped_by_name,
        ["lib.min.js"]
    );
}

#[test]
fn a_rules_file_with_a_nul_byte_is_in_the_report() {
    // Bug: A rules file that a NUL byte makes unreadable could be missing from the report.
    // An unpinned build usually embeds the stand-in, which has no rule for it, so only a pinned
    // build asserts.
    const RULES: &str = "service cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n";
    if sitecmd_engine_host::unpinned() {
        return;
    }
    let audit = |rules: String| {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("package.json"), "{\"name\":\"fixture\"}").unwrap();
        std::fs::write(root.path().join("firestore.rules"), rules).unwrap();
        let report = super::audit_project(root.path(), Default::default()).unwrap();
        let found = report
            .issues
            .iter()
            .any(|issue| issue.relative_path == "firestore.rules");
        let gap = report
            .coverage
            .iter()
            .any(|entry| entry.relative_path == "firestore.rules");
        (found, gap)
    };
    assert_eq!(audit(RULES.into()), (true, false));
    let (found, gap) = audit(format!("{RULES}//\0\n"));
    assert!(found || gap, "the report names neither a finding nor a gap");
}
