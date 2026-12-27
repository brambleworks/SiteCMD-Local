use sitecmd_protocol::time::{CalendarDate, UtcTimestamp};

use crate::core::audit::{
    escape_terminal_text,
    fingerprints::{fingerprint, ordinals, PREFIX},
    CodeIssue, CodeScanReport,
};
use crate::core::git::has_other_spelling;
use crate::core::scan_types::Severity;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Component, Path};

const CONFIG_PATH: &str = ".sitecmd/config.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeScanConfig {
    #[serde(default)]
    pub suppressions: Vec<CodeScanSuppression>,
}

impl CodeScanConfig {
    pub fn is_empty(&self) -> bool {
        self.suppressions.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeScanSuppression {
    #[serde(rename = "match")]
    pub matcher: CodeScanSuppressionMatch,
    pub reason: String,
    #[serde(default = "default_count")]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeScanSuppressionMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// The worst severity that the entry accepts. Without it, the entry accepts the least severe
    /// findings that it matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuppressionState {
    Active,
    Stale,
    Expired,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuppressionStatus {
    #[serde(rename = "match")]
    pub matcher: CodeScanSuppressionMatch,
    pub reason: String,
    pub expires: Option<String>,
    pub state: SuppressionState,
    pub matched_findings: usize,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct IgnoredFinding {
    pub issue: CodeIssue,
    pub fingerprint: String,
    pub reason: String,
    pub expires: Option<String>,
    pub suppression_index: usize,
}

#[derive(Debug)]
pub struct SuppressedAudit {
    pub report: CodeScanReport,
    pub fingerprints: Vec<String>,
    /// Active findings that an expired suppression still matches.
    pub(super) expired_fingerprints: Vec<String>,
    pub(super) retained_indices: Vec<usize>,
    pub ignored_findings: Vec<IgnoredFinding>,
    pub suppressions: Vec<SuppressionStatus>,
}

impl SuppressedAudit {
    pub fn stale_suppression_count(&self) -> usize {
        self.suppressions
            .iter()
            .filter(|entry| entry.state != SuppressionState::Active)
            .count()
    }
}

struct PreparedSuppression {
    config: CodeScanSuppression,
    path_matcher: Option<Gitignore>,
    expired: bool,
    matched_findings: usize,
    groups: HashMap<(String, String), usize>,
}

pub fn apply_project_suppressions_at(
    project_root: &Path,
    report: CodeScanReport,
    now_ms: i64,
) -> Result<SuppressedAudit, String> {
    let now = UtcTimestamp::from_timestamp_millis(now_ms)
        .ok_or_else(|| "Code Scan timestamp is out of range".to_string())?;
    apply_project_suppressions(project_root, report, now.date())
}

pub fn apply_project_suppressions(
    project_root: &Path,
    mut report: CodeScanReport,
    today: CalendarDate,
) -> Result<SuppressedAudit, String> {
    let mut prepared = prepare_project_suppressions(project_root, today)?;

    let positions = ordinals(&report.issues);
    let mut fingerprints = Vec::new();
    let mut expired_fingerprints = Vec::new();
    let mut active_issues = Vec::with_capacity(report.issues.len());
    let mut retained_indices = Vec::with_capacity(report.issues.len());
    let mut ignored_findings = Vec::new();
    for (issue_index, (issue, ordinal)) in report.issues.drain(..).zip(positions).enumerate() {
        let fingerprint = fingerprint(&issue.check_id, &issue.relative_path, ordinal);
        let mut first_active_match = None;
        let mut expired_match = false;
        for (index, suppression) in prepared.iter_mut().enumerate() {
            if suppression_matches(suppression, project_root, &issue, &fingerprint) {
                let count = suppression
                    .groups
                    .entry((issue.check_id.clone(), issue.relative_path.clone()))
                    .or_default();
                *count += 1;
                if suppression.config.matcher.fingerprint.is_none()
                    && ordinal > suppression.config.count
                {
                    continue;
                }
                suppression.matched_findings += 1;
                expired_match |= suppression.expired;
                if !suppression.expired && first_active_match.is_none() {
                    first_active_match = Some(index);
                }
            }
        }

        if let Some(index) = first_active_match {
            let suppression = &prepared[index].config;
            ignored_findings.push(IgnoredFinding {
                issue,
                fingerprint,
                reason: suppression.reason.clone(),
                expires: suppression.expires.clone(),
                suppression_index: index,
            });
        } else {
            if expired_match {
                expired_fingerprints.push(fingerprint.clone());
            }
            fingerprints.push(fingerprint);
            active_issues.push(issue);
            retained_indices.push(issue_index);
        }
    }

    report.issues = active_issues;
    recount_report(&mut report);
    let suppressions = prepared
        .into_iter()
        .map(|entry| SuppressionStatus {
            matcher: entry.config.matcher,
            reason: entry.config.reason,
            count: entry.config.count,
            expires: entry.config.expires,
            state: if entry.expired {
                SuppressionState::Expired
            } else if entry.matched_findings == 0
                || entry
                    .groups
                    .values()
                    .any(|&count| count < entry.config.count)
            {
                SuppressionState::Stale
            } else {
                SuppressionState::Active
            },
            matched_findings: entry.matched_findings,
        })
        .collect();

    Ok(SuppressedAudit {
        report,
        fingerprints,
        expired_fingerprints,
        retained_indices,
        ignored_findings,
        suppressions,
    })
}

fn prepare_project_suppressions(
    project_root: &Path,
    today: CalendarDate,
) -> Result<Vec<PreparedSuppression>, String> {
    let Some(config) = crate::cli::read_optional_config(&project_root.join(".sitecmd"))? else {
        return Ok(Vec::new());
    };
    if !config.code_scan.suppressions.is_empty() {
        check_config_spelling(project_root)?;
    }
    config
        .code_scan
        .suppressions
        .into_iter()
        .enumerate()
        .map(|(index, suppression)| prepare_suppression(project_root, index, suppression, today))
        .collect()
}

fn check_config_spelling(project_root: &Path) -> Result<(), String> {
    match has_other_spelling(project_root, CONFIG_PATH) {
        Some(false) => Ok(()),
        Some(true) => Err(format!(
            "Git holds another spelling of {CONFIG_PATH} or its folders, or a submodule in place of one, so its suppressions can't be trusted. Remove that path from Git."
        )),
        // Without Git, only a disk that ignores letter case can open another spelling.
        None if project_root.join(CONFIG_PATH.to_uppercase()).exists() => Err(format!(
            "Git couldn't list this repository's files, so the suppressions in {CONFIG_PATH} can't be checked. Make sure that `git ls-files` works here."
        )),
        None => Ok(()),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn issue_fingerprint(issue: &CodeIssue) -> String {
    fingerprint(&issue.check_id, &issue.relative_path, 1)
}

fn default_count() -> usize {
    1
}

fn prepare_suppression(
    project_root: &Path,
    index: usize,
    mut suppression: CodeScanSuppression,
    today: CalendarDate,
) -> Result<PreparedSuppression, String> {
    if suppression.count == 0
        || (suppression.matcher.fingerprint.is_some() && suppression.count != 1)
    {
        return Err(
            "Code Scan suppression count must be positive; fingerprint entries have count 1".into(),
        );
    }
    suppression.reason = suppression.reason.trim().to_string();
    if suppression.reason.is_empty() {
        return Err(format!(
            "Code Scan suppression {} requires a non-empty reason",
            index + 1
        ));
    }
    validate_matcher(index, &mut suppression.matcher)?;

    let expiry = suppression
        .expires
        .as_deref()
        .map(|value| {
            CalendarDate::parse(value).map_err(|_| {
                format!(
                    "Code Scan suppression {} has invalid expires date '{}'; use YYYY-MM-DD",
                    index + 1,
                    escape_terminal_text(value)
                )
            })
        })
        .transpose()?;
    let path_matcher = suppression
        .matcher
        .path
        .as_deref()
        .map(|pattern| compile_path_matcher(project_root, index, pattern))
        .transpose()?;

    Ok(PreparedSuppression {
        config: suppression,
        path_matcher,
        expired: expiry.is_some_and(|date| date < today),
        matched_findings: 0,
        groups: HashMap::new(),
    })
}

fn validate_matcher(index: usize, matcher: &mut CodeScanSuppressionMatch) -> Result<(), String> {
    matcher.path = trimmed_option(matcher.path.take());
    matcher.rule = trimmed_option(matcher.rule.take());
    matcher.fingerprint = trimmed_option(matcher.fingerprint.take());
    if matcher.path.is_none() && matcher.rule.is_none() && matcher.fingerprint.is_none() {
        return Err(format!(
            "Code Scan suppression {} must match a path, rule, or fingerprint",
            index + 1
        ));
    }
    if let Some(pattern) = matcher.path.as_deref() {
        let path = Path::new(pattern);
        if path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(format!(
                "Code Scan suppression {} path must be project-relative and cannot contain '..'",
                index + 1
            ));
        }
    }
    if let Some(rule) = matcher.rule.as_deref() {
        if !rule.starts_with("code_scan.")
            || crate::core::audit::validate_canonical_check_id(rule).is_err()
        {
            return Err(format!(
                "Code Scan suppression {} rule must be an exact canonical code_scan.* check ID",
                index + 1
            ));
        }
    }
    if let Some(fingerprint) = matcher.fingerprint.as_deref() {
        let digest = fingerprint.strip_prefix(PREFIX).unwrap_or_default();
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "Code Scan suppression {} fingerprint must use sitecmd/v3:sha256: followed by 64 lowercase hexadecimal characters; regenerate old suppressions",
                index + 1
            ));
        }
    }
    Ok(())
}

fn trimmed_option(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn compile_path_matcher(
    project_root: &Path,
    index: usize,
    pattern: &str,
) -> Result<Gitignore, String> {
    let mut builder = GitignoreBuilder::new(project_root);
    builder.add_line(None, pattern).map_err(|error| {
        format!(
            "Code Scan suppression {} has invalid path pattern '{}': {}",
            index + 1,
            escape_terminal_text(pattern),
            escape_terminal_text(&error.to_string())
        )
    })?;
    builder.build().map_err(|error| {
        format!(
            "Code Scan suppression {} path pattern could not be compiled: {}",
            index + 1,
            escape_terminal_text(&error.to_string())
        )
    })
}

fn suppression_matches(
    suppression: &PreparedSuppression,
    project_root: &Path,
    issue: &CodeIssue,
    fingerprint: &str,
) -> bool {
    let matcher = &suppression.config.matcher;
    matcher
        .rule
        .as_deref()
        .is_none_or(|rule| rule == issue.check_id)
        && matcher
            .fingerprint
            .as_deref()
            .is_none_or(|expected| fingerprint == expected)
        && matcher
            .severity
            .is_none_or(|accepted| issue.severity.sort_rank() >= accepted.sort_rank())
        && suppression.path_matcher.as_ref().is_none_or(|paths| {
            paths
                .matched_path_or_any_parents(project_root.join(&issue.relative_path), false)
                .is_ignore()
        })
}

fn recount_report(report: &mut CodeScanReport) {
    report.issue_count = report.issues.len();
    report.critical_count = 0;
    report.high_count = 0;
    report.medium_count = 0;
    report.low_count = 0;
    for issue in &report.issues {
        match issue.severity {
            Severity::Critical => report.critical_count += 1,
            Severity::High => report.high_count += 1,
            Severity::Medium => report.medium_count += 1,
            Severity::Low => report.low_count += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scan_types::IssueConfidence;
    use sitecmd_protocol::skipped_scopes::CodeScanSkippedScopes;

    fn issue(path: &str, line: u32) -> CodeIssue {
        CodeIssue {
            id: format!("hardcoded-secret:{path}"),
            check_id: "code_scan.hardcoded-secret".into(),
            category: "security".into(),
            severity: Severity::High,
            title: "Credential-shaped value".into(),
            description: "Fixture finding".into(),
            relative_path: path.into(),
            absolute_path: format!("/tmp/project/{path}"),
            line: Some(line),
            evidence: None,
            why_now: None,
            likely_fix: None,
            confidence: IssueConfidence::High,
            confidence_reason: None,
            verify_hint: None,
        }
    }

    fn report(issues: Vec<CodeIssue>) -> CodeScanReport {
        CodeScanReport {
            checked_at: "2026-08-19T00:00:00Z".into(),
            framework: None,
            issue_count: issues.len(),
            critical_count: 0,
            high_count: issues.len(),
            medium_count: 0,
            low_count: 0,
            issues,
            coverage: Vec::new(),
            skipped_scopes: CodeScanSkippedScopes::default(),
        }
    }

    fn write_config(root: &Path, suppressions: &str) {
        let sitecmd_dir = root.join(".sitecmd");
        std::fs::create_dir_all(&sitecmd_dir).expect("sitecmd directory");
        std::fs::write(
            sitecmd_dir.join("config.json"),
            format!(
                r#"{{
  "version": 1,
  "url": "https://example.com",
  "name": "suppression test",
  "code_scan": {{ "suppressions": {suppressions} }}
}}"#
            ),
        )
        .expect("suppression config");
    }

    #[test]
    fn fingerprints_survive_line_movement_and_wording_changes() {
        let first = issue("src/config.ts", 10);
        let moved = issue("src/config.ts", 80);
        let mut changed = issue("src/config.ts", 10);
        changed.description = "Updated finding wording".into();

        assert_eq!(issue_fingerprint(&first), issue_fingerprint(&moved));
        assert_eq!(issue_fingerprint(&first), issue_fingerprint(&changed));
    }

    #[test]
    fn a_suppression_with_a_severity_does_not_accept_a_worse_finding() {
        // Bug: A new critical finding above the reviewed one took its place in the suppression.
        let project = tempfile::tempdir().unwrap();
        write_config(
            project.path(),
            r#"[{"match":{"path":"src/config.ts","severity":"medium"},"reason":"Reviewed"}]"#,
        );
        let ignored = |severity| {
            let mut finding = issue("src/config.ts", 1);
            finding.severity = severity;
            let today = CalendarDate::parse("2026-08-19").unwrap();
            apply_project_suppressions(project.path(), report(vec![finding]), today)
                .unwrap()
                .ignored_findings
                .len()
        };
        assert_eq!(ignored(Severity::Critical), 0);
        assert_eq!(ignored(Severity::Medium), 1);
        assert_eq!(ignored(Severity::Low), 1);
    }

    #[test]
    fn a_suppression_accepts_the_least_severe_findings_first() {
        // Bug: Without `severity`, a new critical finding above the reviewed one took its place, by
        // rule and by fingerprint, and the reviewed one was reported instead.
        let project = tempfile::tempdir().unwrap();
        let reviewed = issue_fingerprint(&issue("src/config.ts", 9));
        for matcher in [
            r#""path":"src/config.ts""#.to_owned(),
            format!(r#""fingerprint":"{reviewed}""#),
        ] {
            write_config(
                project.path(),
                &format!(r#"[{{"match":{{{matcher}}},"reason":"Reviewed"}}]"#),
            );
            let mut worse = issue("src/config.ts", 1);
            worse.severity = Severity::Critical;
            let audit = apply_project_suppressions(
                project.path(),
                report(vec![worse, issue("src/config.ts", 9)]),
                CalendarDate::parse("2026-08-19").unwrap(),
            )
            .unwrap();
            assert_eq!(audit.ignored_findings[0].issue.severity, Severity::High);
            assert_eq!(audit.report.issues[0].severity, Severity::Critical);
        }
    }

    #[test]
    fn suppressions_stop_when_git_holds_another_spelling_of_their_file() {
        // Bug: On a disk that ignores case, a pull request's `.SITECMD/config.json` replaced the
        // reviewed one, and no code owner rule covers that name.
        let project = tempfile::tempdir().unwrap();
        let suppressions = r#"[{"match":{"path":"src/**"},"reason":"Reviewed"}]"#;
        write_config(project.path(), suppressions);
        let apply = || {
            let today = CalendarDate::parse("2026-08-19").unwrap();
            apply_project_suppressions(project.path(), report(Vec::new()), today)
        };
        let git = |args: &[&str]| {
            let mut command = std::process::Command::new("git");
            let output = command.current_dir(project.path()).args(args).output();
            assert!(output.unwrap().status.success());
        };
        git(&["init", "--quiet"]);
        git(&["add", ".sitecmd/config.json"]);
        assert!(apply().is_ok());
        git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            "100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391,.SITECMD/config.json",
        ]);
        assert!(apply().unwrap_err().contains("another spelling"));
        write_config(project.path(), "[]");
        assert!(apply().is_ok());
    }

    #[test]
    fn suppressions_stop_when_git_holds_another_spelling_of_their_folder() {
        // Bug: Git was asked only about the project's folder, so in a larger repository a pull
        // request's `APP/.sitecmd/config.json` still replaced the reviewed one.
        const FILE: &str = "100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
        const SUBMODULE: &str = "160000,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
        let cases = [
            (
                vec![(FILE, "app/.sitecmd/config.json"), (FILE, "other/a.ts")],
                true,
            ),
            (vec![(FILE, "app/src.ts"), (FILE, "APP/src.ts")], true),
            (vec![(FILE, "other/.SITECMD/config.json")], true),
            (
                vec![(FILE, "app/src.ts"), (FILE, "APP/.sitecmd/config.json")],
                false,
            ),
            (vec![(FILE, "app/.sitecmd/CONFIG.json")], false),
            (vec![(SUBMODULE, "app/.sitecmd")], false),
            // Bug: Windows opens these names as the reviewed file too.
            (vec![(FILE, "app/SITECM~1/config.json")], false),
            (vec![(FILE, "app/.sitecmd/CONFIG~1.JSO")], false),
            (vec![(FILE, "app/.sitecmd./config.json")], false),
            (vec![(FILE, "app/.sitecmd/config.json ")], false),
            (vec![(FILE, "app./.sitecmd/config.json")], false),
            (vec![(SUBMODULE, "app/SI1A2B~1")], false),
            (
                vec![
                    (FILE, "app/notes~1/config.json"),
                    (FILE, "app/~2"),
                    (FILE, "app/.sitecmd/config.json~"),
                ],
                true,
            ),
        ];
        let mut wrong = Vec::new();
        for (entries, trusted) in cases {
            let root = tempfile::tempdir().unwrap();
            let project = root.path().join("app");
            std::fs::create_dir(&project).unwrap();
            let suppressions = r#"[{"match":{"path":"src/**"},"reason":"Reviewed"}]"#;
            write_config(&project, suppressions);
            let git = |args: &[&str]| {
                let mut command = std::process::Command::new("git");
                let output = command.current_dir(root.path()).args(args).output();
                assert!(output.unwrap().status.success());
            };
            git(&["-c", "init.defaultBranch=main", "init", "--quiet"]);
            git(&["config", "core.ignoreCase", "false"]);
            for (kind, path) in &entries {
                let entry = format!("{kind},{path}");
                git(&["update-index", "--add", "--cacheinfo", &entry]);
            }
            if check_config_spelling(&project).is_ok() != trusted {
                wrong.push(entries);
            }

            // Bug: The check passed when Git couldn't read its index.
            std::fs::write(root.path().join(".git/index"), "damaged").unwrap();
            let ignores_case = project.join(".SITECMD").exists();
            if check_config_spelling(&project).is_err() != ignores_case {
                wrong.push(vec![(FILE, "a damaged index")]);
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn fingerprint_vector_is_stable() {
        // Existing suppressions stop matching if the fingerprint encoding changes.
        let finding = issue("src/config.ts", 10);
        assert_eq!(
            issue_fingerprint(&finding),
            "sitecmd/v3:sha256:9574307b9375eb8745e2d2886d28ed7b688b356386ebacb8f7529679cdd36076"
        );
    }

    #[test]
    fn path_globs_and_rules_are_combined() {
        let project = tempfile::tempdir().expect("project");
        write_config(
            project.path(),
            r#"[{
  "match": { "path": "examples/**", "rule": "code_scan.hardcoded-secret" },
  "reason": "The examples contain inert security fixtures."
}]"#,
        );
        let audit = apply_project_suppressions(
            project.path(),
            report(vec![
                issue("examples/insecure.ts", 1),
                issue("src/config.ts", 1),
            ]),
            CalendarDate::new(2026, 8, 19).expect("date"),
        )
        .expect("valid suppressions");

        assert_eq!(audit.ignored_findings.len(), 1);
        assert_eq!(audit.report.issues.len(), 1);
        assert_eq!(audit.report.issues[0].relative_path, "src/config.ts");
    }

    #[test]
    fn fingerprint_suppression_acknowledges_only_the_exact_occurrence() {
        let project = tempfile::tempdir().expect("project");
        let acknowledged = issue("src/config.ts", 10);
        let fingerprint = issue_fingerprint(&acknowledged);
        write_config(
            project.path(),
            &format!(
                r#"[{{
  "match": {{ "fingerprint": "{fingerprint}" }},
  "reason": "This exact occurrence is an inert test fixture."
}}]"#
            ),
        );
        let audit = apply_project_suppressions(
            project.path(),
            report(vec![acknowledged, issue("src/config.ts", 20)]),
            CalendarDate::new(2026, 8, 19).expect("date"),
        )
        .expect("valid suppressions");

        assert_eq!(audit.ignored_findings.len(), 1);
        assert_eq!(audit.report.issues.len(), 1);
    }

    #[test]
    fn expired_and_unmatched_suppressions_are_reported_without_hiding_findings() {
        let project = tempfile::tempdir().expect("project");
        write_config(
            project.path(),
            r#"[
  {
    "match": { "path": "src/config.ts", "rule": "code_scan.hardcoded-secret" },
    "reason": "Temporary fixture acknowledgement.",
    "expires": "2026-08-18"
  },
  {
    "match": { "path": "removed/**", "rule": "code_scan.hardcoded-secret" },
    "reason": "The old fixture was expected here."
  }
]"#,
        );
        let audit = apply_project_suppressions(
            project.path(),
            report(vec![issue("src/config.ts", 1)]),
            CalendarDate::new(2026, 8, 19).expect("date"),
        )
        .expect("valid suppressions");

        assert_eq!(audit.report.issues.len(), 1);
        assert!(audit.ignored_findings.is_empty());
        assert_eq!(audit.expired_fingerprints, audit.fingerprints);
        assert_eq!(audit.stale_suppression_count(), 2);
        assert_eq!(audit.suppressions[0].state, SuppressionState::Expired);
        assert_eq!(audit.suppressions[1].state, SuppressionState::Stale);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_config_is_refused_without_following_the_link() {
        // Bug: The existence check follows the link, which reaches a network path on Windows.
        let root = tempfile::tempdir().unwrap();
        let today = CalendarDate::parse("2026-08-19").unwrap();
        assert!(prepare_project_suppressions(root.path(), today)
            .unwrap()
            .is_empty());
        std::fs::create_dir(root.path().join(".sitecmd")).unwrap();
        let config = root.path().join(".sitecmd/config.json");
        std::os::unix::fs::symlink(root.path().join("missing"), config).unwrap();
        let Err(error) = prepare_project_suppressions(root.path(), today) else {
            panic!("followed the link to a missing file");
        };
        assert!(error.contains("refused unsafe"), "{error}");
    }

    #[test]
    fn suppression_reason_is_required() {
        let project = tempfile::tempdir().expect("project");
        write_config(
            project.path(),
            r#"[{
  "match": { "rule": "code_scan.hardcoded-secret" },
  "reason": "  "
}]"#,
        );

        let error = apply_project_suppressions(
            project.path(),
            report(vec![issue("src/config.ts", 1)]),
            CalendarDate::new(2026, 8, 19).expect("date"),
        )
        .expect_err("empty reason must fail closed");

        assert!(error.contains("requires a non-empty reason"));
    }
}
