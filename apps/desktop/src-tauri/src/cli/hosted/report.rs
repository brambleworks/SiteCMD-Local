//! Hosted findings, plus the local artifact used by fix and diff.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sitecmd_protocol::sync::wire::{CheckId, Identifier, Timestamp};
use url::Url;

use super::{client, HostedError, HostedError::RequestFailed};
use crate::cli::scan::{self, ScanArgs};
use crate::connected_service::ConnectedServiceClient;
use crate::core::scan_types::{
    actionable, severity_counts, Category, ScanResult, ScanType, Severity,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct Finding {
    pub(in crate::cli) check_id: CheckId,
    pub(in crate::cli) title: String,
    #[serde(default, deserialize_with = "read_category")]
    pub(in crate::cli) category: Option<Category>,
    pub(in crate::cli) severity: Severity,
    pub(super) occurrences: u32,
}

fn read_category<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Category>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.and_then(|key| key.parse().ok()))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct Report {
    pub(super) connect_origin: String,
    pub(super) site_id: Identifier,
    pub(super) scan_id: Identifier,
    pub(in crate::cli) url: Url,
    pub(super) timestamp: Timestamp,
    pub(in crate::cli) issues: Vec<Finding>,
}

impl Report {
    pub(super) async fn read(
        client: &ConnectedServiceClient,
        site: &Identifier,
        url: &Url,
        scan: &client::Scan,
    ) -> Result<Self, HostedError> {
        let timestamp = scan.finished_at.as_ref().ok_or(RequestFailed)?;
        let finished_at = timestamp.parse().map_err(|_| RequestFailed)?;
        if client::last_scan_at(client, site).await? != Some(finished_at) {
            return Err(RequestFailed);
        }
        let issues = client::groups(client, site)
            .await?
            .into_iter()
            .map(|group| {
                Ok(Finding {
                    check_id: group.check,
                    title: group.title,
                    category: group.category.parse().ok(),
                    severity: group.severity.ok_or(RequestFailed)?,
                    occurrences: group.occurrences,
                })
            })
            .collect::<Result<_, HostedError>>()?;
        if client::last_scan_at(client, site).await? != Some(finished_at) {
            return Err(RequestFailed);
        }
        Ok(Self {
            connect_origin: client.origin(),
            site_id: site.clone(),
            scan_id: scan.id.clone(),
            url: url.clone(),
            timestamp: timestamp.clone(),
            issues,
        })
    }

    fn same_site(&self, other: &Self) -> bool {
        self.connect_origin == other.connect_origin
            && self.site_id == other.site_id
            && client::same_origin(&self.url, &other.url)
    }
}

#[derive(Deserialize, Serialize)]
pub(in crate::cli) struct Artifact {
    pub(in crate::cli) hosted: Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) previous: Option<Report>,
}

impl Artifact {
    pub(super) fn baseline_for(&self, current: &Report, expected: &Identifier) -> Option<&Report> {
        std::iter::once(&self.hosted)
            .chain(self.previous.as_ref())
            .find(|old| old.scan_id == *expected && old.same_site(current))
    }

    pub(super) fn older_than(&self, current: &Report) -> Option<&Report> {
        let current_time = current.timestamp.parse::<jiff::Timestamp>().ok()?;
        std::iter::once(&self.hosted)
            .chain(self.previous.as_ref())
            .find(|old| {
                old.same_site(current)
                    && old
                        .timestamp
                        .parse::<jiff::Timestamp>()
                        .is_ok_and(|at| at < current_time)
            })
    }
}

pub(in crate::cli) fn read_artifact(dir: &Path) -> Result<Artifact, String> {
    let text = super::super::saved_scan::read(dir)?.ok_or("last-scan.json does not exist")?;
    serde_json::from_str(&text).map_err(|error| error.to_string())
}

/// Creates the folder, or accepts an existing one that `find_config_dir` would trust. Another
/// user can take the name while the hosted scan runs.
fn claim_dir(dir: &Path) -> Result<(), String> {
    match std::fs::create_dir(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::symlink_metadata(dir)
                .is_ok_and(|metadata| {
                    metadata.is_dir() && super::super::trusted_owner(&metadata, Path::new("."))
                })
                .then_some(())
                .ok_or_else(|| ".sitecmd isn't a folder you own".into())
        }
        result => result.map_err(|error| error.to_string()),
    }
}

fn write_artifact(dir: &Path, artifact: &Artifact) -> Result<(), String> {
    claim_dir(dir)?;
    let json = serde_json::to_string_pretty(artifact).map_err(|error| error.to_string())?;
    super::export::write(dir, &artifact.hosted)?;
    crate::cli::saved_scan::write(dir, &json)
}

pub(super) fn export_artifact(dir: &Path, artifact: &Artifact) -> bool {
    match write_artifact(dir, artifact) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("Warning: failed to export scan results: {error}");
            false
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CategoryRow {
    category: Category,
    issues_total: usize,
    issues_critical: usize,
    issues_high: usize,
    issues_medium: usize,
    issues_low: usize,
}

impl CategoryRow {
    fn record(&mut self, issue: &FindingView<'_>) {
        self.issues_total += 1;
        match issue.severity {
            Severity::Critical => self.issues_critical += 1,
            Severity::High => self.issues_high += 1,
            Severity::Medium => self.issues_medium += 1,
            Severity::Low => self.issues_low += 1,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct FindingView<'a> {
    pub(in crate::cli) check_id: &'a str,
    pub(in crate::cli) title: &'a str,
    category: Option<Category>,
    pub(in crate::cli) severity: Severity,
    occurrences: u32,
}

impl<'a> From<&'a Finding> for FindingView<'a> {
    fn from(finding: &'a Finding) -> Self {
        Self {
            check_id: finding.check_id.as_str(),
            title: &finding.title,
            category: finding.category,
            severity: finding.severity,
            occurrences: finding.occurrences,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct View<'a> {
    url: &'a str,
    mode: &'a str,
    scan_type: ScanType,
    timestamp: &'a str,
    categories: Vec<CategoryRow>,
    issues: Vec<FindingView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<Diff<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorView>,
}

#[derive(Serialize)]
struct ErrorView {
    code: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct Diff<'a> {
    #[serde(skip)]
    previous_counts: [usize; 4],
    pub(in crate::cli) fixed: Vec<FindingView<'a>>,
    pub(in crate::cli) introduced: Vec<FindingView<'a>>,
    pub(in crate::cli) remaining: Vec<FindingView<'a>>,
}

fn category_in_view(category: Option<Category>, args: &ScanArgs) -> bool {
    args.categories
        .as_ref()
        .is_none_or(|categories| category.is_some_and(|key| categories.contains(&key)))
}

fn diff<'a>(current: &[FindingView<'a>], previous: Vec<FindingView<'a>>) -> Diff<'a> {
    let old_ids: std::collections::HashSet<_> = previous.iter().map(|row| row.check_id).collect();
    let new_ids: std::collections::HashSet<_> = current.iter().map(|row| row.check_id).collect();
    Diff {
        previous_counts: severity_counts(previous.iter().map(|issue| issue.severity)),
        fixed: previous
            .into_iter()
            .filter(|row| !new_ids.contains(row.check_id))
            .collect(),
        introduced: current
            .iter()
            .copied()
            .filter(|row| !old_ids.contains(row.check_id))
            .collect(),
        remaining: current
            .iter()
            .copied()
            .filter(|row| old_ids.contains(row.check_id))
            .collect(),
    }
}

fn view<'a>(current: &'a Report, previous: Option<&'a Report>, args: &ScanArgs) -> View<'a> {
    let visible = |report: &'a Report| {
        report
            .issues
            .iter()
            .filter(|issue| category_in_view(issue.category, args))
            .map(FindingView::from)
            .collect()
    };
    scan_view(
        current.url.as_str(),
        "live",
        ScanType::Health,
        current.timestamp.as_str(),
        visible(current),
        previous.map(visible),
    )
}

pub(in crate::cli) fn local_diff_json(
    current: &ScanResult,
    previous: Option<&ScanResult>,
) -> Result<String, serde_json::Error> {
    crate::terminal_text::json_pretty(&scan_view(
        &current.url,
        &current.mode,
        current.scan_type,
        &current.timestamp,
        local_findings(current),
        previous.map(local_findings),
    ))
}

pub(in crate::cli) fn local_diff<'a>(
    current: &'a ScanResult,
    previous: &'a ScanResult,
) -> Diff<'a> {
    diff(&local_findings(current), local_findings(previous))
}

fn local_findings(scan: &ScanResult) -> Vec<FindingView<'_>> {
    actionable(&scan.issues)
        .map(|issue| FindingView {
            check_id: &issue.check_id,
            title: &issue.title,
            category: issue.category,
            severity: issue.severity,
            occurrences: 1,
        })
        .collect()
}

fn scan_view<'a>(
    url: &'a str,
    mode: &'a str,
    scan_type: ScanType,
    timestamp: &'a str,
    issues: Vec<FindingView<'a>>,
    previous: Option<Vec<FindingView<'a>>>,
) -> View<'a> {
    let categories = Category::ALL
        .into_iter()
        .filter_map(|category| {
            let mut row = category_row(category);
            for issue in issues
                .iter()
                .filter(|issue| issue.category == Some(category))
            {
                row.record(issue);
            }
            (row.issues_total > 0).then_some(row)
        })
        .collect();
    View {
        url,
        mode,
        scan_type,
        timestamp,
        categories,
        diff: previous.map(|old| diff(&issues, old)),
        issues,
        error: None,
    }
}

#[cfg(test)]
pub(super) fn json_view_for_test(
    current: &Report,
    previous: &Report,
    args: &ScanArgs,
) -> serde_json::Value {
    serde_json::to_value(view(current, Some(previous), args)).unwrap()
}

fn category_row(category: Category) -> CategoryRow {
    CategoryRow {
        category,
        issues_total: 0,
        issues_critical: 0,
        issues_high: 0,
        issues_medium: 0,
        issues_low: 0,
    }
}

fn print_text(view: &View<'_>) {
    let summary = scan::severity_summary(severity_counts(
        view.issues.iter().map(|issue| issue.severity),
    ));
    if let Some(diff) = &view.diff {
        println!("SiteCMD diff - {}", clean(view.url));
        println!(
            "Previous open issues: {}",
            scan::severity_summary(diff.previous_counts)
        );
        println!("Open issues: {summary}\n");
        if !diff.fixed.is_empty() {
            println!("Fixed ({}):", diff.fixed.len());
            for issue in &diff.fixed {
                println!("  \u{2714} {} - {}", issue.check_id, clean(issue.title));
            }
            println!();
        }
        for (label, issues) in [
            ("New issues", &diff.introduced),
            ("Remaining", &diff.remaining),
        ] {
            if !issues.is_empty() {
                println!("{label} ({}):", issues.len());
                print_issues(issues);
                println!();
            }
        }
        if diff.fixed.is_empty() && diff.introduced.is_empty() && diff.remaining.is_empty() {
            println!("No issues in either scan.");
        }
        return;
    }

    println!("SiteCMD - {}", clean(view.url));
    println!("Open issues: {summary} ({} scan)\n", view.scan_type);
    print!("{}", scan::category_header());
    for category in &view.categories {
        print!(
            "{}",
            scan::category_line(
                category.category.label(),
                [
                    category.issues_critical,
                    category.issues_high,
                    category.issues_medium,
                    category.issues_low,
                ],
            )
        );
    }
    if view.issues.is_empty() {
        println!("\nNo issues found.");
    } else {
        println!("\nIssues ({} total):", view.issues.len());
        print_issues(&view.issues);
    }
}

fn print_issues(issues: &[FindingView<'_>]) {
    for issue in issues {
        scan::print_issue(&issue.severity, issue.check_id, &clean(issue.title));
    }
}

pub(in crate::cli) use crate::terminal_text::clean;

pub(super) fn finish(
    current: Report,
    previous: Result<Option<Report>, HostedError>,
    args: &ScanArgs,
    dir: Option<&Path>,
) -> Result<u8, HostedError> {
    let (previous, error) = match previous {
        Ok(previous) => (previous, None),
        Err(error) => (None, Some(error)),
    };
    let artifact = Artifact {
        hosted: current,
        previous,
    };
    let baseline = artifact.previous.as_ref().filter(|_| args.diff);
    let mut view = view(&artifact.hosted, baseline, args);
    view.error = error.as_ref().map(|error| ErrorView { code: error.code() });
    let json = args
        .json
        .then(|| crate::terminal_text::json_pretty(&view))
        .transpose()
        .map_err(|_| RequestFailed)?;
    if args.diff && baseline.is_none() && error.is_none() {
        eprintln!("{}", scan::NO_EARLIER_SCAN);
    }
    let exported =
        args.categories.is_none() && dir.is_some_and(|dir| export_artifact(dir, &artifact));
    if let Some(json) = json {
        println!("{json}");
    } else {
        print_text(&view);
        if let Some(dir) = dir.filter(|_| exported) {
            scan::print_claude_snippet(dir);
        }
    }
    match error {
        Some(error) => Err(HostedError::ReportPrinted(Box::new(error))),
        None => Ok(exit_code(&view, args)),
    }
}

fn exit_code(view: &View<'_>, args: &ScanArgs) -> u8 {
    let gate =
        scan::severity_exit_code(view.issues.iter().map(|issue| issue.severity), args.fail_on);
    if gate != 0 {
        return gate;
    }
    view.diff.as_ref().map_or(0, |diff| {
        scan::regression_exit_code(
            diff.introduced
                .iter()
                .filter(|issue| issue.severity == Severity::Critical)
                .count(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_folder_that_another_user_created_during_the_scan_is_refused() {
        // Bug: The report is saved to a .sitecmd that appeared after the folder search.
        let start = tempfile::tempdir().unwrap();
        let dir = start.path().join(".sitecmd");
        assert_eq!(claim_dir(&dir), Ok(()));
        assert_eq!(claim_dir(&dir), Ok(()));
        let link = start.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(claim_dir(&link).is_err());
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(claim_dir(Path::new("/usr")).is_err());
        }
    }

    #[test]
    fn clean_strips_bidirectional_format_characters_from_server_text() {
        let text = concat!(
            "left\u{061c}\u{200e}\u{200f} ",
            "\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}שלום",
            "\u{2066}\u{2067}\u{2068}\u{2069} right",
        );
        assert_eq!(clean(text), "left שלום right");
    }

    #[test]
    fn category_filter_keeps_matching_rows_and_full_scan_keeps_unknown_rows() {
        let args = ScanArgs {
            categories: Some(vec![Category::Email]),
            ..super::super::tests::args()
        };
        assert!(category_in_view(Some(Category::Email), &args));
        assert!(!category_in_view(Some(Category::Security), &args));
        let all = super::super::tests::args();
        assert!(category_in_view(Some(Category::DomainHttps), &all));
        assert!(!category_in_view(None, &args));
        assert!(category_in_view(None, &all));
    }
}
