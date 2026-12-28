//! Regression check for Git hooks.
//! Default mode checks the latest hosted report or refreshes stale local data.
//! Strict mode also rejects newly failing check IDs.

use crate::time::now_utc;
use jiff::SignedDuration;
use sitecmd_protocol::time::UtcTimestamp;

use std::collections::HashSet;

use crate::core::scan_types::{actionable, CheckResult, ScanResult, ScanType, Severity};

use super::export::{export_native_scan, save_or_warn, CachedScan};
use super::hosted::{self, report::clean};
use super::lane::{self, Lane, LOCAL_CHECKS_NOTICE};
use super::shown_path;

pub struct CheckArgs {
    pub install: bool,
    pub strict: bool,
    pub fail_on: Option<Severity>,
}

/// Run the check subcommand.
///
/// Returns 0 for a pass, 1 for a regression or severity gate failure, and an error for scan failures.
pub async fn run(args: CheckArgs) -> Result<u8, String> {
    if args.install {
        install_hook(args.strict, args.fail_on)
    } else {
        run_check(args).await
    }
}

fn install_hook(strict: bool, fail_on: Option<Severity>) -> Result<u8, String> {
    use std::io::Write;

    let cwd = std::env::current_dir()
        .map_err(|error| format!("failed to determine current directory: {error}"))?;
    let hooks_dir = crate::core::git::hooks_dir(&cwd)?;
    let top = crate::core::git::top_dir(&cwd)?;
    let config = top.join(".sitecmd").symlink_metadata();
    if !config.is_ok_and(|config| config.is_dir()) {
        return Err(format!(
            "The hook checks a repository only when its top folder has a .sitecmd folder, and {} has none. Run `sitecmd init` there first.",
            shown_path(&top)
        ));
    }
    std::fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("failed to create {}: {}", shown_path(&hooks_dir), e))?;

    let mut check_cmd = String::from("sitecmd check");
    if strict {
        check_cmd.push_str(" --strict");
    }
    if let Some(severity) = fail_on {
        check_cmd.push_str(&format!(" --fail-on {severity}"));
    }

    let script = format!(
        "#!/bin/sh\n# SiteCMD pre-push Web Scan check\nif command -v sitecmd >/dev/null 2>&1 && [ -d .sitecmd ]; then\n  {}\nfi\n",
        check_cmd
    );

    let hook_path = hooks_dir.join("pre-push");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o755);
    }
    let mut hook = options.open(&hook_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "Existing hook at {}. Add this line to it: {check_cmd}",
                shown_path(&hook_path)
            )
        } else {
            format!("failed to create {}: {error}", shown_path(&hook_path))
        }
    })?;
    if let Err(error) = hook.write_all(script.as_bytes()) {
        drop(hook);
        let _ = std::fs::remove_file(&hook_path);
        return Err(format!(
            "failed to write {}: {error}",
            shown_path(&hook_path)
        ));
    }

    eprintln!("Installed pre-push hook at {}", shown_path(&hook_path));
    eprintln!("Hook will run `{check_cmd}` before pushes from repositories with .sitecmd/.");

    Ok(0)
}

async fn run_check(args: CheckArgs) -> Result<u8, String> {
    // Find.sitecmd/ directory
    let sitecmd_dir = crate::cli::find_config_dir()
        .ok_or_else(|| "No .sitecmd/ directory found. Run `sitecmd init` first.".to_string())?;

    let config = crate::cli::read_config(&sitecmd_dir)?;
    let fail_on = args.fail_on.or(config.fail_on);
    if !args.strict && fail_on.is_none() {
        eprintln!(
            "sitecmd check: no gate configured. Set fail_on in .sitecmd/config.json, \
             pass --fail-on to check open issues by severity, or use --strict to fail on new issues."
        );
        return Ok(0);
    }

    if args.strict {
        super::saved_scan::require_unchanged(&sitecmd_dir)?;
    }

    let target = lane::Target::resolve(&config.url, None)
        .await
        .map_err(|error| error.to_string())?;
    if target.lane() == Lane::Hosted {
        return hosted::check::run(&target.url, &sitecmd_dir, args.strict, fail_on)
            .await
            .map_err(|error| error.command_message());
    }

    if args.strict {
        // Strict compares against the previous export, so it always scans
        // fresh; reusing the <24h cache would diff a scan against itself.
        let baseline = read_baseline_failing_ids(&sitecmd_dir, &target.url)?;
        let requested_url = target.url.clone();
        let scan = run_fresh_scan(target).await?;
        let saved = export_native_scan(&sitecmd_dir, &scan, &requested_url);
        let code = strict_verdict(&scan, baseline.as_ref(), fail_on);
        // Without a saved baseline, every later strict check would pass as the first one.
        saved.map_err(|error| format!("{BASELINE_NOT_SAVED} {error}"))?;
        return Ok(code);
    }

    // Try to use cached scan; re-scan if missing or stale
    let scan = load_or_rescan(&sitecmd_dir, target).await?;
    Ok(super::scan::severity_exit_code(
        actionable(&scan.issues).map(|issue| issue.severity),
        fail_on,
    ))
}

fn new_issues<'a>(scan: &'a ScanResult, baseline: &HashSet<String>) -> Vec<&'a CheckResult> {
    actionable(&scan.issues)
        .filter(|issue| !baseline.contains(&issue.check_id))
        .collect()
}

pub(super) const FIRST_BASELINE: &str =
    "No previous scan to compare against; this scan becomes the baseline.";

/// The checkout names the site, so a saved scan of another one isn't a first run.
pub(super) const OTHER_BASELINE: &str = "A strict check compares against the last scan that SiteCMD saved here, and that scan is of another site or page. Run `sitecmd scan` to save one of the site in .sitecmd/config.json.";

pub(super) const BASELINE_NOT_SAVED: &str =
    "SiteCMD couldn't save this scan as the baseline for the next strict check:";

pub(super) fn regression_heading(count: usize) -> String {
    let suffix = if count == 1 { "" } else { "s" };
    format!("Check failed: {count} new issue{suffix} since the last scan:")
}

pub(super) fn regression_issue_line(
    severity: Severity,
    check_id: &impl std::fmt::Display,
    title: &str,
) -> String {
    clean(&format!("  [{severity:?}] {check_id} - {title}"))
}

/// Apply the severity gate and name the issues absent from the baseline. The scan is already the
/// next baseline, so an issue left unnamed here would never be reported as new.
fn strict_verdict(
    scan: &ScanResult,
    baseline: Option<&HashSet<String>>,
    fail_on: Option<Severity>,
) -> u8 {
    let exit_code = super::scan::severity_exit_code(
        actionable(&scan.issues).map(|issue| issue.severity),
        fail_on,
    );

    let Some(baseline) = baseline else {
        eprintln!("{FIRST_BASELINE}");
        return exit_code;
    };

    let new_issues = new_issues(scan, baseline);

    if new_issues.is_empty() {
        return exit_code;
    }

    eprintln!("{}", regression_heading(new_issues.len()));
    for issue in &new_issues {
        eprintln!(
            "{}",
            regression_issue_line(issue.severity, &issue.check_id, &issue.title)
        );
    }
    1
}

/// Failing ids from the previous export; an incompatible baseline must be refreshed.
fn read_baseline_failing_ids(
    sitecmd_dir: &std::path::Path,
    requested_url: &url::Url,
) -> Result<Option<HashSet<String>>, String> {
    let Some(contents) = super::saved_scan::read(sitecmd_dir)? else {
        return Ok(None);
    };
    if let Ok(artifact) = serde_json::from_str::<super::hosted::report::Artifact>(&contents) {
        return Ok(Some(
            artifact
                .hosted
                .issues
                .into_iter()
                .map(|issue| issue.check_id.to_string())
                .collect(),
        ));
    }
    let baseline: CachedScan<ScanResult> = serde_json::from_str(&contents).map_err(|e| {
        clean(&format!(
            "Cannot read last-scan.json baseline: {e}. Run `sitecmd scan` to refresh it."
        ))
    })?;
    let scan = baseline
        .into_scan_for_url(requested_url)
        .ok_or(OTHER_BASELINE)?;
    Ok(Some(
        actionable(&scan.issues)
            .map(|issue| issue.check_id.clone())
            .collect(),
    ))
}

/// Load `last-scan.json` if it exists and is fresh (< 24 hours).
/// Otherwise run a fresh scan, export it unless a hosted artifact exists, and return the new result.
async fn load_or_rescan(
    sitecmd_dir: &std::path::Path,
    target: lane::Target,
) -> Result<ScanResult, String> {
    if let Some(contents) = super::saved_scan::read(sitecmd_dir)? {
        if serde_json::from_str::<super::hosted::report::Artifact>(&contents).is_ok() {
            return run_fresh_scan(target).await;
        }
        match serde_json::from_str::<CachedScan<ScanResult>>(&contents) {
            Ok(cached) => {
                if is_fresh(&cached.scan.timestamp) && cached.matches_url(&target.url) {
                    return Ok(cached.scan);
                }
                eprintln!("Scan data is stale or belongs to another URL. Running fresh scan...");
            }
            Err(e) => {
                eprintln!(
                    "Warning: failed to parse last-scan.json ({}). Running fresh scan...",
                    clean(&e.to_string())
                );
            }
        }
    } else {
        eprintln!("No scan data found. Running fresh scan...");
    }

    let requested_url = target.url.clone();
    let scan = run_fresh_scan(target).await?;

    save_or_warn(sitecmd_dir, &scan, &requested_url);
    Ok(scan)
}

/// Return true if the RFC 3339 timestamp is less than 24 hours old.
fn is_fresh(timestamp: &str) -> bool {
    match UtcTimestamp::parse_from_rfc3339(timestamp) {
        Ok(scanned_at) => {
            let now = now_utc();
            scanned_at <= now && now.duration_since(scanned_at) < SignedDuration::from_hours(24)
        }
        Err(_) => false,
    }
}

async fn run_fresh_scan(target: lane::Target) -> Result<ScanResult, String> {
    let result = target
        .scan_local(ScanType::Health, lane::ScanPurpose::OneShot, None)
        .await
        .map_err(|error| error.to_string())?;
    eprintln!("{LOCAL_CHECKS_NOTICE}");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scan_types::{CheckResult, CheckStatus, Severity};

    fn issue(check_id: &str, severity: Severity, status: CheckStatus) -> CheckResult {
        CheckResult {
            covered: false,
            check_id: check_id.to_string(),
            category: None,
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

    fn ids(ids: &[&str]) -> HashSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn check_counts_only_actionable_critical_results() {
        let scan = scan(local_results());
        let failure = super::super::scan::severity_gate_failure(
            actionable(&scan.issues).map(|issue| issue.severity),
            Some(Severity::Critical),
        );
        assert_eq!(
            failure.as_deref(),
            Some("Failed: 1 open issue at or above critical")
        );
    }

    #[test]
    fn strict_check_reports_one_new_issue_and_stores_one_baseline_id() {
        let scan = scan(local_results());
        let detail = "security.env_leak";
        let empty = ids(&[]);
        let found = new_issues(&scan, &empty);
        assert_eq!(
            found
                .iter()
                .map(|row| row.check_id.as_str())
                .collect::<Vec<_>>(),
            [detail]
        );
        assert_eq!(strict_verdict(&scan, Some(&empty), None), 1);

        let dir = tempfile::tempdir().unwrap();
        let requested_url = url::Url::parse(&scan.url).unwrap();
        super::super::export::export_scan(dir.path(), &scan, &requested_url).unwrap();
        assert_eq!(
            read_baseline_failing_ids(dir.path(), &requested_url).unwrap(),
            Some(ids(&[detail]))
        );
        let other_page = requested_url.join("another-page").unwrap();
        assert_eq!(
            read_baseline_failing_ids(dir.path(), &other_page),
            Err(OTHER_BASELINE.into())
        );
        assert_eq!(strict_verdict(&scan, Some(&ids(&[detail])), None), 0);
    }

    fn local_results() -> Vec<CheckResult> {
        vec![
            CheckResult {
                covered: true,
                ..issue("summary", Severity::Critical, CheckStatus::Fail)
            },
            issue("security.env_leak", Severity::Critical, CheckStatus::Fail),
            issue(
                "security.source_maps",
                Severity::Critical,
                CheckStatus::Pass,
            ),
        ]
    }

    #[test]
    fn a_crafted_baseline_cannot_write_terminal_controls() {
        // Bug: The parse error or a title from a crafted cache repeats its escape sequences.
        let dir = tempfile::tempdir().unwrap();
        let cache = r#"{"mode":"live","scanType":"\u001b[2J\u202e"}"#;
        super::super::saved_scan::write(dir.path(), cache).unwrap();
        let url = url::Url::parse("http://127.0.0.1/").unwrap();
        let error = read_baseline_failing_ids(dir.path(), &url).unwrap_err();
        assert!(error.contains("unknown variant"), "{error}");
        let line = regression_issue_line(Severity::High, &"fixture", "a\u{1b}[2J\u{202e}");
        assert_eq!(line, "  [High] fixture - a[2J");
        assert!(!error.contains(['\u{1b}', '\u{202e}']), "{error:?}");
    }

    #[test]
    fn strict_verdict_fails_on_a_new_failing_check_id() {
        let s = scan(vec![issue(
            "security.headers.hsts",
            Severity::High,
            CheckStatus::Fail,
        )]);
        assert_eq!(strict_verdict(&s, Some(&ids(&["seo.title"])), None), 1);
    }

    #[test]
    fn strict_verdict_passes_when_all_failing_ids_were_already_in_the_baseline() {
        let s = scan(vec![issue("seo.title", Severity::High, CheckStatus::Warn)]);
        assert_eq!(strict_verdict(&s, Some(&ids(&["seo.title"])), None), 0);
    }

    #[test]
    fn strict_verdict_ignores_passing_checks() {
        let s = scan(vec![issue("brand.new", Severity::High, CheckStatus::Pass)]);
        assert_eq!(strict_verdict(&s, Some(&ids(&[])), None), 0);
    }

    #[test]
    fn strict_verdict_without_a_baseline_passes_as_the_first_run() {
        let s = scan(vec![issue("a", Severity::Critical, CheckStatus::Fail)]);
        assert_eq!(strict_verdict(&s, None, None), 0);
    }

    #[test]
    fn strict_verdict_fails_on_an_existing_issue_at_the_configured_severity() {
        let s = scan(vec![issue("a", Severity::High, CheckStatus::Fail)]);
        assert_eq!(
            strict_verdict(&s, Some(&ids(&["a"])), Some(Severity::High)),
            1
        );
    }

    #[test]
    fn future_scan_timestamp_is_stale() {
        assert!(!is_fresh("2099-01-01T00:00:00Z"));
    }

    #[test]
    fn native_scan_cache_does_not_store_a_redirect_entry_query() {
        let dir = tempfile::tempdir().unwrap();
        let url = url::Url::parse("https://example.com/signed?token=cache-fixture").unwrap();
        super::super::export::export_scan(dir.path(), &scan(vec![]), &url).unwrap();
        let artifact = super::super::saved_scan::read(dir.path()).unwrap().unwrap();
        assert!(!artifact.contains("cache-fixture"));
        let cached: CachedScan<ScanResult> = serde_json::from_str(&artifact).unwrap();
        assert!(cached.matches_url(&url));
    }

    #[tokio::test]
    async fn fresh_scan_cache_is_reused_for_the_requested_url_and_same_origin_redirect() {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        for path in ["", "en/"] {
            let mut cached = scan(vec![]);
            cached.url = format!("{url}{path}");
            cached.timestamp = now_utc().to_rfc3339();
            let requested_url = url::Url::parse(&url).unwrap();
            super::super::export::export_scan(dir.path(), &cached, &requested_url).unwrap();

            let target = lane::Target::resolve(&url, None).await.unwrap();
            let reused = load_or_rescan(dir.path(), target).await.unwrap();
            assert_eq!(reused.url, cached.url);
            assert_eq!(reused.timestamp, cached.timestamp);
        }
    }

    #[tokio::test]
    async fn cache_for_a_different_page_on_the_same_origin_requires_a_scan() {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let target = lane::Target::resolve(&format!("{origin}/app"), None)
            .await
            .unwrap();
        let mut cached = scan(vec![]);
        cached.url = format!("{origin}/about");
        cached.timestamp = now_utc().to_rfc3339();
        let cached_url = url::Url::parse(&cached.url).unwrap();
        super::super::export::export_scan(dir.path(), &cached, &cached_url).unwrap();
        drop(listener);

        assert!(load_or_rescan(dir.path(), target).await.is_err());
    }

    #[tokio::test]
    async fn cache_without_a_requested_url_requires_a_scan() {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let mut cached = scan(vec![]);
        cached.url = url.clone();
        cached.timestamp = now_utc().to_rfc3339();
        let mut artifact = serde_json::to_value(&cached).unwrap();
        drop(listener);
        for legacy_requested_url in [None, Some(&url)] {
            if let Some(legacy_requested_url) = legacy_requested_url {
                artifact["requestedUrl"] = serde_json::json!(legacy_requested_url);
            }
            super::super::saved_scan::write(dir.path(), &artifact.to_string()).unwrap();
            let target = lane::Target::resolve(&url, None).await.unwrap();
            assert_eq!(
                read_baseline_failing_ids(dir.path(), &target.url),
                Err(OTHER_BASELINE.into())
            );
            assert!(load_or_rescan(dir.path(), target).await.is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cached_check_propagates_a_baseline_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fixture.json");
        std::fs::write(&file, serde_json::to_vec(&scan(vec![])).unwrap()).unwrap();
        std::os::unix::fs::symlink(file, dir.path().join("last-scan.json")).unwrap();

        let target = lane::Target::resolve("http://127.0.0.1:1", None)
            .await
            .unwrap();
        let error = load_or_rescan(dir.path(), target).await.unwrap_err();
        assert!(error.contains("refused unsafe"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn strict_baseline_refuses_a_link_to_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("fixture.json");
        std::fs::write(&target, serde_json::to_vec(&scan(vec![])).unwrap()).unwrap();
        std::os::unix::fs::symlink(target, dir.path().join("last-scan.json")).unwrap();
        let requested_url = url::Url::parse("https://example.com").unwrap();
        let error = read_baseline_failing_ids(dir.path(), &requested_url).unwrap_err();
        assert!(error.contains("refused unsafe"), "{error}");
    }

    #[test]
    fn baseline_ids_come_from_failing_issues_in_last_scan_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let baseline = scan(vec![
            issue("failing.one", Severity::High, CheckStatus::Fail),
            issue("warning.two", Severity::Low, CheckStatus::Warn),
            issue("passing.three", Severity::High, CheckStatus::Pass),
        ]);
        let requested_url = url::Url::parse(&baseline.url).unwrap();
        super::super::export::export_scan(dir.path(), &baseline, &requested_url).unwrap();

        let got = read_baseline_failing_ids(dir.path(), &requested_url)
            .expect("baseline should parse")
            .expect("baseline exists");
        assert_eq!(got, ids(&["failing.one", "warning.two"]));
    }

    #[test]
    fn a_malformed_scan_is_an_error_even_without_a_url_digest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let requested_url = url::Url::parse("https://example.com").unwrap();
        assert_eq!(
            read_baseline_failing_ids(dir.path(), &requested_url).unwrap(),
            None
        );
        super::super::saved_scan::write(dir.path(), "not json").unwrap();
        let error = read_baseline_failing_ids(dir.path(), &requested_url).unwrap_err();
        assert!(error.contains("Run `sitecmd scan`"));
    }
}
