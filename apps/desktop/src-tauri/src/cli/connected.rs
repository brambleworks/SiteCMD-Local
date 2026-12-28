//! Audit a checkout and grade connected evidence against the site baseline.

use crate::time::now_millis;

use std::io::Write;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
use sitecmd_protocol::coverage::ScanCoverageManifest;
use sitecmd_protocol::sync::{wire::CommitSha, CodeSnapshot, ProjectFingerprintKey, WireCoverage};
use zeroize::Zeroizing;

use crate::connected_export::{validate_env_name, ExportSource, ImportedSiteConnection};
use crate::connected_service::ConnectedServiceClient;
use crate::connected_snapshot::{build_code_snapshot, ObservedOccurrence};
use crate::constants::CONNECT_REFUSED_FILE_DISPLAY_LIMIT;
use crate::core::audit::{connected_audit_at, coverage_notes, CoverageNotes};
use crate::core::code_provenance::CodeCheckoutProvenance;
use crate::core::normalized_scan::code_coverage;

use super::{connect_repo, settle, ConnectStop};
use crate::terminal_text::clean_service_text;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateArgs {
    pub connection_export: ExportSource,
    pub token_env: String,
    pub project_path: Option<PathBuf>,
    pub threshold: String,
    pub strict: bool,
    /// Where to write `verdict=` and `new=` lines for a workflow to read, so
    /// it never parses the printed summary.
    pub outputs: Option<PathBuf>,
}

pub(super) struct CheckoutSuppressions {
    pub ignored_findings: usize,
    pub stale_suppressions: usize,
    pub configured_suppressions: usize,
}

impl CheckoutSuppressions {
    pub fn notice(&self) -> Option<String> {
        (self.configured_suppressions > 0).then(|| {
            format!(
                "Local suppressions: {} finding(s) ignored; {} stale or expired suppression(s).",
                self.ignored_findings, self.stale_suppressions
            )
        })
    }
}

impl CheckoutAudit {
    pub(super) fn notice(&self) -> Option<String> {
        let skipped = self.coverage_notes.skipped_note.as_deref();
        let notes: Vec<_> = self
            .suppressions
            .notice()
            .into_iter()
            .chain(skipped.map(clean_gate_text))
            .collect();
        (!notes.is_empty()).then(|| notes.join("\n"))
    }

    pub(super) fn write_coverage_notice(
        &self,
        coverage: &WireCoverage,
        stderr: &mut impl Write,
    ) -> Result<(), String> {
        if coverage.complete {
            return Ok(());
        }
        let notes = &self.coverage_notes;
        let message = if notes.file_count > 0 {
            let (noun, pronoun) = if notes.file_count == 1 {
                ("file", "it")
            } else {
                ("files", "them")
            };
            format!(
                "Code Scan skipped {} {noun} ({}), so SiteCMD can't confirm fixes in {pronoun}. Run sitecmd audit --format json to list {pronoun}.",
                notes.file_count, notes.file_reasons
            )
        } else if notes.rule_note.is_some() {
            "Code Scan couldn't finish analyzing the rules. Run sitecmd audit --format json for details.".into()
        } else {
            "SiteCMD couldn't encode the evidence for the SiteCMD service. Run sitecmd audit --format json to review the findings locally.".into()
        };
        writeln!(stderr, "{message}")
            .and_then(|()| stderr.flush())
            .map_err(|_| "could not display Code Scan coverage".into())
    }
}

/// Evaluate a checkout candidate without mutating connected site state.
pub async fn run_gate(args: GateArgs) -> Result<(u8, String), String> {
    run_gate_with(
        args,
        ConnectedServiceClient::configured,
        &mut std::io::stderr(),
    )
    .await
}

/// `run_gate` through the client `connect` builds from the CI token, which is
/// what lets the wire tests point it at a local double.
pub(super) async fn run_gate_with(
    args: GateArgs,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
    stderr: &mut impl Write,
) -> Result<(u8, String), String> {
    let outputs = args.outputs.clone();
    let project = args.project_path.clone();
    let outcome = gate(args, connect, stderr).await;
    if let Some(outputs) = &outputs {
        // The workflow reads the verdict here rather than from the summary
        // printed for people, and a gate that could not run names none.
        let signal = match &outcome {
            Ok(graded) => Some((
                if graded.failed { "fail" } else { "pass" },
                graded.new,
                if graded.complete {
                    "complete"
                } else {
                    "incomplete"
                },
            )),
            Err(ConnectStop::AccountInactive { .. }) => Some(("inactive", 0, "")),
            Err(ConnectStop::Failed(_)) => None,
        };
        if let Some((verdict, new, coverage)) = signal {
            let contents = format!("verdict={verdict}\nnew={new}\ncoverage={coverage}\n");
            super::export::write_report_file(outputs, contents, project.as_deref())
                .map_err(|error| format!("Could not write the file named by --outputs: {error}"))?;
        }
    }
    settle(
        outcome.map(|graded| (u8::from(graded.failed), graded.summary)),
        |notice| (0, notice),
    )
}

/// The verdict the gate door gave, as the command reports it.
struct Graded {
    failed: bool,
    new: u32,
    complete: bool,
    summary: String,
}

async fn gate(
    args: GateArgs,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
    stderr: &mut impl Write,
) -> Result<Graded, ConnectStop> {
    let connection = args.connection_export.open()?;
    let token = read_ci_token(&args.token_env)?;
    let root = checkout_root(args.project_path.as_deref())?;
    let audit = audit_checkout(&root)?;
    let snapshot = build_candidate_snapshot(&connection, &audit, None)?;
    let client = connect(token.trim())?;
    audit.write_coverage_notice(&snapshot.coverage, stderr)?;
    let complete = snapshot.coverage.complete;
    let verdict = client
        .gate(
            &connection.site_id,
            &crate::connected_service::GateRequest {
                policy: crate::connected_service::GatePolicy {
                    severity_threshold: args.threshold.as_str().try_into()?,
                    strict_detector_changes: args.strict,
                },
                schema_version: sitecmd_protocol::sync::SCHEMA_VERSION,
                site_id: connection.site_id.as_str().try_into()?,
                snapshot,
            },
            |delay| Box::pin(tokio::time::sleep(delay)),
        )
        .await
        .map_err(|error| ConnectStop::refused(&error, ToString::to_string).ungraded())?;
    let mut summary = render_verdict(&verdict);
    if let Some(notice) = audit.notice() {
        summary.push('\n');
        summary.push_str(&notice);
    }
    Ok(Graded {
        failed: verdict.failed(),
        new: verdict.counts.new,
        complete,
        summary,
    })
}

pub(super) fn read_ci_token(variable: &str) -> Result<Zeroizing<String>, String> {
    validate_env_name(variable, "--token-env")?;
    let label = if variable == "SITECMD_CI_TOKEN" {
        "SITECMD_CI_TOKEN"
    } else {
        "the variable named by --token-env"
    };
    let value = Zeroizing::new(
        std::env::var(variable)
            .map_err(|_| format!("Set {label} to the CI token for this site."))?,
    );
    if value.trim().is_empty() {
        return Err(format!("The CI token in {label} is empty."));
    }
    Ok(value)
}

pub(super) fn checkout_root(project_path: Option<&Path>) -> Result<PathBuf, String> {
    let path = match project_path {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir()
            .map_err(|error| format!("could not read the working directory: {error}"))?,
    };
    let directory = path
        .canonicalize()
        .map_err(|error| format!("cannot resolve project path: {error}"))?;
    let root = connect_repo::repository_root(&directory).map_err(|error| match error {
        connect_repo::RepositoryRootError::Unavailable =>
            "Run this from a checkout of the site's repository.",
        connect_repo::RepositoryRootError::OwnershipRefused =>
            "Git refused to read this checkout because it belongs to another user. Run SiteCMD as the checkout's owner.",
    })?;
    if project_path.is_some() && directory != root {
        return Err(
            "Run this from the repository root. The site's baseline covers the whole repository."
                .into(),
        );
    }
    Ok(root)
}

pub(super) struct CheckoutAudit {
    pub(super) observed_at: Timestamp,
    occurrences: Vec<ObservedOccurrence>,
    provenance: CodeCheckoutProvenance,
    coverage: ScanCoverageManifest,
    pub(super) coverage_notes: CoverageNotes,
    pub(super) refused_files: Vec<CodeScanCoverageEntry>,
    pub(super) suppressions: CheckoutSuppressions,
}

pub(super) fn audit_checkout(root: &Path) -> Result<CheckoutAudit, String> {
    let display = root.to_string_lossy();
    let before = CodeCheckoutProvenance::capture(&display);
    let started = std::time::Instant::now();
    let now_ms = now_millis();
    let (wire, report) = connected_audit_at(root, now_ms).map_err(|error| error.to_string())?;
    let engine = sitecmd_engine_host::load().map_err(|error| error.to_string())?;
    let audit = super::audit_suppressions::apply_project_suppressions_at(root, report, now_ms)?;
    let occurrences =
        super::connected_submit::submission_observations(&wire, &audit, engine.info())?;
    let provenance = before.confirm_unchanged(CodeCheckoutProvenance::capture(&display));
    let observed_at =
        Timestamp::from_millisecond(now_ms.saturating_add(started.elapsed().as_millis() as i64))
            .map_err(|error| error.to_string())?;
    let suppressions = CheckoutSuppressions {
        ignored_findings: audit.ignored_findings.len(),
        stale_suppressions: audit.stale_suppression_count(),
        configured_suppressions: audit.suppressions.len(),
    };
    Ok(CheckoutAudit {
        observed_at,
        occurrences,
        provenance,
        coverage: code_coverage(engine.info(), &audit.report),
        coverage_notes: coverage_notes(&audit.report),
        refused_files: audit
            .report
            .coverage
            .into_iter()
            .take(CONNECT_REFUSED_FILE_DISPLAY_LIMIT)
            .collect(),
        suppressions,
    })
}

/// Build a wire snapshot from the audited checkout and an optional deployed commit.
pub(super) fn build_candidate_snapshot(
    connection: &ImportedSiteConnection,
    audit: &CheckoutAudit,
    deployed_commit: Option<&CommitSha>,
) -> Result<CodeSnapshot, String> {
    build_code_snapshot(
        audit.observed_at,
        &audit.provenance,
        deployed_commit,
        &audit.occurrences,
        &ProjectFingerprintKey::from_bytes(connection.fingerprint_key),
        connection.fingerprint_key_version,
        audit.coverage.clone(),
    )
}

fn clean_gate_text(text: &str) -> String {
    let mut text = clean_service_text(text);
    let mut previous_was_backtick = false;
    text.retain(|ch| {
        let is_backtick = ch == '`';
        let keep = !is_backtick || !previous_was_backtick;
        previous_was_backtick = is_backtick;
        keep
    });
    text
}

/// CI-native output: counts, the threshold that produced the verdict, and the
/// identities. No evidence, because the service sent none and the gate is not
/// a way to read a site's findings from a runner.
fn render_verdict(verdict: &crate::connected_service::GateVerdict) -> String {
    let mut lines = vec![format!(
        "{}: {} new finding(s), {} at or above {}, {} warned",
        if verdict.failed() { "FAIL" } else { "PASS" },
        verdict.counts.new,
        verdict.counts.failing,
        verdict.threshold,
        verdict.counts.warned,
    )];
    for finding in &verdict.new_findings {
        let suffix = finding
            .warned_because
            .as_deref()
            .map(|reason| format!(" (warned: {})", clean_gate_text(reason)))
            .unwrap_or_default();
        lines.push(format!(
            "  {} {} {}{}",
            finding.severity,
            clean_gate_text(&finding.check),
            clean_gate_text(&finding.identity),
            suffix
        ));
    }
    for warning in &verdict.warnings {
        lines.push(format!("  note: {}", clean_gate_text(warning)));
    }
    lines.join("\n")
}

#[cfg(feature = "test-support")]
pub struct CheckoutSuppressionCounts {
    pub ignored_findings: usize,
    pub stale_suppressions: usize,
    pub configured_suppressions: usize,
}

#[cfg(feature = "test-support")]
pub fn audit_checkout_snapshot(
    connection: &ImportedSiteConnection,
    path: &std::path::Path,
) -> Result<
    (
        sitecmd_protocol::sync::CodeSnapshot,
        CheckoutSuppressionCounts,
    ),
    String,
> {
    let root = checkout_root(Some(path))?;
    let audit = audit_checkout(&root)?;
    let snapshot = build_candidate_snapshot(connection, &audit, None)?;
    let counts = CheckoutSuppressionCounts {
        ignored_findings: audit.suppressions.ignored_findings,
        stale_suppressions: audit.suppressions.stale_suppressions,
        configured_suppressions: audit.suppressions.configured_suppressions,
    };
    Ok((snapshot, counts))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::cli::test_support::{clean_checkout, exported_site, through};
    use crate::connected_service::test_double::{
        request_line, respond_in_sequence, ACCOUNT_INACTIVE_PROBLEM, ENTITLEMENT_SUSPENDED_PROBLEM,
    };
    use crate::connected_service::ACCOUNT_INACTIVE_GATE_NOTICE;

    const GATE_SITE_ID: &str = "site_cli_gate";

    #[test]
    fn incomplete_rules_or_encoding_coverage_does_not_claim_files_were_skipped() {
        use sitecmd_protocol::coverage::ScanCoverageKind;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("package.json"), "{}\n").unwrap();
        let mut audit = audit_checkout(root.path()).unwrap();
        let coverage = WireCoverage {
            kind: ScanCoverageKind::Project,
            complete: false,
            routes: vec![],
            checks: vec![],
            exceptions: vec![],
        };
        let messages = [Some("incomplete rules".into()), None].map(|rule_note| {
            audit.coverage_notes.rule_note = rule_note;
            let mut stderr = Vec::new();
            audit.write_coverage_notice(&coverage, &mut stderr).unwrap();
            String::from_utf8(stderr).unwrap()
        });
        assert_eq!(
            messages,
            [
                "Code Scan couldn't finish analyzing the rules. Run sitecmd audit --format json for details.\n",
                "SiteCMD couldn't encode the evidence for the SiteCMD service. Run sitecmd audit --format json to review the findings locally.\n",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn checkout_root_reports_git_ownership_refusal() {
        use std::os::unix::fs::PermissionsExt;

        const CHILD: &str = "SITECMD_TEST_GIT_ROOT_REFUSAL";
        if let Ok(expected) = std::env::var(CHILD) {
            assert_eq!(checkout_root(None).unwrap_err(), expected);
            return;
        }
        let workspace = tempfile::tempdir().unwrap();
        let git = workspace.path().join("git");
        for (diagnostic, expected) in [
            (
                "fatal: detected dubious ownership in repository at '/workspace/repo'",
                "Git refused to read this checkout because it belongs to another user. Run SiteCMD as the checkout's owner.",
            ),
            (
                "fatal: not a git repository (or any of the parent directories): .git",
                "Run this from a checkout of the site's repository.",
            ),
        ] {
            std::fs::write(&git, format!("#!/bin/sh\nprintf '%s\\n' \"{diagnostic}\" >&2\nexit 128\n")).unwrap();
            std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o700)).unwrap();
            let (_, module) = module_path!().split_once("::").unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &format!("{module}::checkout_root_reports_git_ownership_refusal")])
                .env(CHILD, expected)
                .env("PATH", workspace.path())
                .current_dir(workspace.path())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            assert!(stdout.contains("1 passed"), "{stdout}");
        }
    }

    fn gate_args(
        workspace: &std::path::Path,
        variable_prefix: &str,
        project_path: PathBuf,
    ) -> GateArgs {
        let (connection_export, token_env) =
            exported_site(workspace, GATE_SITE_ID, variable_prefix);
        GateArgs {
            connection_export,
            token_env,
            project_path: Some(project_path),
            threshold: "high".into(),
            strict: false,
            outputs: Some(workspace.join("outputs.txt")),
        }
    }

    /// A verdict as the gate door answers one, naming its new findings.
    fn gate_verdict(verdict: &str, new: u32) -> Value {
        serde_json::json!({
            "verdict": verdict,
            "threshold": "high",
            "counts": { "new": new, "failing": if verdict == "fail" { new } else { 0 }, "warned": 0 },
            "new_findings": [],
            "warnings": [],
        })
    }

    fn written_outputs(workspace: &std::path::Path) -> Option<String> {
        std::fs::read_to_string(workspace.join("outputs.txt")).ok()
    }

    #[tokio::test]
    async fn a_graded_gate_writes_its_result_and_coverage_for_the_workflow() {
        // Bug: No output told a workflow that the gate passed without reading every file.
        let (_repo, root, _head) = clean_checkout();
        for (verdict, new, code, coverage) in
            [("fail", 2, 1, "complete"), ("pass", 0, 0, "incomplete")]
        {
            if coverage == "incomplete" {
                std::fs::write(root.join("unread.ts"), "let a = 1;\0").unwrap();
            }
            let workspace = tempfile::tempdir().expect("workspace");
            let args = gate_args(
                workspace.path(),
                &format!("SITECMD_TEST_GATE_{}", verdict.to_uppercase()),
                root.clone(),
            );
            let (origin, _captured) =
                respond_in_sequence(vec![(gate_verdict(verdict, new).to_string(), "200 OK")]).await;

            let (exit, _summary) = run_gate_with(args, through(&origin), &mut std::io::sink())
                .await
                .expect("a graded gate");

            assert_eq!(exit, code, "{verdict}");
            assert_eq!(
                written_outputs(workspace.path()).as_deref(),
                Some(format!("verdict={verdict}\nnew={new}\ncoverage={coverage}\n").as_str())
            );
        }
    }

    #[tokio::test]
    async fn gate_output_write_failure_does_not_echo_the_supplied_path() {
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let mut args = gate_args(workspace.path(), "SITECMD_TEST_GATE_OUTPUT_ERROR", root);
        std::fs::write(workspace.path().join("synthetic-key-fixture"), "").unwrap();
        args.outputs = Some(workspace.path().join("synthetic-key-fixture/outputs"));
        let (origin, _captured) =
            respond_in_sequence(vec![(gate_verdict("pass", 0).to_string(), "200 OK")]).await;

        let error = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .unwrap_err();
        assert!(!error.contains("synthetic-key-fixture"));
        assert!(error.contains("--outputs"), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gate_refuses_a_linked_outputs_file() {
        // Bug: A link committed under the workflow's --outputs name had its target overwritten.
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let target = workspace.path().join("profile");
        std::fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink(&target, workspace.path().join("outputs.txt")).unwrap();
        let args = gate_args(workspace.path(), "SITECMD_TEST_GATE_LINKED_OUTPUTS", root);
        let response = gate_verdict("pass", 0).to_string();
        let (origin, _captured) = respond_in_sequence(vec![(response, "200 OK")]).await;

        let error = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
        assert_eq!(std::fs::read_to_string(target).unwrap(), "original");
    }

    #[test]
    fn the_gate_summary_names_committed_paths_that_no_rule_read() {
        // Bug: The gate passed code in a committed `build` folder without a word about it.
        let (_repo, root, _head) = clean_checkout();
        let mut audit = audit_checkout(&root).unwrap();
        assert_eq!(audit.notice(), None);
        audit.coverage_notes.skipped_note = Some("skipped: app/```build".into());
        assert_eq!(audit.notice().as_deref(), Some("skipped: app/`build"));
    }

    async fn assert_gate_refuses_malformed_response(variable_prefix: &str, response: Value) {
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = gate_args(workspace.path(), variable_prefix, root);
        let outputs = args.outputs.clone().unwrap();
        let (origin, _captured) = respond_in_sequence(vec![(response.to_string(), "200 OK")]).await;

        let result = run_gate_with(args, through(&origin), &mut std::io::sink()).await;

        // The CLI exits 2 when the runtime returns an error.
        let exit = result.as_ref().map_or(2, |(code, _)| *code);
        assert_eq!((exit, outputs.exists()), (2, false), "{result:?}");
        assert!(result
            .unwrap_err()
            .starts_with("connected service malformed_response:"));
    }

    #[tokio::test]
    async fn gate_refuses_an_unknown_verdict() {
        assert_gate_refuses_malformed_response(
            "SITECMD_TEST_GATE_UNKNOWN_VERDICT",
            gate_verdict("error", 0),
        )
        .await;
    }

    #[tokio::test]
    async fn gate_refuses_a_spoofed_finding_severity() {
        let mut response = gate_verdict("pass", 1);
        response["new_findings"] = serde_json::json!([{
            "severity": "::error file=x::spoof",
            "check": "check-id",
            "identity": "finding-id",
        }]);
        assert_gate_refuses_malformed_response("SITECMD_TEST_GATE_SPOOFED_SEVERITY", response)
            .await;
    }

    #[tokio::test]
    async fn gate_refuses_an_unknown_threshold() {
        let mut response = gate_verdict("pass", 0);
        response["threshold"] = "unknown".into();
        assert_gate_refuses_malformed_response("SITECMD_TEST_GATE_UNKNOWN_THRESHOLD", response)
            .await;
    }

    #[tokio::test]
    async fn gate_summary_strips_controls_and_collapses_split_backtick_runs() {
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = gate_args(workspace.path(), "SITECMD_TEST_GATE_SUMMARY", root);
        let response = serde_json::json!({
            "verdict": "pass",
            "threshold": "high",
            "counts": { "new": 1, "failing": 0, "warned": 1 },
            "new_findings": [{
                "severity": "low",
                "check": "check`\r`\n`id",
                "identity": "id\u{7}entity",
                "warned_because": "uncer\ntain``",
            }],
            "warnings": ["ok\n::error file=x::spoof ##[error]spoof"],
        });
        let (origin, _captured) = respond_in_sequence(vec![(response.to_string(), "200 OK")]).await;

        let (exit, summary) = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .unwrap();

        assert_eq!(exit, 0);
        let has_workflow_command = summary
            .lines()
            .any(|line| line.trim_start().starts_with("::"));
        let has_workflow_command = has_workflow_command || summary.contains("##[");
        let has_code_fence = summary.contains("```");
        assert_eq!(
            (has_workflow_command, has_code_fence),
            (false, false),
            "{summary}"
        );
        assert_eq!(
            summary,
            concat!(
                "PASS: 1 new finding(s), 0 at or above high, 1 warned\n",
                "  low check`id identity (warned: uncertain`)\n",
                "  note: ok: :error file=x: :spoof ## [error]spoof"
            )
        );
    }

    #[tokio::test]
    async fn gate_sends_the_checkout_snapshot_with_unknown_basis() {
        let (_repo, root, head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = gate_args(workspace.path(), "SITECMD_TEST_GATE_SNAPSHOT", root);
        let (origin, captured) =
            respond_in_sequence(vec![(gate_verdict("pass", 0).to_string(), "200 OK")]).await;

        assert_eq!(
            run_gate_with(args, through(&origin), &mut std::io::sink())
                .await
                .unwrap()
                .0,
            0
        );
        let request = captured.await.unwrap();
        let (_, body) = request[0].split_once("\r\n\r\n").unwrap();
        let payload: Value = serde_json::from_str(body).unwrap();
        assert_eq!(payload["snapshot"]["code_basis"]["commit_sha"], head);
        assert_eq!(payload["snapshot"]["code_basis"]["kind"], "unknown");
        assert_eq!(payload["snapshot"]["based_on_event_sequence"], 0);
    }

    #[tokio::test]
    async fn gate_from_a_subfolder_audits_the_repository_root() {
        const CHILD: &str = "SITECMD_TEST_GATE_SUBFOLDER_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let (_repo, root, _) = clean_checkout();
            let subfolder = root.join("subfolder");
            std::fs::create_dir(&subfolder).unwrap();
            std::fs::copy(root.join("package.json"), subfolder.join("package.json")).unwrap();
            std::fs::create_dir(root.join(".sitecmd")).unwrap();
            std::fs::write(
                root.join(".sitecmd/config.json"),
                serde_json::json!({
                    "version": 1, "url": "https://example.com", "name": "Gate fixture",
                    "code_scan": {"suppressions": [{
                        "match": {"path": "absent.js"},
                        "reason": "Fixture for repository-level configuration."
                    }]}
                })
                .to_string(),
            )
            .unwrap();
            let (_, module) = module_path!().split_once("::").unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("{module}::gate_from_a_subfolder_audits_the_repository_root"),
                ])
                .env(CHILD, "1")
                .current_dir(subfolder)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let workspace = tempfile::tempdir().unwrap();
        let args = GateArgs {
            project_path: None,
            ..gate_args(
                workspace.path(),
                "SITECMD_TEST_GATE_SUBFOLDER",
                std::env::current_dir().unwrap(),
            )
        };
        let (origin, captured) =
            respond_in_sequence(vec![(gate_verdict("pass", 0).to_string(), "200 OK")]).await;
        let (status, summary) = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .unwrap();
        assert_eq!(status, 0);
        assert!(
            summary.contains("1 stale or expired suppression(s)."),
            "{summary}"
        );
        captured.await.unwrap();
    }

    #[tokio::test]
    async fn a_gate_for_an_inactive_account_exits_zero_saying_nothing_was_graded() {
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().expect("workspace");
        let args = gate_args(workspace.path(), "SITECMD_TEST_GATE_INACTIVE", root);
        let (origin, captured) =
            respond_in_sequence(vec![(ACCOUNT_INACTIVE_PROBLEM.into(), "403 Forbidden")]).await;

        let (code, output) = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .expect("an inactive account is not a failure");

        assert_eq!(code, 0);
        // The gate records nothing even for an active account, so its
        // sentence says what did not happen: grading.
        assert!(output.starts_with(ACCOUNT_INACTIVE_GATE_NOTICE), "{output}");
        // Its own verdict, so a workflow never reads a gate that did not run
        // as a pass; nothing was graded, so nothing was new.
        assert_eq!(
            written_outputs(workspace.path()).as_deref(),
            Some("verdict=inactive\nnew=0\ncoverage=\n")
        );
        let requests = captured.await.expect("capture");
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(
            request_line(&requests[0]),
            "POST /v1/sites/site_cli_gate/gate HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn a_suspended_subscription_still_fails_the_gate() {
        let (_repo, root, _head) = clean_checkout();
        let workspace = tempfile::tempdir().expect("workspace");
        let args = gate_args(workspace.path(), "SITECMD_TEST_GATE_SUSPENDED", root);
        let (origin, _captured) = respond_in_sequence(vec![(
            ENTITLEMENT_SUSPENDED_PROBLEM.into(),
            "403 Forbidden",
        )])
        .await;

        let error = run_gate_with(args, through(&origin), &mut std::io::sink())
            .await
            .expect_err("a suspended subscription still fails the gate");

        assert!(
            error.starts_with("connected service entitlement_suspended:"),
            "{error}"
        );
        // A gate that could not run leaves no verdict for the workflow to read.
        assert_eq!(written_outputs(workspace.path()), None);
    }
}
