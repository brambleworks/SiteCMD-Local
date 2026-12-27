use sitecmd_protocol::engine_abi::EngineInfo;

use crate::time::now_millis;

use super::arguments::{next_value, parse_fail_on};
#[cfg(test)]
use crate::cli::audit_suppressions::{apply_project_suppressions, issue_fingerprint};
use crate::cli::audit_suppressions::{
    apply_project_suppressions_at, IgnoredFinding, SuppressedAudit, SuppressionState,
};
use crate::core::audit::{
    artifact_uri, audit_with_interrupt_at, code_span, escape_terminal_text, format_report,
    AuditOptions, CodeIssue, CodeIssueView, CodeScanReportFormat, CodeScanReportView,
};
use crate::core::scan_types::Severity;
use std::fmt::Write as _;
use std::path::PathBuf;

const BASELINE_REPORT_LIMIT: u64 = sitecmd_engine_host::MODULE_ANSWER_LIMIT as u64;

const HELP_TEMPLATE: &str = concat!(
    "SiteCMD audit - Run Code Scan against a source checkout\n\n",
    "Usage:\n  sitecmd audit <path> [options]\n\n",
    "Reviewed findings can be suppressed through .sitecmd/config.json. JSON reports include occurrence fingerprints and suppression status.\n\n",
    "Options:\n",
    "  --format <FORMAT>      {formats} (default: summary)\n",
    "  --fail-on <SEVERITY>   Exit 1 when a critical, high, medium, or low finding meets the threshold\n",
    "  --output <PATH>        Write the report to a file instead of stdout\n",
    "  --baseline <PATH>      A previous --format json report; per-rule, per-file counts exclude known findings; lower counts report stale entries\n",
    "  --inspect-local-databases\n",
    "                         Opt in to local dotenv target discovery and read-only inspection of project SQLite and loopback PostgreSQL schemas\n",
    "  --help, -h             Show this help\n\n",
    "Exit codes:\n",
    "  0  Audit completed and no configured threshold was met\n",
    "  1  A finding met or exceeded --fail-on\n",
    "  2  Usage, scan, or output error\n\n",
    "Examples:\n",
    "  sitecmd audit .\n",
    "  sitecmd audit . --format review --output sitecmd-review.md\n",
    "  sitecmd audit . --inspect-local-databases\n",
    "  sitecmd audit . --format github --fail-on high\n",
    "  sitecmd audit . --format sarif --output sitecmd.sarif\n",
);

pub fn help() -> String {
    HELP_TEMPLATE.replace("{formats}", &format_names())
}

fn format_names() -> String {
    CodeScanReportFormat::ALL
        .iter()
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArgs {
    pub project_path: PathBuf,
    pub format: CodeScanReportFormat,
    pub fail_on: Option<Severity>,
    pub output: Option<PathBuf>,
    pub inspect_local_databases: bool,
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOutcome {
    pub rendered: String,
    pub threshold_failed: bool,
}

pub fn help_requested(args: &[String]) -> bool {
    args.iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<AuditArgs, String> {
    let mut args = args.into_iter();
    let mut project_path = None;
    let mut format = CodeScanReportFormat::Summary;
    let mut fail_on = None;
    let mut output = None;
    let mut inspect_local_databases = false;
    let mut baseline = None;

    while let Some(token) = args.next() {
        match token.as_str() {
            "--format" => {
                let value = next_value(&mut args, "--format")?;
                let name = match value.as_str() {
                    "md" => "markdown",
                    "gh" => "github",
                    name => name,
                };
                format = CodeScanReportFormat::ALL
                    .iter()
                    .find(|(_, candidate)| *candidate == name)
                    .map(|(format, _)| *format)
                    .ok_or_else(|| format!("--format must be one of {}.", format_names()))?;
            }
            "--fail-on" => {
                let value = next_value(&mut args, "--fail-on")?;
                fail_on = Some(parse_fail_on(&value)?);
            }
            "--output" => {
                output = Some(PathBuf::from(next_value(&mut args, "--output")?));
            }
            "--baseline" => {
                baseline = Some(PathBuf::from(next_value(&mut args, "--baseline")?));
            }
            "--inspect-local-databases" => {
                inspect_local_databases = true;
            }
            "--help" | "-h" => return Err("help requested".into()),
            value if !value.starts_with('-') && project_path.is_none() => {
                project_path = Some(PathBuf::from(token));
            }
            token => return Err(super::arguments::unexpected_argument(token)),
        }
    }

    Ok(AuditArgs {
        project_path: project_path.ok_or_else(|| "Missing project path".to_string())?,
        format,
        fail_on,
        output,
        inspect_local_databases,
        baseline,
    })
}

pub fn run_with_interrupt(
    args: &AuditArgs,
    interrupt: &super::engine::Interrupt,
) -> Result<AuditOutcome, String> {
    run_with_interrupt_at(
        args,
        super::output::OutputContext::current(),
        now_millis(),
        interrupt,
    )
}

#[cfg(test)]
fn run_with_output(
    args: &AuditArgs,
    context: super::output::OutputContext,
) -> Result<AuditOutcome, String> {
    run_with_output_at(args, context, now_millis())
}

#[cfg(any(test, feature = "test-support"))]
fn run_with_output_at(
    args: &AuditArgs,
    context: super::output::OutputContext,
    now_ms: i64,
) -> Result<AuditOutcome, String> {
    let result = run_with_interrupt_at(args, context, now_ms, &super::engine::Interrupt::new())?;
    if let Some(path) = &args.output {
        write_report(path, &result.rendered, &args.project_path)?;
    }
    Ok(result)
}

fn run_with_interrupt_at(
    args: &AuditArgs,
    context: super::output::OutputContext,
    now_ms: i64,
    interrupt: &super::engine::Interrupt,
) -> Result<AuditOutcome, String> {
    if let (Some(baseline), Some(output)) = (&args.baseline, &args.output) {
        if file_place(baseline).is_some_and(|baseline| file_place(output) == Some(baseline)) {
            return Err("--output cannot name the --baseline file. The next run would accept this run's new findings.".into());
        }
    }
    let mut baseline = match &args.baseline {
        Some(path) => read_baseline(path)?,
        None => Baseline::new(),
    };
    let report = audit_with_interrupt_at(
        &args.project_path,
        AuditOptions {
            inspect_local_databases: args.inspect_local_databases,
        },
        now_ms,
        interrupt,
    )
    .map_err(|error| escape_terminal_text(&format!("Code Scan audit failed: {error}")))?;
    let project_root = std::fs::canonicalize(&args.project_path).map_err(|error| {
        format!(
            "Could not resolve Code Scan project path {}: {error}",
            args.project_path.display()
        )
    })?;
    let audit = apply_project_suppressions_at(&project_root, report, now_ms)?;
    // A baseline must not outlive the date on which a suppression expires.
    for fingerprint in &audit.expired_fingerprints {
        baseline.remove(fingerprint);
    }
    let display_path = if args.project_path.is_absolute() {
        std::path::Path::new(".")
    } else {
        &args.project_path
    };
    let engine = sitecmd_engine_host::load()
        .map_err(|error| format!("Could not render Code Scan report: {error}"))?;
    let rendered = format_audit_report(
        &audit,
        engine.info(),
        display_path,
        args.format,
        &baseline,
        context.allows_local_details(args.output.is_some()),
    )
    .map_err(|error| format!("Could not render Code Scan report: {error}"))?;

    if interrupt.is_triggered() {
        return Err("Code scan cancelled.".into());
    }

    Ok(AuditOutcome {
        threshold_failed: args.fail_on.is_some_and(|severity| {
            audit
                .report
                .issues
                .iter()
                .zip(&audit.fingerprints)
                .any(|(issue, fingerprint)| {
                    issue.severity.sort_rank() <= severity.sort_rank()
                        && !accepts(&baseline, issue, fingerprint)
                })
        }),
        rendered,
    })
}

pub fn write_report(
    output_path: &std::path::Path,
    rendered: &str,
    project: &std::path::Path,
) -> Result<(), String> {
    super::export::write_report_file(output_path, rendered, Some(project)).map_err(|error| {
        format!("Could not write the report to the file named by --output: {error}")
    })
}

/// Accepted fingerprints with the severity that was accepted. A fingerprint counts findings of a
/// rule in a file, so without the severity a worse finding could take an accepted one's place.
type Baseline = std::collections::HashMap<String, Severity>;

fn accepts(baseline: &Baseline, issue: &CodeIssue, fingerprint: &str) -> bool {
    baseline
        .get(fingerprint)
        .is_some_and(|accepted| issue.severity.sort_rank() >= accepted.sort_rank())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaselineReport {
    fingerprint_version: String,
    issues: Vec<BaselineFinding>,
    ignored_findings: Vec<BaselineFinding>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaselineFinding {
    fingerprint: String,
    severity: Severity,
}

/// Where a path puts its file, without following a link that takes the file's place.
fn file_place(path: &std::path::Path) -> Option<(std::path::PathBuf, String)> {
    let name = crate::core::git::folded_path(path.file_name()?.as_encoded_bytes());
    Some((containing_folder(path).canonicalize().ok()?, name))
}

fn containing_folder(path: &std::path::Path) -> &std::path::Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
}

/// Findings from a previous `--format json` report, open or ignored.
fn read_baseline(path: &std::path::Path) -> Result<Baseline, String> {
    let parent = containing_folder(path);
    let name = path
        .file_name()
        .ok_or_else(|| "--baseline must name a file.".to_string())?;
    let contents = cap_std::fs::Dir::open_ambient_dir(parent, cap_std::ambient_authority())
        .and_then(|dir| {
            crate::core::safe_fs::read_bounded_text_in(
                &dir,
                std::path::Path::new(name),
                BASELINE_REPORT_LIMIT,
            )
        })
        .map_err(|error| format!("Could not read the file named by --baseline: {error}"))?;
    let regenerate = || {
        "The file named by --baseline uses an unsupported fingerprint scheme. To regenerate it, run `sitecmd audit . --format json` and save the result with --output.".to_string()
    };
    let report: BaselineReport = serde_json::from_str(&contents).map_err(|error| {
        if error.is_data() {
            return regenerate();
        }
        "The file named by --baseline is not a sitecmd audit JSON report.".into()
    })?;
    if report.fingerprint_version != crate::core::audit::fingerprints::SARIF_KEY {
        return Err(regenerate());
    }
    let mut baseline = Baseline::new();
    for finding in report.issues.into_iter().chain(report.ignored_findings) {
        let digest = finding
            .fingerprint
            .strip_prefix(crate::core::audit::fingerprints::PREFIX)
            .ok_or_else(regenerate)?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(regenerate());
        }
        baseline.insert(finding.fingerprint, finding.severity);
    }
    Ok(baseline)
}

fn format_audit_report(
    audit: &SuppressedAudit,
    rules: &EngineInfo,
    project_path: &std::path::Path,
    format: CodeScanReportFormat,
    baseline: &Baseline,
    local_summary: bool,
) -> Result<String, String> {
    let published;
    let audit = if local_summary && format == CodeScanReportFormat::Summary {
        audit
    } else {
        published = published_audit(audit, rules)?;
        &published
    };
    if format == CodeScanReportFormat::Json {
        return format_audit_json(audit, rules, baseline);
    }
    if format == CodeScanReportFormat::Sarif {
        return format_audit_sarif(audit, rules, baseline);
    }

    let mut rendered = format_report(&audit.report, rules, project_path, format)?;
    if audit.suppressions.is_empty() && baseline.is_empty() {
        return Ok(rendered);
    }

    if format != CodeScanReportFormat::Summary && !baseline.is_empty() {
        let stale = stale_baseline_count(audit, baseline);
        let _ = writeln!(rendered, "\nBaseline: {stale} stale entries");
    }
    match format {
        CodeScanReportFormat::Summary => {
            if !audit.suppressions.is_empty() {
                let _ = writeln!(
                    rendered,
                    "\nSuppressions: {} ignored | {} stale or expired",
                    audit.ignored_findings.len(),
                    audit.stale_suppression_count()
                );
                let open = audit.suppressions.iter();
                let open = open
                    .filter(|entry| entry.matcher.severity.is_none())
                    .count();
                if open > 0 {
                    let _ = writeln!(
                        rendered,
                        "Suppressions without `severity`: {open}. A worse finding can take the place of the one you reviewed."
                    );
                }
                append_text_suppression_details(&mut rendered, audit);
            }
            if !baseline.is_empty() {
                let baseline_count = audit
                    .report
                    .issues
                    .iter()
                    .zip(&audit.fingerprints)
                    .filter(|(issue, fingerprint)| accepts(baseline, issue, fingerprint))
                    .count();
                let _ = writeln!(
                    rendered,
                    "\nBaseline: {baseline_count} known finding(s) excluded from --fail-on; {} stale entries", stale_baseline_count(audit, baseline)
                );
            }
        }
        CodeScanReportFormat::Markdown | CodeScanReportFormat::Review => {
            if !audit.suppressions.is_empty() {
                let _ = writeln!(rendered, "\n## Suppressions");
                let _ = writeln!(
                    rendered,
                    "\n- Ignored findings: `{}`",
                    audit.ignored_findings.len()
                );
                let _ = writeln!(
                    rendered,
                    "- Stale or expired entries: `{}`",
                    audit.stale_suppression_count()
                );
                append_text_suppression_details(&mut rendered, audit);
            }
        }
        CodeScanReportFormat::Github => {
            if !audit.suppressions.is_empty() {
                let _ = writeln!(
                    rendered,
                    "::notice title=SiteCMD suppressions::{} finding(s) ignored; {} stale or expired suppression(s)",
                    audit.ignored_findings.len(),
                    audit.stale_suppression_count()
                );
            }
        }
        CodeScanReportFormat::Json => unreachable!("JSON returned above"),
        CodeScanReportFormat::Sarif => unreachable!("SARIF returned above"),
    }
    Ok(rendered)
}

fn published_audit(
    audit: &SuppressedAudit,
    rules: &EngineInfo,
) -> Result<SuppressedAudit, &'static str> {
    let mut ignored_findings = audit.ignored_findings.clone();
    for finding in &mut ignored_findings {
        finding.issue = crate::core::audit::published_issue(&finding.issue, rules)?;
        finding.reason = "Configured suppression.".into();
    }
    let mut suppressions = audit.suppressions.clone();
    for suppression in &mut suppressions {
        suppression.reason = "Configured suppression.".into();
    }
    Ok(SuppressedAudit {
        report: crate::core::audit::published_report(&audit.report, rules)?,
        fingerprints: audit.fingerprints.clone(),
        expired_fingerprints: audit.expired_fingerprints.clone(),
        retained_indices: audit.retained_indices.clone(),
        ignored_findings,
        suppressions,
    })
}

fn format_audit_sarif(
    audit: &SuppressedAudit,
    rules: &EngineInfo,
    baseline: &Baseline,
) -> Result<String, String> {
    let mut sarif: serde_json::Value = serde_json::from_str(&format_report(
        &audit.report,
        rules,
        std::path::Path::new("."),
        CodeScanReportFormat::Sarif,
    )?)
    .map_err(|error| format!("Could not parse SARIF report: {error}"))?;
    let results = sarif["runs"][0]["results"]
        .as_array_mut()
        .ok_or_else(|| "SARIF report has no results array".to_string())?;
    let known = audit.report.issues.iter().zip(&audit.fingerprints);
    for (result, (issue, fingerprint)) in results.iter_mut().zip(known) {
        let accepted = accepts(baseline, issue, fingerprint);
        result["baselineState"] = serde_json::Value::String(if accepted {
            "unchanged".into()
        } else {
            "new".into()
        });
        result["partialFingerprints"] = serde_json::json!({ "sitecmd/v3": fingerprint });
    }
    for finding in &audit.ignored_findings {
        results.push(serde_json::json!({
            "ruleId": finding.issue.check_id,
            "level": "note",
            "message": { "text": finding.issue.description },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": artifact_uri(&finding.issue.relative_path), "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": finding.issue.line.unwrap_or(1) }
            } }],
            "partialFingerprints": { "sitecmd/v3": finding.fingerprint },
            "suppressions": [{ "kind": "external", "justification": finding.reason }],
        }));
    }
    sarif["runs"][0]["properties"]["staleBaselineCount"] =
        serde_json::json!(stale_baseline_count(audit, baseline));
    crate::terminal_text::json_pretty(&sarif)
        .map_err(|error| format!("Could not serialize SARIF report: {error}"))
}

/// The JSON report is a CI artifact a project can commit, so the generating machine's checkout path never ships in it.
const LOCAL_CHECKOUT_PATH_FIELD: &str = "absolutePath";

fn format_audit_json(
    audit: &SuppressedAudit,
    rules: &EngineInfo,
    baseline: &Baseline,
) -> Result<String, String> {
    let mut value = serde_json::to_value(CodeScanReportView::new(&audit.report, rules)?)
        .map_err(|error| format!("Could not serialize code scan report: {error}"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "Could not serialize Code Scan report as an object".to_string())?;

    let mut baseline_count = 0usize;
    if let Some(issues) = object
        .get_mut("issues")
        .and_then(serde_json::Value::as_array_mut)
    {
        let known = audit.report.issues.iter().zip(&audit.fingerprints);
        for (value, (issue, fingerprint)) in issues.iter_mut().zip(known) {
            if let Some(issue_object) = value.as_object_mut() {
                issue_object.remove(LOCAL_CHECKOUT_PATH_FIELD);
                let in_baseline = accepts(baseline, issue, fingerprint);
                if in_baseline {
                    baseline_count += 1;
                }
                issue_object.insert(
                    "fingerprint".into(),
                    serde_json::Value::String(fingerprint.clone()),
                );
                issue_object.insert("inBaseline".into(), serde_json::Value::Bool(in_baseline));
            }
        }
    }

    object.insert(
        "fingerprintVersion".into(),
        serde_json::json!(crate::core::audit::fingerprints::SARIF_KEY),
    );
    object.insert(
        "staleBaselineCount".into(),
        serde_json::json!(stale_baseline_count(audit, baseline)),
    );
    object.insert("baselineCount".into(), serde_json::json!(baseline_count));
    object.insert(
        "ignoredCount".into(),
        serde_json::json!(audit.ignored_findings.len()),
    );
    object.insert(
        "staleSuppressionCount".into(),
        serde_json::json!(audit.stale_suppression_count()),
    );
    object.insert(
        "ignoredFindings".into(),
        serde_json::Value::Array(
            audit
                .ignored_findings
                .iter()
                .map(|finding| ignored_finding_json(finding, rules))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    );
    object.insert(
        "suppressions".into(),
        serde_json::to_value(&audit.suppressions)
            .map_err(|error| format!("Could not serialize Code Scan suppressions: {error}"))?,
    );
    crate::terminal_text::json_pretty(&value)
        .map_err(|error| format!("Could not serialize code scan report: {error}"))
}

fn ignored_finding_json(
    finding: &IgnoredFinding,
    rules: &EngineInfo,
) -> Result<serde_json::Value, String> {
    let mut value = serde_json::to_value(CodeIssueView::new(&finding.issue, rules)?)
        .map_err(|error| format!("Could not serialize ignored Code Scan finding: {error}"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "Could not serialize ignored Code Scan finding as an object".to_string())?;
    object.remove(LOCAL_CHECKOUT_PATH_FIELD);
    object.insert(
        "fingerprint".into(),
        serde_json::Value::String(finding.fingerprint.clone()),
    );
    object.insert(
        "reason".into(),
        serde_json::Value::String(finding.reason.clone()),
    );
    object.insert(
        "expires".into(),
        finding
            .expires
            .clone()
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "suppressionIndex".into(),
        serde_json::json!(finding.suppression_index + 1),
    );
    Ok(value)
}

fn stale_baseline_count(audit: &SuppressedAudit, baseline: &Baseline) -> usize {
    let current: std::collections::HashSet<_> = audit
        .fingerprints
        .iter()
        .chain(
            audit
                .ignored_findings
                .iter()
                .map(|finding| &finding.fingerprint),
        )
        .collect();
    baseline
        .keys()
        .filter(|fingerprint| !current.contains(fingerprint))
        .count()
}

fn append_text_suppression_details(rendered: &mut String, audit: &SuppressedAudit) {
    for finding in &audit.ignored_findings {
        let _ = writeln!(
            rendered,
            "- Ignored `{}` in {} ({}) - {}",
            finding.issue.check_id,
            code_span(&finding.issue.relative_path),
            finding.fingerprint,
            escape_terminal_text(&finding.reason)
        );
    }
    for (index, suppression) in audit.suppressions.iter().enumerate() {
        if suppression.state == SuppressionState::Active {
            continue;
        }
        let _ = writeln!(
            rendered,
            "- Suppression {} is {:?}: {}",
            index + 1,
            suppression.state,
            escape_terminal_text(&suppression.reason)
        );
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "audit_database_tests.rs"]
mod database_tests;

#[cfg(test)]
#[path = "publication_tests.rs"]
mod publication_tests;

#[cfg(test)]
#[path = "publication_regressions.rs"]
mod publication_regressions;

#[cfg(feature = "test-support")]
pub fn run_audit_with_output(
    args: &AuditArgs,
    terminal: bool,
    ci: bool,
) -> Result<AuditOutcome, String> {
    run_with_output_at(
        args,
        super::output::OutputContext { terminal, ci },
        now_millis(),
    )
}
