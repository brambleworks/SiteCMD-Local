use super::project_listing::{list_project_until, ProjectListing};
use crate::constants::CODE_SCAN_MAX_TEXT_BYTES;
use crate::time::now_millis;
pub(crate) use session_host::report::{
    resolved_issue_id, INCONSISTENT_CODE_RULE, UNKNOWN_CODE_RULE,
};
use sitecmd_engine_host::Interrupt;
use sitecmd_protocol::engine_abi::{AuditReport, CodeRuleInfo, EngineInfo};
use sitecmd_protocol::vocab::Category;

use std::path::Path;

pub(super) use deadline::AuditDeadline;

mod deadline;
pub(crate) mod fingerprints;
mod publication;
mod report_format;
mod report_views;
mod unread_sources;

pub(crate) use publication::{published_issue, published_report};
pub use report_format::format_report;
pub(crate) use report_format::{
    artifact_uri, code_span, coverage_notes, escape_terminal_text, CoverageNotes,
};
pub use report_views::CodeScanReportFormat;
pub(crate) use report_views::{CodeIssueView, CodeScanReportView};
pub use sitecmd_protocol::code_domain::CodeScanDomain;
pub use sitecmd_protocol::code_scan::{CodeIssue, CodeScanError, CodeScanReport};
pub use sitecmd_protocol::identity::{code_producer_rule_id, validate_canonical_check_id};

fn rule_for_issue<'a>(
    issue: &CodeIssue,
    rules: &'a EngineInfo,
) -> Result<&'a CodeRuleInfo, &'static str> {
    rules
        .code_rule(code_producer_rule_id(&issue.id))
        .ok_or(UNKNOWN_CODE_RULE)
}

/// The domain of the issue's rule in the module.
pub fn code_issue_domain(
    issue: &CodeIssue,
    rules: &EngineInfo,
) -> Result<CodeScanDomain, &'static str> {
    Ok(rule_for_issue(issue, rules)?.domain)
}

/// The product category of the issue's rule in the module.
pub fn code_issue_category(
    issue: &CodeIssue,
    rules: &EngineInfo,
) -> Result<Category, &'static str> {
    Ok(rule_for_issue(issue, rules)?.category)
}

pub(super) mod audit_session;
pub(super) mod session_host;

/// Explicitly authorized Code Scan behaviors that go beyond static file
/// analysis. The default remains entirely filesystem-local and never opens a
/// project database connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditOptions {
    pub inspect_local_databases: bool,
}

#[tracing::instrument(skip(root))]
pub fn audit_project(root: &Path, options: AuditOptions) -> Result<CodeScanReport, String> {
    audit_with_interrupt_at(root, options, now_millis(), &Interrupt::new())
        .map_err(|error| error.to_string())
}

#[cfg(feature = "test-support")]
pub(super) fn audit_project_with_text_budget(
    root: &Path,
    options: AuditOptions,
    now_ms: i64,
    interrupt: &Interrupt,
    max_text_bytes: u64,
) -> Result<CodeScanReport, CodeScanError> {
    let (result, listing) = run_module_audit(
        root,
        options,
        now_ms,
        interrupt,
        max_text_bytes,
        &mut |_| {},
    )?;
    native_module_report(result, &listing, now_ms)
}

#[cfg(test)]
pub(crate) fn audit_observing_files(
    root: &Path,
    mut handed_file: impl FnMut(&[u8]),
) -> Result<CodeScanReport, String> {
    let now_ms = now_millis();
    let (result, listing) = run_module_audit(
        root,
        AuditOptions::default(),
        now_ms,
        &Interrupt::new(),
        CODE_SCAN_MAX_TEXT_BYTES,
        &mut handed_file,
    )
    .map_err(|error| error.to_string())?;
    native_module_report(result, &listing, now_ms).map_err(|error| error.to_string())
}

fn native_module_report(
    result: session_host::SessionReport,
    listing: &ProjectListing,
    now_ms: i64,
) -> Result<CodeScanReport, CodeScanError> {
    let engine = sitecmd_engine_host::load().map_err(audit_session::engine_error)?;
    session_host::report::native_report(result, listing, now_ms, engine.info())
        .map_err(audit_session::scan_error)
}

fn run_module_audit(
    root: &Path,
    options: AuditOptions,
    now_ms: i64,
    interrupt: &Interrupt,
    max_text_bytes: u64,
    handed_file: &mut dyn FnMut(&[u8]),
) -> Result<(session_host::SessionReport, ProjectListing), CodeScanError> {
    let deadline = AuditDeadline::from_env()?;
    if !root.is_dir() {
        return Err(CodeScanError::Failed(
            "Project path is not a valid directory".into(),
        ));
    }
    if interrupt.is_triggered() {
        return Err(CodeScanError::Cancelled);
    }
    let listing = list_project_until(root, &|| interrupt.is_triggered() || deadline.is_elapsed());
    if interrupt.is_triggered() {
        return Err(CodeScanError::Cancelled);
    }
    deadline.check()?;
    let listing = listing.map_err(|error| error.to_string())?;
    let inputs = super::engine_facts::session_request(
        &listing,
        options.inspect_local_databases,
        now_ms,
        &|| interrupt.is_triggered() || deadline.is_elapsed(),
        root,
        max_text_bytes,
    );
    deadline.check()?;
    let inputs = inputs.map_err(audit_session::scan_error)?;
    let result =
        audit_session::drive_session(&listing, inputs, interrupt, deadline, |_| {}, handed_file)?;
    Ok((result, listing))
}

/// Audit at a caller-supplied UTC time and stop when its interrupt is triggered.
pub fn audit_with_interrupt_at(
    root: &Path,
    options: AuditOptions,
    now_ms: i64,
    interrupt: &Interrupt,
) -> Result<CodeScanReport, CodeScanError> {
    let (result, listing) = run_module_audit(
        root,
        options,
        now_ms,
        interrupt,
        CODE_SCAN_MAX_TEXT_BYTES,
        &mut |_| {},
    )?;
    native_module_report(result, &listing, now_ms)
}

pub(crate) fn connected_audit_at(
    root: &Path,
    now_ms: i64,
) -> Result<(AuditReport, CodeScanReport), CodeScanError> {
    let (result, listing) = run_module_audit(
        root,
        AuditOptions::default(),
        now_ms,
        &Interrupt::new(),
        CODE_SCAN_MAX_TEXT_BYTES,
        &mut |_| {},
    )?;
    let wire = result.report.clone();
    let native = native_module_report(result, &listing, now_ms)?;
    Ok((wire, native))
}

#[cfg(test)]
mod budget_tests;
#[cfg(all(test, unix))]
mod metadata_offer_tests;
#[cfg(test)]
mod report_tests;

#[cfg(all(test, unix))]
mod sqlite_cleanup_tests;
