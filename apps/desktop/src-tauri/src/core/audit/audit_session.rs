//! Drive the engine module with bounded host facts and reads.

use super::session_host::{answer_observed_batch, SessionReport};
#[cfg(feature = "test-support")]
use super::CodeScanOptions;
use super::{AuditDeadline, CodeScanAuditProgress, CodeScanError};
#[cfg(feature = "test-support")]
use crate::core::engine_facts::session_request;
use crate::core::engine_facts::SessionInputs;
use crate::core::engine_io::ProjectIo;
use crate::core::project_listing::ProjectListing;
use sitecmd_engine_host::{wants::ReadBudget, EngineError, Interrupt};
use sitecmd_protocol::engine_abi::{AuditFailure, Done, Step, Want, WantAnswer};

#[cfg(feature = "test-support")]
pub(in crate::core) fn drive_module_for_test(
    listing: &ProjectListing,
    options: CodeScanOptions,
    now_ms: i64,
    progress: &dyn Fn(CodeScanAuditProgress),
    cancelled: impl Fn() -> bool + Send + 'static,
    max_text_bytes: u64,
    observe: impl FnMut(&[Want]),
) -> Result<SessionReport, CodeScanError> {
    drive_module_for_test_with_deadline(
        listing,
        options,
        now_ms,
        AuditDeadline::from_env()?,
        progress,
        cancelled,
        max_text_bytes,
        observe,
    )
}

#[cfg(feature = "test-support")]
pub(super) fn drive_module_for_test_with_deadline(
    listing: &ProjectListing,
    options: CodeScanOptions,
    now_ms: i64,
    deadline: AuditDeadline,
    progress: &dyn Fn(CodeScanAuditProgress),
    cancelled: impl Fn() -> bool + Send + 'static,
    max_text_bytes: u64,
    observe: impl FnMut(&[Want]),
) -> Result<SessionReport, CodeScanError> {
    let inputs = session_request(
        listing,
        options.inspect_local_databases,
        now_ms,
        &|| cancelled() || deadline.is_elapsed(),
        listing.root(),
        max_text_bytes,
    );
    deadline.check()?;
    let inputs = inputs.map_err(scan_error)?;
    drive_session(
        listing,
        inputs,
        &Interrupt::new(),
        deadline,
        progress,
        cancelled,
        observe,
        &mut |_| {},
    )
}

pub(in crate::core) fn scan_error(error: AuditFailure) -> CodeScanError {
    match error {
        AuditFailure::Cancelled => CodeScanError::Cancelled,
        AuditFailure::NoProject => CodeScanError::Failed(
            "Code Scan could not find app source files, schema files, or project config in the linked project folder. Choose the project root that contains your project manifest (package.json, composer.json, Cargo.toml, go.mod, pyproject.toml) or source directories like src, app, pages, or api.".into(),
        ),
        AuditFailure::AnalysisFailed(message) => CodeScanError::Failed(message),
        AuditFailure::TextBudget(bytes) => CodeScanError::Failed(format!(
            "Code Scan stopped after reaching the {bytes} byte source and configuration text budget. The audit is incomplete and no report was produced. Choose a smaller project root or exclude generated folders."
        )),
        AuditFailure::InvalidInput => CodeScanError::Failed("Code Scan received invalid project data.".into()),
    }
}

pub(super) fn drive_session(
    listing: &ProjectListing,
    inputs: SessionInputs<'_>,
    interrupt: &Interrupt,
    deadline: AuditDeadline,
    progress: &dyn Fn(CodeScanAuditProgress),
    cancelled: impl Fn() -> bool + Send + 'static,
    mut observe: impl FnMut(&[Want]),
    handed_file: &mut dyn FnMut(&[u8]),
) -> Result<SessionReport, CodeScanError> {
    log::debug!("Loading the Code Scan engine module");
    let engine = sitecmd_engine_host::load().map_err(engine_error)?;
    let SessionInputs {
        request,
        files,
        databases,
        remaining_text_bytes,
    } = inputs;
    let io = ProjectIo::with_offers(listing, &files, &databases, Some(deadline.at));
    let mut budget = ReadBudget::new(
        remaining_text_bytes,
        sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES,
    );
    budget.retain_analysis_reads();
    let timed_engine_error = |error| deadline.engine_error(error);
    let mut session = engine
        .session_with_cancellation(interrupt, deadline.at, cancelled)
        .map_err(timed_engine_error)?;
    log::debug!("Running Code Scan in the engine module");
    super::emit_progress(progress, "code-scan.analyze-source", "running", 48, 0);
    let mut step = session.begin(&request).map_err(timed_engine_error)?;
    loop {
        if session.is_interrupted() {
            return Err(CodeScanError::Cancelled);
        }
        deadline.check()?;
        match step {
            Step::Wants { wants } => {
                observe(&wants);
                let (answers, region) = match wants.as_slice() {
                    [Want::AnalyzeFiles { files, context }] => {
                        let mut snapshots = budget.take_analysis_reads();
                        let files = session
                            .analyze_files(files, context, |location| snapshots.remove(location))
                            .map_err(timed_engine_error)?;
                        (vec![WantAnswer::AnalyzeFiles { files }], Vec::new())
                    }
                    _ => {
                        let answers = answer_observed_batch(
                            &request,
                            &mut budget,
                            &io,
                            wants,
                            &|| session.is_interrupted() || deadline.is_elapsed(),
                            handed_file,
                        );
                        deadline.check()?;
                        answers.map_err(scan_error)?
                    }
                };
                step = session
                    .resume(answers, &region)
                    .map_err(timed_engine_error)?;
            }
            Step::Done {
                done: Done::Audit(report),
            } => {
                super::emit_progress(
                    progress,
                    "code-scan.analyze-source",
                    "complete",
                    80,
                    report.issues.len(),
                );
                if session.is_interrupted() {
                    return Err(CodeScanError::Cancelled);
                }
                super::emit_progress(
                    progress,
                    "code-scan.finalize",
                    "complete",
                    86,
                    report.issues.len(),
                );
                deadline.check()?;
                return Ok(SessionReport {
                    report,
                    files: request.host.files,
                });
            }
            Step::Done {
                done: Done::AuditFailed(error),
            } => return Err(scan_error(error)),
            _ => return Err(scan_error(AuditFailure::InvalidInput)),
        }
    }
}

pub(super) fn engine_error(error: EngineError) -> CodeScanError {
    match error {
        EngineError::Interrupted => CodeScanError::Cancelled,
        EngineError::FileAnalysisTooLarge(entry) => CodeScanError::FileAnalysisTooLarge(entry),
        error => CodeScanError::Failed(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sitecmd_protocol::{code_scan::CodeScanCoverageEntry, engine_abi::Refusal};

    #[test]
    fn a_fatal_worker_answer_preserves_incomplete_coverage_in_the_scan_error() {
        let entry = CodeScanCoverageEntry {
            relative_path: "src/large.ts".into(),
            reason: Refusal::TooLarge,
        };
        let error = engine_error(EngineError::FileAnalysisTooLarge(entry.clone()));
        assert!(error.to_string().contains("incomplete coverage"));
        assert!(matches!(error, CodeScanError::FileAnalysisTooLarge(actual) if actual == entry));
    }
}
