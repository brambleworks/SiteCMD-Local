//! Drive the engine module with bounded host facts and reads.

use super::session_host::{answer_observed_batch, read_budget, SessionReport};
#[cfg(feature = "test-support")]
use super::AuditOptions;
use super::{AuditDeadline, CodeScanError};
#[cfg(feature = "test-support")]
use crate::core::engine_facts::session_request;
use crate::core::engine_facts::SessionInputs;
use crate::core::engine_io::ProjectIo;
use crate::core::project_listing::ProjectListing;
use sitecmd_engine_host::{EngineError, Interrupt};
use sitecmd_protocol::engine_abi::{
    AuditFailure, Done, FileLocation, RelPath, Step, Want, WantAnswer, AUDIT_MAX_FILES,
};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::Path;

#[cfg(feature = "test-support")]
pub(in crate::core) fn drive_module_for_test(
    listing: &ProjectListing,
    options: AuditOptions,
    now_ms: i64,
    interrupt: &Interrupt,
    max_text_bytes: u64,
    observe: impl FnMut(&[Want]),
) -> Result<SessionReport, CodeScanError> {
    let deadline = AuditDeadline::from_env()?;
    let inputs = session_request(
        listing,
        options.inspect_local_databases,
        now_ms,
        &|| interrupt.is_triggered() || deadline.is_elapsed(),
        listing.root(),
        max_text_bytes,
    );
    deadline.check()?;
    let inputs = inputs.map_err(scan_error)?;
    drive_session(listing, inputs, interrupt, deadline, observe, &mut |_| {})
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

/// The files that the engine module asks for, to name the ones past its source file limit. The
/// module drops those without a word.
#[derive(Default)]
struct SourceFiles {
    asked: HashSet<RelPath>,
    extensions: HashSet<OsString>,
}

impl SourceFiles {
    fn extension(path: &str) -> Option<OsString> {
        Path::new(path)
            .extension()
            .map(|ext| ext.to_ascii_lowercase())
    }

    fn is_source(&self, path: &RelPath) -> bool {
        Self::extension(path.as_str()).is_some_and(|ext| self.extensions.contains(&ext))
    }

    fn observe(&mut self, want: &Want) {
        match want {
            Want::File { path } => {
                self.asked.insert(path.clone());
            }
            Want::AnalyzeFiles { files, .. } => self.extensions.extend(
                files
                    .iter()
                    .filter(|file| matches!(file.location, FileLocation::Listed(_)))
                    .filter_map(|file| Self::extension(&file.path)),
            ),
            _ => {}
        }
    }

    /// Files that share an extension with an analyzed file, once the module has used up its limit.
    fn past_limit(&self, limit: usize, offered: &[RelPath]) -> Vec<RelPath> {
        if self
            .asked
            .iter()
            .filter(|path| self.is_source(path))
            .count()
            < limit
        {
            return Vec::new();
        }
        offered
            .iter()
            .filter(|path| self.is_source(path) && !self.asked.contains(*path))
            .cloned()
            .collect()
    }
}

pub(super) fn drive_session(
    listing: &ProjectListing,
    inputs: SessionInputs<'_>,
    interrupt: &Interrupt,
    deadline: AuditDeadline,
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
    let mut budget = read_budget(remaining_text_bytes);
    budget.retain_analysis_reads();
    let timed_engine_error = |error| deadline.engine_error(error);
    let mut session = engine
        .session_with_deadline(interrupt, deadline.at)
        .map_err(timed_engine_error)?;
    log::debug!("Running Code Scan in the engine module");
    let mut sources = SourceFiles::default();
    let mut step = session.begin(&request).map_err(timed_engine_error)?;
    loop {
        if session.is_interrupted() {
            return Err(CodeScanError::Cancelled);
        }
        deadline.check()?;
        match step {
            Step::Wants { wants } => {
                observe(&wants);
                wants.iter().for_each(|want| sources.observe(want));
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
                if session.is_interrupted() {
                    return Err(CodeScanError::Cancelled);
                }
                deadline.check()?;
                let past_limit = sources.past_limit(AUDIT_MAX_FILES, &request.host.file_order);
                return Ok(SessionReport {
                    report,
                    past_limit,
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
    fn source_files_past_the_limit_are_named() {
        // Bug: Five thousand small files near the root kept every rule from reading a deeper
        // file, and the report said nothing.
        use sitecmd_protocol::engine_abi::FileAnalysisSource;
        let path = |path: &str| RelPath::parse(path).unwrap();
        let offered = ["a.ts", "b.TS", "notes.md", "app/deep.ts"].map(path);
        let mut sources = SourceFiles::default();
        for file in &offered[..3] {
            sources.observe(&Want::File { path: file.clone() });
        }
        sources.observe(&Want::AnalyzeFiles {
            files: vec![FileAnalysisSource {
                location: FileLocation::Listed(path("a.ts")),
                path: "a.ts".into(),
            }],
            context: Default::default(),
        });
        assert_eq!(sources.past_limit(2, &offered), [path("app/deep.ts")]);
        assert_eq!(sources.past_limit(3, &offered), []);
    }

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
