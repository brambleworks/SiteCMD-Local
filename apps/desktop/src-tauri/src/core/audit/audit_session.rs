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
use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
use sitecmd_protocol::engine_abi::{
    AuditFailure, AuditFileKind, AuditHostFacts, Done, FileLocation, Refusal, Step, Want,
    WantAnswer, AUDIT_MAX_FILES,
};
use std::collections::HashSet;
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

/// File types that hold no code, so a scan that leaves them out isn't smaller for it.
const MEDIA: [&str; 18] = [
    "avif", "eot", "gif", "gz", "ico", "jpeg", "jpg", "mov", "mp3", "mp4", "otf", "pdf", "png",
    "ttf", "webm", "webp", "woff", "woff2",
];

/// The files that the engine module asks for, to name the ones past its source file limit. The
/// module drops those without a word.
#[derive(Default)]
struct AskedFiles(HashSet<FileLocation>);

impl AskedFiles {
    fn observe(&mut self, want: &Want) {
        match want {
            Want::File { path } => self.0.insert(FileLocation::Listed(path.clone())),
            Want::OfferedFile { id } => self.0.insert(FileLocation::Offer { id: *id }),
            _ => false,
        };
    }

    /// Once the module has asked for as many files as the limit allows, any other file may have
    /// been dropped. The module doesn't say which types it reads, so only media is left out.
    fn past_limit(&self, limit: usize, host: &AuditHostFacts) -> Vec<CodeScanCoverageEntry> {
        if self.0.len() < limit {
            return Vec::new();
        }
        let listed = host
            .file_order
            .iter()
            .map(|path| (FileLocation::Listed(path.clone()), path.as_str()));
        let offered = host
            .files
            .iter()
            .filter(|offer| matches!(offer.kind, AuditFileKind::Inventory { .. }))
            .map(|offer| (FileLocation::Offer { id: offer.id }, offer.path.as_str()));
        listed
            .chain(offered)
            .filter(|(location, _)| !self.0.contains(location))
            .filter(|(_, path)| {
                !Path::new(path).extension().is_some_and(|extension| {
                    MEDIA
                        .iter()
                        .any(|media| extension.eq_ignore_ascii_case(media))
                })
            })
            .map(|(_, path)| CodeScanCoverageEntry {
                relative_path: path.into(),
                reason: Refusal::BudgetSpent,
            })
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
        mut unread,
    } = inputs;
    let io = ProjectIo::with_offers(listing, &files, &databases, Some(deadline.at));
    let mut budget = read_budget(remaining_text_bytes);
    budget.retain_analysis_reads();
    let timed_engine_error = |error| deadline.engine_error(error);
    let mut session = engine
        .session_with_deadline(interrupt, deadline.at)
        .map_err(timed_engine_error)?;
    log::debug!("Running Code Scan in the engine module");
    let mut asked = AskedFiles::default();
    let mut step = session.begin(&request).map_err(timed_engine_error)?;
    loop {
        if session.is_interrupted() {
            return Err(CodeScanError::Cancelled);
        }
        deadline.check()?;
        match step {
            Step::Wants { wants } => {
                observe(&wants);
                wants.iter().for_each(|want| asked.observe(want));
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
                unread.extend(asked.past_limit(AUDIT_MAX_FILES, &request.host));
                return Ok(SessionReport {
                    report,
                    unread,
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

    #[test]
    fn files_past_the_source_limit_are_named() {
        // Bug: Five thousand small files near the root kept every rule from reading a deeper
        // file, and the report said nothing. A file type that no analyzed file has counts too.
        use sitecmd_protocol::engine_abi::{AuditFileOffer, DisplayPath, RelPath};
        let paths = ["a.ts", "b.ts", "logo.PNG", "app/deep.php"];
        let offer = |id, kind| AuditFileOffer {
            id,
            path: DisplayPath::parse("odd:name.ts").unwrap(),
            kind,
            size: 1,
        };
        let inventory = AuditFileKind::Inventory {
            walk_index: 0,
            ignored: false,
        };
        let host = AuditHostFacts {
            file_order: paths.map(|path| RelPath::parse(path).unwrap()).into(),
            files: vec![offer(0, inventory), offer(1, AuditFileKind::Dependency {})],
            ..Default::default()
        };
        let mut asked = AskedFiles::default();
        for path in &host.file_order[..2] {
            asked.observe(&Want::File { path: path.clone() });
        }
        let named = |asked: &AskedFiles, limit| -> Vec<_> {
            let entries = asked.past_limit(limit, &host).into_iter();
            entries.map(|entry| entry.relative_path).collect()
        };
        assert_eq!(named(&asked, 2), ["app/deep.php", "odd:name.ts"]);
        assert!(named(&asked, 3).is_empty());
        asked.observe(&Want::OfferedFile { id: 0 });
        assert_eq!(named(&asked, 3), ["app/deep.php"]);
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
