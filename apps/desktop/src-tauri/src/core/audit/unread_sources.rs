//! Finds the source files that the engine module left out without a word.

use super::session_host::LeftOut;
use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
use sitecmd_protocol::engine_abi::{
    AuditFileKind, FileAnalysisSource, FileLocation, Refusal, SessionBegin, Want, WantAnswer,
    AUDIT_MAX_FILE_BYTES,
};
use std::collections::HashSet;
use std::path::Path;

/// File types that hold no code, so a scan that leaves them out isn't smaller for it.
const MEDIA: [&str; 18] = [
    "avif", "eot", "gif", "gz", "ico", "jpeg", "jpg", "mov", "mp3", "mp4", "otf", "pdf", "png",
    "ttf", "webm", "webp", "woff", "woff2",
];

/// File types that the module's source rules read.
const SOURCES: [&str; 11] = [
    "cjs", "go", "js", "jsx", "mjs", "php", "py", "rb", "rs", "ts", "tsx",
];

/// Folders whose source files the module leaves out, as test and example code.
const SKIPPED_FOLDERS: [&str; 20] = [
    "__fixtures__",
    "__mocks__",
    "__tests__",
    "benches",
    "code-fix-guides",
    "e2e",
    "example",
    "examples",
    "fix-guides",
    "fixtures",
    "mocks",
    "playground",
    "playgrounds",
    "sample",
    "samples",
    "snippets",
    "spec",
    "test",
    "testing",
    "tests",
];

/// Parts of a file name that make the module leave the file out.
const SKIPPED_NAMES: [&str; 19] = [
    "-test.",
    ".cy.",
    ".d.ts",
    ".e2e-spec.",
    ".e2e.",
    ".example.",
    ".fixture.",
    ".integration-test.",
    ".min.",
    ".mock.",
    ".sample.",
    ".spec.",
    ".stories.",
    ".test.",
    "_spec.",
    "_test.",
    "_tests.",
    "test.php",
    "testcase.php",
];

/// The files that the engine module asks for and analyzes.
#[derive(Default)]
pub(super) struct AskedFiles {
    asked: HashSet<FileLocation>,
    unanalyzed: HashSet<FileLocation>,
}

pub(super) fn locations(wants: &[Want]) -> Vec<Option<FileLocation>> {
    let location = |want: &Want| match want {
        Want::File { path } => Some(FileLocation::Listed(path.clone())),
        Want::OfferedFile { id } => Some(FileLocation::Offer { id: *id }),
        _ => None,
    };
    wants.iter().map(location).collect()
}

impl AskedFiles {
    pub(super) fn answered(&mut self, asked: Vec<Option<FileLocation>>, answers: &[WantAnswer]) {
        for (location, answer) in asked.into_iter().zip(answers) {
            let Some(location) = location else { continue };
            if matches!(answer, WantAnswer::File { .. }) {
                self.unanalyzed.insert(location.clone());
            }
            self.asked.insert(location);
        }
    }

    pub(super) fn analyzed(&mut self, files: &[FileAnalysisSource]) {
        for file in files {
            self.unanalyzed.remove(&file.location);
        }
    }

    /// Once the module has asked for as many files as the limit allows, any other file may have
    /// been dropped. The module doesn't say which types it reads, so only media is left out then.
    pub(super) fn left_out(&self, limit: usize, request: &SessionBegin) -> LeftOut {
        let host = &request.host;
        let listed = host.file_order.iter().map(|path| {
            let entry = request.listing.get(path);
            let (size, ignored) = entry.map_or((0, false), |entry| (entry.size, entry.ignored));
            (
                FileLocation::Listed(path.clone()),
                path.as_str(),
                size,
                ignored,
            )
        });
        let offered = host.files.iter().filter_map(|offer| {
            let AuditFileKind::Inventory { ignored, .. } = offer.kind else {
                return None;
            };
            let location = FileLocation::Offer { id: offer.id };
            Some((location, offer.path.as_str(), offer.size, ignored))
        });
        let mut left_out = LeftOut::default();
        for (location, path, size, ignored) in listed.chain(offered) {
            let source = has_type(path, &SOURCES);
            if self.asked.contains(&location) {
                if source && self.unanalyzed.contains(&location) {
                    // The module also asks for test files, and analyzes none of them.
                    let files = if skipped_by_name(path) {
                        &mut left_out.by_name
                    } else {
                        &mut left_out.libraries
                    };
                    files.push(path.into());
                }
                continue;
            }
            // The module leaves an ignored file unread, as Git does.
            if ignored {
                continue;
            }
            let reason = if self.asked.len() >= limit {
                (!has_type(path, &MEDIA)).then_some(Refusal::BudgetSpent)
            } else if !source {
                None
            } else if size > AUDIT_MAX_FILE_BYTES && !skipped_by_name(path) {
                Some(Refusal::TooLarge)
            } else {
                left_out.by_name.push(path.into());
                None
            };
            left_out
                .gaps
                .extend(reason.map(|reason| CodeScanCoverageEntry {
                    relative_path: path.into(),
                    reason,
                }));
        }
        left_out
    }
}

fn has_type(path: &str, types: &[&str]) -> bool {
    Path::new(path).extension().is_some_and(|extension| {
        types
            .iter()
            .any(|name| extension.eq_ignore_ascii_case(name))
    })
}

fn skipped_by_name(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let (folders, name) = path.rsplit_once('/').unwrap_or(("", &path));
    folders
        .split('/')
        .any(|folder| SKIPPED_FOLDERS.contains(&folder))
        || SKIPPED_NAMES.iter().any(|part| name.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sitecmd_protocol::engine_abi::{
        AuditFileOffer, AuditHostFacts, AuditOptions, BodyRef, DisplayPath, EntryKind, Listing,
        ListingEntry, RelPath, Task,
    };

    fn request(files: &[(&str, u64)], offers: Vec<AuditFileOffer>) -> SessionBegin {
        let path = |name: &str| RelPath::parse(name).unwrap();
        let mut sorted = files.to_vec();
        sorted.sort_unstable();
        SessionBegin {
            task: Task::Audit {},
            options: AuditOptions::default(),
            listing: Listing {
                entries: sorted
                    .iter()
                    .map(|&(name, size)| ListingEntry {
                        path: path(name),
                        kind: EntryKind::File,
                        size,
                        ignored: name.starts_with("ignored"),
                    })
                    .collect(),
                skipped_paths: 0,
            },
            now_ms: 0,
            text_budget: 0,
            host: AuditHostFacts {
                file_order: files.iter().map(|&(name, _)| path(name)).collect(),
                files: offers,
                ..Default::default()
            },
        }
    }

    fn listed(name: &str) -> FileLocation {
        FileLocation::Listed(RelPath::parse(name).unwrap())
    }

    fn ask(asked: &mut AskedFiles, location: FileLocation, answer: WantAnswer) {
        asked.answered(vec![Some(location)], &[answer]);
    }

    const READ: WantAnswer = WantAnswer::File {
        body: BodyRef { at: 0, len: 1 },
    };

    #[test]
    fn files_past_the_source_limit_are_named() {
        // Bug: Five thousand small files near the root kept every rule from reading a deeper
        // file, and the report said nothing. A file type that no analyzed file has counts too.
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
        let request = request(
            &[
                ("a.ts", 1),
                ("b.ts", 1),
                ("logo.PNG", 1),
                ("app/deep.php", 1),
            ],
            vec![offer(0, inventory), offer(1, AuditFileKind::Dependency {})],
        );
        let mut asked = AskedFiles::default();
        ask(&mut asked, listed("a.ts"), READ);
        ask(&mut asked, listed("b.ts"), READ);
        let named = |asked: &AskedFiles, limit| -> Vec<_> {
            let entries = asked.left_out(limit, &request).gaps.into_iter();
            entries.map(|entry| entry.relative_path).collect()
        };
        assert_eq!(named(&asked, 2), ["app/deep.php", "odd:name.ts"]);
        assert!(named(&asked, 3).is_empty());
        ask(&mut asked, FileLocation::Offer { id: 0 }, READ);
        assert_eq!(named(&asked, 3), ["app/deep.php"]);
    }

    #[test]
    fn a_source_file_that_no_rule_read_is_accounted_for() {
        // Bug: The module skipped a file over its size limit, a file with one long line and a file
        // in a folder named `sample`, and the report said nothing about any of them.
        const BIG: u64 = AUDIT_MAX_FILE_BYTES + 1;
        let files = [
            ("src/read.ts", 9),
            ("src/padded.ts", 9),
            ("src/refused.ts", 9),
            ("src/read.test.ts", 9),
            ("src/big.ts", BIG),
            ("src/big.css", BIG),
            ("public/lib.min.js", BIG),
            ("app/api/Sample/route.ts", 9),
            ("Dockerfile", 9),
            ("ignored.ts", BIG),
        ];
        let mut asked = AskedFiles::default();
        let refused = WantAnswer::Refused {
            reason: Refusal::NotText,
        };
        ask(&mut asked, listed("src/read.ts"), READ);
        ask(&mut asked, listed("src/padded.ts"), READ);
        ask(&mut asked, listed("src/refused.ts"), refused);
        ask(&mut asked, listed("src/read.test.ts"), READ);
        ask(&mut asked, listed("Dockerfile"), READ);
        asked.analyzed(&[FileAnalysisSource {
            location: listed("src/read.ts"),
            path: "src/read.ts".into(),
        }]);
        assert_eq!(
            asked.left_out(100, &request(&files, Vec::new())),
            LeftOut {
                gaps: vec![CodeScanCoverageEntry {
                    relative_path: "src/big.ts".into(),
                    reason: Refusal::TooLarge,
                }],
                libraries: vec!["src/padded.ts".into()],
                by_name: [
                    "src/read.test.ts",
                    "public/lib.min.js",
                    "app/api/Sample/route.ts"
                ]
                .map(String::from)
                .into(),
            }
        );
    }
}
