use crate::core::database_snapshot::DrizzleMigrations;
use crate::core::database_targets::{
    collect_local_targets, summarize_remote_local_dev_database_targets, Target,
};
use crate::core::engine_facts::inventory::{FileOffers, NativeOffer};
use crate::core::project_listing::{native_path, ProjectListing};
use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
use sitecmd_protocol::database_env::{is_example_env_file, parse_env_file, EnvFileSnapshot};
use sitecmd_protocol::engine_abi::{
    AuditEnvFile, AuditFailure, AuditFileKind, AuditRemoteDatabase, DatabaseTargetOffer, Refusal,
    RelPath,
};
use std::collections::HashMap;
use std::path::Path;

const ENV_KEY_OVERHEAD_BYTES: u64 = 64;
const MAX_ENV_FILE_BYTES: u64 = 64_000;

#[derive(Default)]
pub(in crate::core) struct OfferedDatabases {
    pub(in crate::core) targets: HashMap<String, Target>,
    pub(in crate::core) drizzle: DrizzleMigrations,
}

#[derive(Default)]
pub(super) struct Databases {
    pub(super) offered: OfferedDatabases,
    pub(super) offers: Vec<DatabaseTargetOffer>,
    pub(super) env: Vec<AuditEnvFile>,
    pub(super) remote: Option<AuditRemoteDatabase>,
    pub(super) text_bytes: u64,
    /// Dotenv files that no check could read.
    pub(super) unread: Vec<CodeScanCoverageEntry>,
}

impl Databases {
    pub(super) fn collect(
        listing: &ProjectListing,
        audit_root: &Path,
        enabled: bool,
        cancelled: &dyn Fn() -> bool,
        text_budget: u64,
    ) -> Result<Self, AuditFailure> {
        let mut databases = Self::default();
        if !enabled {
            return Ok(databases);
        }
        let root = listing.root();
        let mut env = Vec::new();
        for key in listing.file_order() {
            if cancelled() {
                return Err(AuditFailure::Cancelled);
            }
            let relative = Path::new(key.as_str());
            if !relative
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".env"))
                || is_example_env_file(key.as_str())
            {
                continue;
            }
            let path = root.join(relative);
            let mut refuse = |reason| {
                databases.unread.push(CodeScanCoverageEntry {
                    relative_path: key.as_str().into(),
                    reason,
                });
            };
            let Some(bytes) = listing.read_listed_bytes(&path, MAX_ENV_FILE_BYTES) else {
                let size = listing.wire().get(&key).map_or(0, |entry| entry.size);
                refuse(if size > MAX_ENV_FILE_BYTES {
                    Refusal::TooLarge
                } else {
                    Refusal::Unavailable
                });
                continue;
            };
            databases.text_bytes += bytes.len() as u64;
            if databases.text_bytes > text_budget {
                return Err(AuditFailure::TextBudget(text_budget));
            }
            let content = String::from_utf8(bytes).ok();
            let Some(content) = content.filter(|content| !content.contains('\0')) else {
                refuse(Refusal::NotText);
                continue;
            };
            let retained_bytes = content.len() as u64;
            let snapshot = parse_env_file(path, key.as_str().into(), content);
            if let Some(file) = &snapshot {
                databases.text_bytes += file.keys.len() as u64 * ENV_KEY_OVERHEAD_BYTES;
                if databases.text_bytes > text_budget {
                    return Err(AuditFailure::TextBudget(text_budget));
                }
            }
            databases
                .env
                .push(env_fact(key, retained_bytes, snapshot.as_ref()));
            env.extend(snapshot);
        }
        databases.remote =
            summarize_remote_local_dev_database_targets(&env).and_then(|(file, summary)| {
                Some(AuditRemoteDatabase {
                    path: RelPath::parse(&file.relative_path).ok()?,
                    summary,
                })
            });

        let targets = collect_local_targets(audit_root, &env, listing)
            .map_err(AuditFailure::AnalysisFailed)?;
        if !targets.is_empty() {
            let (drizzle, bytes) = DrizzleMigrations::read(listing);
            databases.text_bytes += bytes;
            if databases.text_bytes > text_budget {
                return Err(AuditFailure::TextBudget(text_budget));
            }
            databases.offered.drizzle = drizzle;
        }
        for (index, target) in targets.into_iter().enumerate() {
            let id = format!("db-{}", index + 1);
            databases.offers.push(DatabaseTargetOffer {
                id: id.clone(),
                engine: target.engine(),
            });
            databases.offered.targets.insert(id, target);
        }
        Ok(databases)
    }

    pub(super) fn offer_locations(&self, listing: &ProjectListing, files: &mut FileOffers<'_>) {
        for database in &self.offers {
            let Some(Target::Sqlite {
                relative_path,
                size,
            }) = self.offered.targets.get(&database.id)
            else {
                continue;
            };
            let display = native_path(relative_path);
            if RelPath::parse(&display).is_ok_and(|path| listing.wire().is_file(&path)) {
                continue;
            }
            files.add(
                &display,
                AuditFileKind::DatabaseLocation {},
                *size,
                NativeOffer::DatabaseLocation(listing.root().join(relative_path)),
            );
        }
    }
}

fn env_fact(path: RelPath, retained_bytes: u64, file: Option<&EnvFileSnapshot>) -> AuditEnvFile {
    let mut keys: Vec<_> = file
        .into_iter()
        .flat_map(|file| file.keys.iter().cloned())
        .collect();
    keys.sort_unstable();
    let app_debug = file
        .and_then(|file| file.entries.get("APP_DEBUG"))
        .is_some_and(|value| {
            value
                .trim_matches(['"', '\''])
                .trim()
                .eq_ignore_ascii_case("true")
        });
    let app_debug_line = file.and_then(|file| {
        file.content
            .lines()
            .position(|line| line.trim_start().starts_with("APP_DEBUG"))
            .map(|index| index as u32 + 1)
    });
    AuditEnvFile {
        path,
        retained_bytes,
        keys,
        app_debug,
        app_debug_line,
    }
}
