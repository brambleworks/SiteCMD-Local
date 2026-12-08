use crate::constants::SQLITE_INSPECTION_MAX_BYTES;
use crate::core::database_targets::env::is_remote_mysql_target;
use crate::core::database_targets::{
    is_mysql_database_target, scoped_sqlite_path, sqlite_candidate_path,
    validate_local_database_target, LocalDatabaseKind,
};
use crate::core::project_listing::ProjectListing;
use crate::core::safe_fs::open_project_file;
use sitecmd_engine_host::wants::is_portable_path;
use sitecmd_protocol::database_env::{
    is_local_dev_env_file, looks_like_database_url_key, looks_like_literal_database_url,
    EnvFileSnapshot,
};
use sitecmd_protocol::engine_abi::{DatabaseEngine, RelPath};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(in crate::core) enum Target {
    Sqlite { relative_path: PathBuf, size: u64 },
    Postgres(Box<PostgresTarget>),
}

impl Target {
    pub(in crate::core) fn engine(&self) -> DatabaseEngine {
        match self {
            Self::Sqlite { .. } => DatabaseEngine::Sqlite,
            Self::Postgres(_) => DatabaseEngine::Postgres,
        }
    }
}

pub(in crate::core) struct PostgresTarget {
    pub(in crate::core) absolute_path: PathBuf,
    pub(in crate::core) relative_path: String,
    pub(in crate::core) connection_url: String,
    pub(in crate::core) database_name: Option<String>,
    pub(in crate::core) host: Option<String>,
}

pub(in crate::core) fn collect_local_targets(
    audit_root: &Path,
    env_files: &[EnvFileSnapshot],
    listing: &ProjectListing,
) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    let mut seen_sqlite = HashSet::new();
    let mut seen_postgres = HashSet::new();

    for file in env_files
        .iter()
        .filter(|file| is_local_dev_env_file(&file.relative_path))
    {
        let Ok(source) = RelPath::parse(&file.relative_path) else {
            continue;
        };
        if !listing.wire().is_file(&source) || (cfg!(windows) && !is_portable_path(&source)) {
            continue;
        }
        for (key, value) in file.entries_in_order() {
            if !looks_like_database_url_key(key) || !looks_like_literal_database_url(value) {
                continue;
            }

            if is_mysql_database_target(value) {
                if is_remote_mysql_target(value) {
                    continue;
                }
                return Err(format!(
                    "Cannot inspect {} from {}: MySQL and MariaDB inspection is not supported. SiteCMD currently inspects only local SQLite and PostgreSQL targets.",
                    key, file.relative_path
                ));
            }

            let Ok(target) = validate_local_database_target(value) else {
                continue;
            };
            match target.kind {
                LocalDatabaseKind::Sqlite => {
                    if let Some((relative_path, size)) =
                        sqlite_file(listing, audit_root, &file.absolute_path, value)
                            .filter(|(path, _)| seen_sqlite.insert(path.clone()))
                    {
                        targets.push(Target::Sqlite {
                            relative_path,
                            size,
                        });
                    }
                }
                LocalDatabaseKind::Postgres => {
                    let connection_url = value.trim().trim_matches('"').trim_matches('\'');
                    if seen_postgres.insert(connection_url) {
                        targets.push(Target::Postgres(Box::new(PostgresTarget {
                            absolute_path: file.absolute_path.clone(),
                            relative_path: file.relative_path.clone(),
                            connection_url: connection_url.to_owned(),
                            database_name: target.database,
                            host: target.host,
                        })));
                    }
                }
            }
        }
    }

    Ok(targets)
}

fn sqlite_file(
    listing: &ProjectListing,
    audit_root: &Path,
    env_file: &Path,
    value: &str,
) -> Option<(PathBuf, u64)> {
    let candidate = sqlite_candidate_path(value, audit_root, Some(env_file))?;
    let directory = listing.directory();
    let path = scoped_sqlite_path(&candidate, audit_root, listing.root(), directory)?;
    let metadata = open_project_file(directory, &path).ok()?.metadata().ok()?;
    (metadata.is_file() && metadata.len() <= SQLITE_INSPECTION_MAX_BYTES)
        .then_some((path, metadata.len()))
}
