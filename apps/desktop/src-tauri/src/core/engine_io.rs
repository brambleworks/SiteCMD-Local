//! Project-scoped I/O for audit wants.

use crate::core::database_snapshot::{
    inspect_local_postgres_database, inspect_local_sqlite_file, inspection_deadline,
};
use crate::core::database_targets::Target;
use crate::core::engine_facts::{path_presence, OfferedDatabases, OfferedFile};
use crate::core::project_listing::ProjectListing;
use sitecmd_engine_host::wants::{HostIo, PathPresence};
use sitecmd_protocol::engine_abi::{DatabaseTargetOffer, FileOfferId, RelPath, SchemaSnapshot};
use std::io;
use std::time::Instant;

pub struct ProjectIo<'a> {
    project: &'a ProjectListing,
    offers: &'a [OfferedFile<'a>],
    databases: Option<&'a OfferedDatabases>,
    deadline: Option<Instant>,
}

impl<'a> ProjectIo<'a> {
    /// Create an adapter for the opened project and its listed paths.
    pub(super) fn new(project: &'a ProjectListing) -> Self {
        Self {
            project,
            offers: &[],
            databases: None,
            deadline: None,
        }
    }

    pub(super) fn with_offers(
        project: &'a ProjectListing,
        offers: &'a [OfferedFile<'a>],
        databases: &'a OfferedDatabases,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            project,
            offers,
            databases: Some(databases),
            deadline,
        }
    }
}

/// A checkout without its Git LFS objects holds a pointer in place of each file, so no check has
/// seen the real one.
fn refuse_lfs_pointer(bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    const MAX_POINTER_BYTES: usize = 1024;
    if bytes.len() <= MAX_POINTER_BYTES
        && bytes.starts_with(b"version https://git-lfs.github.com/spec/v1")
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

impl HostIo for ProjectIo<'_> {
    fn read(&self, path: &RelPath, limit: u64) -> io::Result<Vec<u8>> {
        self.project
            .read_file(path, limit)
            .map_err(|error| io::Error::from(error.kind()))
            .and_then(refuse_lfs_pointer)
    }

    fn git_tracked(&self, paths: &[RelPath]) -> io::Result<Vec<RelPath>> {
        let mut tracked = Vec::new();
        for path in paths {
            if self.project.tracks(self.project.native_relative(path))? {
                tracked.push(path.clone());
            }
        }
        Ok(tracked)
    }

    fn read_offer(&self, id: FileOfferId, limit: u64) -> io::Result<Vec<u8>> {
        self.offers
            .get(id as usize)
            .ok_or(io::ErrorKind::NotFound)?
            .read(self.project, limit)
            .and_then(refuse_lfs_pointer)
    }

    fn git_tracked_offers(&self, ids: &[FileOfferId]) -> io::Result<Vec<FileOfferId>> {
        let mut tracked = Vec::new();
        for id in ids {
            let offer = self.offers.get(*id as usize);
            if let Some(path) = offer.and_then(OfferedFile::tracking_path) {
                if self.project.tracks(path)? {
                    tracked.push(*id);
                }
            }
        }
        Ok(tracked)
    }

    fn path_presence(&self, path: &RelPath) -> PathPresence {
        path_presence(self.project, path)
    }

    fn database_schema(&self, offer: &DatabaseTargetOffer) -> Option<SchemaSnapshot> {
        let databases = self.databases?;
        let target = databases.targets.get(&offer.id)?;
        if target.engine() != offer.engine {
            return None;
        }
        let deadline = inspection_deadline(self.deadline);
        match target {
            Target::Sqlite { relative_path, .. } => {
                inspect_local_sqlite_file(self.project, relative_path, &databases.drizzle, deadline)
            }
            Target::Postgres(target) => {
                inspect_local_postgres_database(target, &databases.drizzle, deadline)
            }
        }
    }
}

#[cfg(test)]
pub(super) fn test_session(
    project: &ProjectListing,
    databases: Vec<DatabaseTargetOffer>,
) -> sitecmd_protocol::engine_abi::SessionBegin {
    use sitecmd_protocol::engine_abi::{AuditOptions, SessionBegin, Task};
    SessionBegin {
        task: Task::Audit {},
        listing: project.wire().clone(),
        options: AuditOptions {
            inspect_local_databases: !databases.is_empty(),
            databases,
        },
        now_ms: 0,
        text_budget: 100,
        host: Default::default(),
    }
}

#[cfg(test)]
#[path = "engine_io_tests.rs"]
mod tests;
