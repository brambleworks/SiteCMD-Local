//! Native access to authorized local database targets.

mod drizzle;
mod postgres;
mod schema;
mod sqlite;
mod sqlite_scratch;

use std::time::Instant;

/// When one database's inspection has to end, whether or not the audit has a deadline of its own.
pub(super) fn inspection_deadline(audit: Option<Instant>) -> Instant {
    let deadline = Instant::now() + crate::constants::DATABASE_INSPECTION_TIMEOUT;
    audit.map_or(deadline, |audit| audit.min(deadline))
}

pub(super) use crate::core::database_snapshot::drizzle::DrizzleMigrations;
pub(super) use crate::core::database_snapshot::postgres::inspect_local_postgres_database;
pub(super) use crate::core::database_snapshot::sqlite::inspect_local_sqlite_file;

#[cfg(all(test, unix))]
pub(super) use crate::core::database_snapshot::sqlite::inspect_local_sqlite_file_with_hook;
