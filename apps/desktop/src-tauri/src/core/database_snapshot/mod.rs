//! Native access to authorized local database targets.

mod drizzle;
mod postgres;
mod schema;
mod sqlite;
mod sqlite_scratch;

pub(super) use crate::core::database_snapshot::drizzle::DrizzleMigrations;
pub(super) use crate::core::database_snapshot::postgres::inspect_local_postgres_database;
pub(super) use crate::core::database_snapshot::sqlite::inspect_local_sqlite_file;

#[cfg(all(test, unix))]
pub(super) use crate::core::database_snapshot::sqlite::inspect_local_sqlite_file_with_hook;
