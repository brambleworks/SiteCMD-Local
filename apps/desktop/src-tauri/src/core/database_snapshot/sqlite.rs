use crate::constants::{SQLITE_INSPECTION_MAX_BYTES, SQLITE_INSPECTION_MAX_TEXT_BYTES};
use crate::core::database_snapshot::drizzle::{DrizzleMigrations, DEFAULT_TABLE};
use crate::core::database_snapshot::schema::{schema, Table};
use crate::core::database_snapshot::sqlite_scratch::{create_copy, SnapshotDirectory};
use crate::core::project_listing::{native_path, ProjectListing};
use crate::core::safe_fs::{open_project_file, open_project_parent};
use cap_std::fs::{Dir, File, Metadata};
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, PrepFlags, Row};
use sitecmd_protocol::engine_abi::{
    SchemaIndex, SchemaIndexExpression, SchemaSnapshot, SchemaSource,
};
use std::cell::Cell;
use std::collections::HashSet;
use std::io;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

const WAL_GENERATION_OFFSET: u64 = 12;
type WalGeneration = [u8; 12];

pub(in crate::core) fn inspect_local_sqlite_file(
    project: &ProjectListing,
    relative: &Path,
    drizzle: &DrizzleMigrations,
    deadline: Instant,
) -> Option<SchemaSnapshot> {
    inspect_local_sqlite_file_with_hook(project, relative, drizzle, deadline, || {})
}

pub(in crate::core) fn inspect_local_sqlite_file_with_hook(
    project: &ProjectListing,
    relative: &Path,
    drizzle: &DrizzleMigrations,
    deadline: Instant,
    mut after_main_copy: impl FnMut(),
) -> Option<SchemaSnapshot> {
    let (parent, name) = open_project_parent(project.directory(), relative).ok()?;
    let name = Path::new(name);
    let mut copy = || copy_sqlite_snapshot(&parent, name, &mut after_main_copy);
    let (_temporary, path) = match copy().ok()? {
        Some(snapshot) => snapshot,
        None => copy().ok()??,
    };

    let inspection = Inspection::open(&path, deadline).ok()?;
    // Virtual tables have no root b-tree page.
    let mut table_names = inspection.rows(
        "SELECT name FROM sqlite_master \
         WHERE type='table' AND rootpage > 0 AND name NOT LIKE 'sqlite_%'",
        |row| inspection.text(row, 0),
    )?;
    table_names.sort_unstable();

    let has_prisma_migrations_table = table_names
        .iter()
        .any(|table_name| table_name.eq_ignore_ascii_case("_prisma_migrations"));
    let applied_prisma_migrations = if has_prisma_migrations_table {
        inspection
            .rows("SELECT migration_name FROM _prisma_migrations", |row| {
                inspection.text(row, 0)
            })?
            .into_iter()
            .map(|value| value.to_ascii_lowercase())
            .collect()
    } else {
        HashSet::new()
    };
    let applied_drizzle_migration_count = if let Some(table_name) = table_names
        .iter()
        .find(|name| name.eq_ignore_ascii_case(drizzle.table()))
    {
        // `COUNT(*)` walks the whole tree in one step that no deadline can stop.
        let sql = format!("SELECT 1 FROM {}", quote_sqlite_identifier(table_name));
        Some(inspection.rows(&sql, |_| Some(()))?.len())
    } else {
        None
    };

    let mut tables = Vec::new();
    for table_name in table_names {
        if table_name.eq_ignore_ascii_case("_prisma_migrations")
            || table_name.eq_ignore_ascii_case(DEFAULT_TABLE)
            || table_name.eq_ignore_ascii_case(drizzle.table())
        {
            continue;
        }

        let quoted_table = quote_sqlite_identifier(&table_name);
        // The snapshot repeats the table's name for each of these rows.
        let named = |row: &Row<'_>, index| {
            inspection.charge(table_name.len())?;
            inspection.text(row, index)
        };
        let column_entries =
            inspection.rows(&format!("PRAGMA table_info({quoted_table})"), |row| {
                let not_null: i64 = row.get(3).ok()?;
                let primary_key: i64 = row.get(5).ok()?;
                Some((named(row, 1)?, not_null != 0 || primary_key != 0))
            })?;
        let non_null_columns = column_entries
            .iter()
            .filter(|&(_name, non_null)| *non_null)
            .map(|(name, _non_null)| name.to_ascii_lowercase())
            .collect::<HashSet<_>>();
        let columns = column_entries.into_iter().map(|(name, _)| name).collect();

        let index_entries =
            inspection.rows(&format!("PRAGMA index_list({quoted_table})"), |row| {
                let unique: i64 = row.get(2).ok()?;
                let partial: i64 = row.get(4).ok()?;
                Some((named(row, 1)?, unique != 0, partial != 0))
            })?;

        let mut indexes = Vec::new();
        for (index_name, unique, partial) in index_entries {
            let quoted_index = quote_sqlite_identifier(&index_name);
            // SQLite reports a null column name for expression keys.
            let keys = inspection.rows(&format!("PRAGMA index_info({quoted_index})"), |row| {
                let position: u32 = row.get(0).ok()?;
                let expression = row.get_ref(2).ok()? == ValueRef::Null;
                let column = if expression {
                    None
                } else {
                    Some(inspection.text(row, 2)?)
                };
                Some((position, column))
            })?;
            if keys.is_empty() {
                continue;
            }
            let mut index = SchemaIndex {
                table: table_name.clone(),
                columns: Vec::new(),
                unique,
                expression_keys: Vec::new(),
                partial,
            };
            for (position, column) in keys {
                match column {
                    Some(column) => index.columns.push(column.to_ascii_lowercase()),
                    None => index
                        .expression_keys
                        .push(SchemaIndexExpression::Other { position }),
                }
            }
            indexes.push(index);
        }

        let foreign_key_columns = inspection
            .rows(&format!("PRAGMA foreign_key_list({quoted_table})"), |row| {
                named(row, 3)
            })?
            .into_iter()
            .map(|value| value.to_ascii_lowercase())
            .collect();

        tables.push(Table {
            name: table_name,
            columns,
            non_null_columns,
            indexes,
            foreign_key_columns,
        });
    }

    Some(schema(
        SchemaSource {
            relative_path: native_path(relative),
            absolute_path: project.root().join(relative).to_string_lossy().into_owned(),
            database_name: None,
            host: None,
        },
        tables,
        has_prisma_migrations_table.then_some(applied_prisma_migrations),
        applied_drizzle_migration_count,
    ))
}

/// A project's database can hold expressions, views and virtual tables of its author's choosing.
/// Every query here shares one deadline and one byte limit.
struct Inspection {
    connection: Connection,
    deadline: Instant,
    remaining: Cell<usize>,
}

impl Inspection {
    fn open(path: &Path, deadline: Instant) -> rusqlite::Result<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path, flags)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        // SQLite looks at the deadline between steps only, so these keep one step short.
        connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1_000_000)?;
        connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 1_000_000)?;
        connection.set_limit(Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 100)?;
        connection.progress_handler(1_000, Some(move || Instant::now() >= deadline))?;
        Ok(Self {
            connection,
            deadline,
            remaining: Cell::new(SQLITE_INSPECTION_MAX_TEXT_BYTES),
        })
    }

    fn rows<T>(&self, sql: &str, read: impl Fn(&Row<'_>) -> Option<T>) -> Option<Vec<T>> {
        const ROW_BYTES: usize = 64;
        let mut statement = self
            .connection
            .prepare_with_flags(sql, PrepFlags::SQLITE_PREPARE_NO_VTAB)
            .ok()?;
        let mut rows = statement.query([]).ok()?;
        let mut found = Vec::new();
        while let Some(row) = rows.next().ok()? {
            self.charge(ROW_BYTES)?;
            found.push(read(row)?);
        }
        (Instant::now() < self.deadline).then_some(found)
    }

    fn text(&self, row: &Row<'_>, index: usize) -> Option<String> {
        let value: String = row.get(index).ok()?;
        self.charge(value.len())?;
        Some(value)
    }

    fn charge(&self, bytes: usize) -> Option<()> {
        self.remaining.set(self.remaining.get().checked_sub(bytes)?);
        Some(())
    }
}

/// Return `None` when the database or WAL changes make the copy unsafe to inspect.
fn copy_sqlite_snapshot(
    parent: &Dir,
    name: &Path,
    after_main_copy: &mut impl FnMut(),
) -> io::Result<Option<(SnapshotDirectory, tempfile::TempPath)>> {
    let database = open_project_file(parent, name)?;
    let wal_name = wal_path(name);
    let live_wal = match open_live_wal(parent, &wal_name)? {
        Some(mut wal) => {
            let Some(generation) = read_wal_generation(&mut wal)? else {
                return Ok(None);
            };
            wal.rewind()?;
            Some((wal, generation))
        }
        None => None,
    };

    let temporary = SnapshotDirectory::create()?;
    let mut remaining = SQLITE_INSPECTION_MAX_BYTES;
    let Some(copy) = copy_stable_sqlite_file(&database, |before| {
        let copy = copy_sqlite_file(&database, before, temporary.path(), &mut remaining)?;
        after_main_copy();
        Ok(copy)
    })?
    else {
        return Ok(None);
    };
    let path = copy.into_temp_path();
    let copied_generation = if let Some((wal, expected)) = live_wal {
        let mut copy = copy_sqlite_file(&wal, &wal.metadata()?, temporary.path(), &mut remaining)?;
        if read_wal_generation(copy.as_file_mut())? != Some(expected) {
            return Ok(None);
        }
        copy.persist_noclobber(wal_path(&path))?;
        Some(expected)
    } else {
        None
    };

    let current_generation = match open_live_wal(parent, &wal_name)? {
        Some(mut wal) => {
            let Some(generation) = read_wal_generation(&mut wal)? else {
                return Ok(None);
            };
            Some(generation)
        }
        None => None,
    };
    if current_generation != copied_generation {
        return Ok(None);
    }
    Ok(Some((temporary, path)))
}

fn open_live_wal(parent: &Dir, name: &Path) -> io::Result<Option<File>> {
    let wal = match open_project_file(parent, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = wal.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((metadata.len() != 0).then_some(wal))
}

fn read_wal_generation(wal: &mut (impl Read + Seek)) -> io::Result<Option<WalGeneration>> {
    // The checkpoint sequence and both salts identify the WAL generation.
    wal.seek(SeekFrom::Start(WAL_GENERATION_OFFSET))?;
    let mut generation = WalGeneration::default();
    match wal.read_exact(&mut generation) {
        Ok(()) => Ok(Some(generation)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push("-wal");
    name.into()
}

fn copy_stable_sqlite_file(
    source: &File,
    copy: impl FnOnce(&Metadata) -> io::Result<tempfile::NamedTempFile>,
) -> io::Result<Option<tempfile::NamedTempFile>> {
    let before = source.metadata()?;
    let copy = copy(&before)?;
    let after = source.metadata()?;
    Ok((before.len() == after.len() && before.modified()? == after.modified()?).then_some(copy))
}

fn copy_sqlite_file(
    source: impl Read,
    metadata: &Metadata,
    directory: &Path,
    remaining: &mut u64,
) -> io::Result<tempfile::NamedTempFile> {
    if !metadata.is_file() || metadata.len() > *remaining {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut copy = create_copy(directory)?;
    let copied = std::io::copy(&mut source.take(*remaining + 1), copy.as_file_mut())?;
    *remaining = remaining
        .checked_sub(copied)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(copy)
}

fn quote_sqlite_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;
