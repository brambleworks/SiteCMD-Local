use crate::constants::SQLITE_INSPECTION_MAX_BYTES;
use crate::core::database_snapshot::drizzle::{DrizzleMigrations, DEFAULT_TABLE};
use crate::core::database_snapshot::schema::{schema, Table};
use crate::core::project_listing::ProjectListing;
use crate::core::safe_fs::{open_project_file, open_project_parent};
use cap_std::fs::{Dir, File, Metadata};
use rusqlite::Connection;
use sitecmd_protocol::engine_abi::{
    SchemaIndex, SchemaIndexExpression, SchemaSnapshot, SchemaSource,
};
use std::collections::HashSet;
use std::io;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const WAL_GENERATION_OFFSET: u64 = 12;
type WalGeneration = [u8; 12];

pub(in crate::core) fn inspect_local_sqlite_file(
    project: &ProjectListing,
    relative: &Path,
    drizzle: &DrizzleMigrations,
) -> Option<SchemaSnapshot> {
    inspect_local_sqlite_file_with_hook(project, relative, drizzle, || {})
}

fn inspect_local_sqlite_file_with_hook(
    project: &ProjectListing,
    relative: &Path,
    drizzle: &DrizzleMigrations,
    mut after_main_copy: impl FnMut(),
) -> Option<SchemaSnapshot> {
    let (parent, name) = open_project_parent(project.directory(), relative).ok()?;
    let name = Path::new(name);
    let mut copy = || copy_sqlite_snapshot(&parent, name, &mut after_main_copy);
    let (_temporary, path) = match copy().ok()? {
        Some(snapshot) => snapshot,
        None => copy().ok()??,
    };

    let conn = open_inspection_connection(&path).ok()?;
    // Virtual tables have no root b-tree page.
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type='table' AND rootpage > 0 AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .ok()?;
    let table_names = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;

    let has_prisma_migrations_table = table_names
        .iter()
        .any(|table_name| table_name.eq_ignore_ascii_case("_prisma_migrations"));
    let applied_prisma_migrations = if has_prisma_migrations_table {
        let mut stmt = conn
            .prepare("SELECT migration_name FROM _prisma_migrations ORDER BY migration_name")
            .ok()?;
        let migrations = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        migrations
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
        let mut stmt = conn
            .prepare(&format!(
                "SELECT COUNT(*) FROM {}",
                quote_sqlite_identifier(table_name)
            ))
            .ok()?;
        Some(stmt.query_row([], |row| row.get::<_, i64>(0)).ok()?.max(0) as usize)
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
        let mut column_pragma = conn
            .prepare(&format!("PRAGMA table_info({quoted_table})"))
            .ok()?;
        let column_entries = column_pragma
            .query_map([], |row| {
                Ok::<_, rusqlite::Error>((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(3)? != 0 || row.get::<_, i64>(5)? != 0,
                ))
            })
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let columns = column_entries
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        let non_null_columns = column_entries
            .iter()
            .filter(|&(_name, non_null)| *non_null)
            .map(|(name, _non_null)| name.to_ascii_lowercase())
            .collect::<HashSet<_>>();

        let mut index_pragma = conn
            .prepare(&format!("PRAGMA index_list({})", quoted_table))
            .ok()?;
        let index_entries = index_pragma
            .query_map([], |row| {
                Ok::<_, rusqlite::Error>((
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)? != 0,
                    row.get::<_, i64>(4)? != 0,
                ))
            })
            .ok()?
            .filter_map(Result::ok);

        let mut indexes = Vec::new();
        for (index_name, unique, partial) in index_entries {
            let Some(keys) = sqlite_index_keys(&conn, &index_name).filter(|keys| !keys.is_empty())
            else {
                continue;
            };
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

        let mut foreign_key_pragma = conn
            .prepare(&format!("PRAGMA foreign_key_list({})", quoted_table))
            .ok()?;
        let foreign_key_columns = foreign_key_pragma
            .query_map([], |row| row.get::<_, String>(3))
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?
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
            relative_path: relative.to_string_lossy().replace('\\', "/"),
            absolute_path: project.root().join(relative).to_string_lossy().into_owned(),
            database_name: None,
            host: None,
        },
        tables,
        has_prisma_migrations_table.then_some(applied_prisma_migrations),
        applied_drizzle_migration_count,
    ))
}

fn open_inspection_connection(path: &Path) -> rusqlite::Result<Connection> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Connection::open_with_flags(path, flags)
}

/// Return `None` when the database or WAL changes make the copy unsafe to inspect.
fn copy_sqlite_snapshot(
    parent: &Dir,
    name: &Path,
    after_main_copy: &mut impl FnMut(),
) -> io::Result<Option<(tempfile::TempDir, tempfile::TempPath)>> {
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

    let builder = tempfile::Builder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = builder;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        builder
    };
    let temporary = builder.tempdir()?;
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
    let mut copy = tempfile::NamedTempFile::new_in(directory)?;
    let copied = std::io::copy(&mut source.take(*remaining + 1), copy.as_file_mut())?;
    *remaining = remaining
        .checked_sub(copied)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(copy)
}

fn sqlite_index_keys(conn: &Connection, index_name: &str) -> Option<Vec<(u32, Option<String>)>> {
    let quoted_index = quote_sqlite_identifier(index_name);
    let mut pragma = conn
        .prepare(&format!("PRAGMA index_info({quoted_index})"))
        .ok()?;
    // SQLite reports a null column name for expression keys.
    let rows = pragma
        .query_map([], |row| Ok((row.get(0)?, row.get(2)?)))
        .ok()?;
    rows.collect::<Result<_, _>>().ok()
}

fn quote_sqlite_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use crate::core::database_snapshot::sqlite::{
        copy_sqlite_file, copy_stable_sqlite_file, inspect_local_sqlite_file,
        inspect_local_sqlite_file_with_hook, open_inspection_connection,
    };
    use crate::core::database_snapshot::DrizzleMigrations;
    use crate::core::project_listing::list_project;
    use rusqlite::Connection;
    use sitecmd_protocol::engine_abi::SchemaSnapshot;
    use std::path::Path;

    fn snapshot(project: &Path) -> Option<SchemaSnapshot> {
        inspect_local_sqlite_file(
            &list_project(project).unwrap(),
            Path::new("local.db"),
            &DrizzleMigrations::default(),
        )
    }

    #[test]
    fn sqlite_copy_stops_after_a_growing_file_exceeds_the_byte_budget() {
        let source = tempfile::NamedTempFile::new().unwrap();
        source.as_file().set_len(4).unwrap();
        let source = cap_std::fs::File::from_std(source.reopen().unwrap());
        let metadata = source.metadata().unwrap();
        let mut grown_source = std::io::Cursor::new([0; 32]);
        let staging = tempfile::tempdir().unwrap();
        let budget = 8;
        let mut remaining = budget;

        let error = copy_sqlite_file(&mut grown_source, &metadata, staging.path(), &mut remaining)
            .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(grown_source.position(), budget + 1);
        assert_eq!(remaining, budget);
        assert!(std::fs::read_dir(staging.path()).unwrap().next().is_none());
    }

    #[test]
    fn sqlite_copy_rejects_growth_during_copy_using_the_pre_copy_metadata() {
        let source = tempfile::NamedTempFile::new().unwrap();
        source.as_file().set_len(4).unwrap();
        let reader = cap_std::fs::File::from_std(source.reopen().unwrap());
        let staging = tempfile::tempdir().unwrap();
        let mut remaining = 8;
        let copy = copy_stable_sqlite_file(&reader, |before| {
            assert_eq!(before.len(), 4);
            source.as_file().set_len(5).unwrap();
            copy_sqlite_file(&reader, before, staging.path(), &mut remaining)
        })
        .unwrap();

        assert!(
            copy.is_none(),
            "growth during copying must invalidate the staged file"
        );
        assert!(std::fs::read_dir(staging.path()).unwrap().next().is_none());
    }

    #[test]
    fn sqlite_inspection_connection_refuses_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch("CREATE TABLE example (value INTEGER); INSERT INTO example VALUES (7);")
            .unwrap();
        drop(writer);

        let inspection = open_inspection_connection(&path).unwrap();
        assert_eq!(
            inspection
                .query_row("SELECT value FROM example", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            7
        );
        assert_eq!(
            inspection
                .execute("INSERT INTO example VALUES (8)", [])
                .unwrap_err()
                .sqlite_error_code(),
            Some(rusqlite::ErrorCode::ReadOnly)
        );
    }

    #[test]
    fn sqlite_inspection_retries_a_restarted_wal_and_refuses_repeated_restarts() {
        for repeat in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let writer = Connection::open(temp.path().join("local.db")).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                     CREATE TABLE live_schema (id INTEGER);
                     CREATE TABLE _prisma_migrations (migration_name TEXT);
                     INSERT INTO _prisma_migrations VALUES ('0001_live');",
                )
                .unwrap();
            let listing = list_project(temp.path()).unwrap();
            let mut copies = 0;
            let result = inspect_local_sqlite_file_with_hook(
                &listing,
                Path::new("local.db"),
                &DrizzleMigrations::default(),
                || {
                    copies += 1;
                    if repeat || copies == 1 {
                        let busy = writer
                            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                                row.get::<_, u32>(0)
                            })
                            .unwrap();
                        assert_eq!(busy, 0);
                        writer
                            .execute(
                                "INSERT INTO _prisma_migrations VALUES (?1)",
                                [format!("restart_{copies}")],
                            )
                            .unwrap();
                    }
                },
            );
            assert_eq!(copies, 2, "a WAL restart must discard the first copy");
            if repeat {
                assert!(result.is_none(), "both copies raced a WAL restart");
            } else {
                let snapshot = result.unwrap();
                assert!(snapshot.tables.iter().any(|table| table == "live_schema"));
                assert_eq!(
                    snapshot.migration_names.prisma.unwrap(),
                    ["0001_live", "restart_1"]
                );
            }
        }
    }

    #[test]
    fn sqlite_inspection_retries_when_the_live_wal_disappears() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("local.db");
        let mut writer = Some(Connection::open(&path).unwrap());
        writer
            .as_ref()
            .unwrap()
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE live_schema (id INTEGER);
                 PRAGMA wal_checkpoint(FULL);",
            )
            .unwrap();
        assert!(temp.path().join("local.db-wal").is_file());
        let before = std::fs::metadata(&path).unwrap();
        let listing = list_project(temp.path()).unwrap();
        let mut copies = 0;
        let result = inspect_local_sqlite_file_with_hook(
            &listing,
            Path::new("local.db"),
            &DrizzleMigrations::default(),
            || {
                copies += 1;
                drop(writer.take());
                assert!(!temp.path().join("local.db-wal").exists());
                let after = std::fs::metadata(&path).unwrap();
                assert_eq!(after.len(), before.len());
                assert_eq!(after.modified().unwrap(), before.modified().unwrap());
            },
        );
        assert_eq!(copies, 2);
        assert_eq!(result.unwrap().tables, ["live_schema"]);
    }

    #[test]
    fn sqlite_inspection_retries_when_the_main_file_changes_without_a_visible_wal() {
        for mode in ["WAL", "DELETE"] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("local.db");
            let writer = Connection::open(&path).unwrap();
            writer
                .execute_batch(&format!(
                    "PRAGMA auto_vacuum = NONE; PRAGMA journal_mode = {mode};
                     CREATE TABLE _prisma_migrations (migration_name TEXT);
                     INSERT INTO _prisma_migrations VALUES ('0001_initial');"
                ))
                .unwrap();
            if mode == "WAL" {
                writer
                    .execute_batch(
                        "CREATE TABLE reserve_page (id INTEGER); DROP TABLE reserve_page;",
                    )
                    .unwrap();
            }
            drop(writer);
            let wal = temp.path().join("local.db-wal");
            assert!(!wal.exists());
            let handle = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            let original_time = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
            handle.set_times(original_time).unwrap();
            let before = handle.metadata().unwrap();
            let listing = list_project(temp.path()).unwrap();
            let mut copies = 0;

            let result = inspect_local_sqlite_file_with_hook(
                &listing,
                Path::new("local.db"),
                &DrizzleMigrations::default(),
                || {
                    copies += 1;
                    if copies == 1 {
                        let writer = Connection::open(&path).unwrap();
                        writer
                            .execute_batch(
                                "BEGIN; CREATE TABLE added (id INTEGER);
                                 INSERT INTO _prisma_migrations VALUES ('0002_added'); COMMIT;",
                            )
                            .unwrap();
                        assert_eq!(wal.exists(), mode == "WAL");
                        drop(writer);
                        assert!(!wal.exists());
                        if mode == "DELETE" {
                            handle.set_times(original_time).unwrap();
                        }
                        let after = handle.metadata().unwrap();
                        if mode == "WAL" {
                            assert_eq!(after.len(), before.len());
                            assert_ne!(after.modified().unwrap(), before.modified().unwrap());
                        } else {
                            assert_ne!(after.len(), before.len());
                            assert_eq!(after.modified().unwrap(), before.modified().unwrap());
                        }
                    }
                },
            );

            assert_eq!(
                copies, 2,
                "{mode} changed the main database during the copy"
            );
            let snapshot = result.unwrap();
            assert!(snapshot.tables.iter().any(|table| table == "added"));
            assert_eq!(
                snapshot.migration_names.prisma.unwrap(),
                ["0001_initial", "0002_added"]
            );
        }
    }

    #[test]
    fn sqlite_inspection_sees_schema_committed_only_to_the_wal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("local.db");
        let keeper = Connection::open(&path).unwrap();
        keeper
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; BEGIN;")
            .unwrap();
        keeper
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| {
                row.get::<_, u32>(0)
            })
            .unwrap();
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE live_schema (id INTEGER);
                 CREATE TABLE _prisma_migrations (migration_name TEXT);
                 INSERT INTO _prisma_migrations VALUES ('0001_live');",
            )
            .unwrap();
        drop(writer);
        assert!(temp.path().join("local.db-wal").is_file());

        let result = snapshot(temp.path()).unwrap();
        assert!(result.tables.iter().any(|table| table == "live_schema"));
        assert_eq!(result.migration_names.prisma.unwrap(), ["0001_live"]);
        drop(keeper);
    }

    #[test]
    fn sqlite_inspection_refuses_a_wal_that_exceeds_the_combined_copy_budget() {
        let temp = tempfile::tempdir().unwrap();
        let conn = Connection::open(temp.path().join("local.db")).unwrap();
        conn.execute("CREATE TABLE sample (id INTEGER)", [])
            .unwrap();
        drop(conn);
        let wal = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(temp.path().join("local.db-wal"))
            .unwrap();
        wal.set_len(crate::constants::SQLITE_INSPECTION_MAX_BYTES)
            .unwrap();

        assert!(snapshot(temp.path()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_inspection_refuses_a_linked_wal_sidecar() {
        let temp = tempfile::tempdir().unwrap();
        let conn = Connection::open(temp.path().join("local.db")).unwrap();
        conn.execute("CREATE TABLE sample (id INTEGER)", [])
            .unwrap();
        drop(conn);
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("local.db-wal")).unwrap();

        assert!(snapshot(temp.path()).is_none());
    }

    #[test]
    fn unknown_virtual_tables_including_a_migration_table_do_not_hide_sqlite_schema() {
        let temp = tempfile::tempdir().unwrap();
        let conn = Connection::open(temp.path().join("local.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (email TEXT);
             CREATE INDEX user_email ON users(email);
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
             VALUES ('table', 'embeddings', 'embeddings', 0,
                     'CREATE VIRTUAL TABLE embeddings USING vec0(embedding float[3])'),
                    ('table', '_prisma_migrations', '_prisma_migrations', 0,
                     'CREATE VIRTUAL TABLE _prisma_migrations USING vec0(embedding float[3])');
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
        drop(conn);

        let schema = snapshot(temp.path()).expect("ordinary SQLite tables should remain visible");
        assert_eq!(schema.tables, ["users"]);
        assert_eq!(schema.indexes[0].columns, ["email"]);
    }

    #[test]
    fn sqlite_snapshot_records_partial_unique_indexes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("local.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (email TEXT, username TEXT, active INTEGER);
             CREATE UNIQUE INDEX active_email ON users(email) WHERE active = 1;
             CREATE UNIQUE INDEX unique_username ON users(username);",
        )
        .unwrap();

        let snapshot = snapshot(temp.path()).unwrap();
        assert_eq!(snapshot.indexes.len(), 2);
        assert!(snapshot
            .indexes
            .iter()
            .any(|index| { index.columns == ["email"] && index.unique && index.partial }));
        assert!(snapshot
            .indexes
            .iter()
            .any(|index| { index.columns == ["username"] && index.unique && !index.partial }));
    }

    #[test]
    fn expression_indexes_preserve_the_sqlite_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("local.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (tenant_id INTEGER, email TEXT);
             CREATE UNIQUE INDEX users_email ON users(lower(email));
             CREATE UNIQUE INDEX users_tenant_email ON users(tenant_id, lower(email));
             CREATE INDEX users_tenant ON users(tenant_id);",
        )
        .unwrap();

        let snapshot = snapshot(temp.path()).unwrap();
        assert_eq!(snapshot.tables, ["users"]);
        assert!(snapshot
            .indexes
            .iter()
            .any(|index| { index.columns == ["tenant_id"] && !index.unique }));
        assert!(snapshot.indexes.iter().any(|index| {
            index.columns == ["tenant_id"] && index.unique && !index.expression_keys.is_empty()
        }));
    }

    #[cfg(unix)]
    #[test]
    fn unavailable_audit_root_does_not_drop_the_database_snapshot() {
        let temp = tempfile::tempdir().expect("temporary fixture");
        let root = temp.path().join("project");
        std::fs::create_dir(&root).unwrap();
        drop(Connection::open(root.join("local.db")).expect("fixture database"));
        let project = list_project(&root).unwrap();
        std::fs::rename(&root, temp.path().join("relocated")).unwrap();

        let snapshot = inspect_local_sqlite_file(
            &project,
            Path::new("local.db"),
            &DrizzleMigrations::default(),
        )
        .expect("a renamed root must remain readable through its verified directory");

        assert_eq!(snapshot.source.unwrap().relative_path, "local.db");
    }

    #[test]
    fn incomplete_migration_schema_drops_the_snapshot_instead_of_fabricating_empty_evidence() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("local.db");
        let conn = Connection::open(&path).expect("open fixture database");
        conn.execute("CREATE TABLE _prisma_migrations (wrong_column TEXT)", [])
            .expect("create malformed migration table");
        drop(conn);

        assert!(
            snapshot(temp.path()).is_none(),
            "a partial snapshot would make missing-migration evidence inaccurate"
        );
    }
}
