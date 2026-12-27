use crate::core::database_snapshot::sqlite::{
    copy_sqlite_file, copy_stable_sqlite_file, inspect_local_sqlite_file,
    inspect_local_sqlite_file_with_hook, Inspection,
};
use crate::core::database_snapshot::{inspection_deadline, DrizzleMigrations};
use crate::core::project_listing::list_project;
use rusqlite::Connection;
use sitecmd_protocol::engine_abi::SchemaSnapshot;
use std::path::Path;
use std::time::Instant;

fn snapshot(project: &Path) -> Option<SchemaSnapshot> {
    inspect_local_sqlite_file(
        &list_project(project).unwrap(),
        Path::new("local.db"),
        &DrizzleMigrations::default(),
        inspection_deadline(None),
    )
}

#[test]
fn a_generated_value_cannot_fill_memory() {
    // Bug: A table of a few kilobytes made half a megabyte of text for each row.
    for (rows, inspected) in [(4, true), (40, false)] {
        let temp = tempfile::tempdir().unwrap();
        let writer = Connection::open(temp.path().join("local.db")).unwrap();
        writer
            .execute_batch(&format!(
                "CREATE TABLE _prisma_migrations (
                     id INTEGER,
                     migration_name TEXT AS (format('%.*c', 500000, 'x')) VIRTUAL
                 );
                 WITH RECURSIVE ids(id) AS
                     (VALUES (1) UNION ALL SELECT id + 1 FROM ids LIMIT {rows})
                 INSERT INTO _prisma_migrations (id) SELECT id FROM ids;"
            ))
            .unwrap();
        assert_eq!(snapshot(temp.path()).is_some(), inspected, "{rows}");
    }
}

#[test]
fn a_query_stops_at_the_deadline() {
    // Bug: An endless query in a project's database held the audit past its deadline.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("local.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE example (value)")
        .unwrap();
    let count = |limit, deadline| {
        let sql = format!(
            "WITH RECURSIVE n(x) AS (VALUES (1) UNION ALL SELECT x + 1 FROM n LIMIT {limit})
             SELECT max(x) FROM n"
        );
        let inspection = Inspection::open(&path, deadline).unwrap();
        inspection.rows(&sql, |row| row.get::<_, i64>(0).ok())
    };
    assert_eq!(count(5, inspection_deadline(None)), Some(vec![5]));
    let started = Instant::now();
    let deadline = started + std::time::Duration::from_millis(50);
    assert_eq!(count(i64::MAX, deadline), None);
    assert_eq!(inspection_deadline(Some(started)), started);
}

#[test]
fn a_virtual_table_with_a_forged_root_page_is_refused() {
    // Bug: A stored root page passed the filter, and the table's module then ran the file's
    // own views.
    let temp = tempfile::tempdir().unwrap();
    let writer = Connection::open(temp.path().join("local.db")).unwrap();
    writer
        .execute_batch(
            "CREATE TABLE posts (id INTEGER);
             CREATE VIRTUAL TABLE notes USING fts5(body);",
        )
        .unwrap();
    let honest = snapshot(temp.path()).unwrap().tables;
    assert!(honest.contains(&"posts".to_owned()), "{honest:?}");
    assert!(!honest.contains(&"notes".to_owned()), "{honest:?}");

    writer
        .execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET rootpage = 2 WHERE name = 'notes';",
        )
        .unwrap();
    assert!(snapshot(temp.path()).is_none());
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

    let error =
        copy_sqlite_file(&mut grown_source, &metadata, staging.path(), &mut remaining).unwrap_err();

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

    let inspection = Inspection::open(&path, inspection_deadline(None))
        .unwrap()
        .connection;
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
            inspection_deadline(None),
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
        inspection_deadline(None),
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
                .execute_batch("CREATE TABLE reserve_page (id INTEGER); DROP TABLE reserve_page;")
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
            inspection_deadline(None),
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
        inspection_deadline(None),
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
