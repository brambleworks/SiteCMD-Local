use super::*;
use crate::core::project_listing::list_project;
use sitecmd_engine_host::wants::{answer, ReadBudget};
use sitecmd_protocol::engine_abi::{AuditFailure, Refusal, Want, WantAnswer};
use std::fs;
use tempfile::tempdir;

fn database_offers(content: &str, enabled: bool) -> Vec<DatabaseTargetOffer> {
    let root = tempdir().unwrap();
    fs::write(root.path().join(".env"), content).unwrap();
    let listing = list_project(root.path()).unwrap();
    crate::core::engine_facts::session_request(&listing, enabled, 0, &|| false, root.path(), 1024)
        .unwrap()
        .request
        .options
        .databases
}

#[test]
fn sqlite_discovery_does_not_offer_an_oversized_database() {
    use crate::constants::SQLITE_INSPECTION_MAX_BYTES;

    let root = tempdir().unwrap();
    fs::write(
        root.path().join(".env"),
        "DATABASE_URL=sqlite:bounded.db\nSHADOW_DATABASE_URL=sqlite:oversized.db\n",
    )
    .unwrap();
    for (name, size) in [
        ("bounded.db", SQLITE_INSPECTION_MAX_BYTES),
        ("oversized.db", SQLITE_INSPECTION_MAX_BYTES + 1),
    ] {
        fs::File::create(root.path().join(name))
            .unwrap()
            .set_len(size)
            .unwrap();
    }

    let listing = list_project(root.path()).unwrap();
    let inputs =
        crate::core::engine_facts::session_request(&listing, true, 0, &|| false, root.path(), 1024)
            .unwrap();
    assert_eq!(inputs.request.options.databases.len(), 1);
    assert!(matches!(
        inputs.databases.targets.values().next(),
        Some(Target::Sqlite { relative_path, size })
            if relative_path == std::path::Path::new("bounded.db")
                && *size == SQLITE_INSPECTION_MAX_BYTES
    ));
}

#[test]
fn npm_lockfile_offers_obey_the_dependency_byte_limit() {
    use sitecmd_engine_host::wants::MAX_DEPENDENCY_FILE_BYTES;
    use sitecmd_protocol::engine_abi::AuditFileKind;

    let parent = tempdir().unwrap();
    let root = parent.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("package.json"), b"{}").unwrap();
    let lockfile = parent.path().join("package-lock.json");
    fs::File::create(&lockfile)
        .unwrap()
        .set_len(MAX_DEPENDENCY_FILE_BYTES + 1)
        .unwrap();
    let listing = list_project(&root).unwrap();
    let inputs =
        crate::core::engine_facts::session_request(&listing, false, 0, &|| false, &root, 1024)
            .unwrap();
    let offer = inputs
        .request
        .host
        .files
        .iter()
        .find(|offer| offer.path.as_str() == "../package-lock.json")
        .unwrap();
    assert_eq!(offer.kind, AuditFileKind::Dependency {});
    assert_eq!(offer.size, MAX_DEPENDENCY_FILE_BYTES + 1);

    let io = ProjectIo::with_offers(&listing, &inputs.files, &inputs.databases, None);
    assert_eq!(io.read_offer(offer.id, 4).unwrap(), [0; 5]);
    let mut budget = ReadBudget::new(1024, 1024);
    assert_eq!(
        answer(
            &inputs.request,
            &mut budget,
            &io,
            &Want::OfferedFile { id: offer.id },
        )
        .into_parts(),
        (
            WantAnswer::Refused {
                reason: Refusal::TooLarge
            },
            vec![]
        )
    );
}

#[test]
fn dotenv_reads_stop_at_the_shared_scan_text_budget() {
    let root = tempdir().unwrap();
    for name in [".env.local", ".env.development"] {
        fs::write(root.path().join(name), "APP_DEBUG=true\n").unwrap();
    }
    let listing = list_project(root.path()).unwrap();
    let result =
        crate::core::engine_facts::session_request(&listing, true, 0, &|| false, root.path(), 20);
    assert!(matches!(
        result,
        Err(sitecmd_protocol::engine_abi::AuditFailure::TextBudget(20))
    ));
}

#[test]
fn a_dotenv_file_that_no_check_reads_is_a_coverage_gap() {
    // Bug: One NUL byte kept a dotenv file out of the database inspection, and nothing said so.
    let root = tempdir().unwrap();
    fs::write(root.path().join(".env.binary"), "A=1\0\n").unwrap();
    fs::write(root.path().join(".env.large"), "A".repeat(64_001)).unwrap();
    fs::write(root.path().join(".env.local"), "A=1\n").unwrap();
    let listing = list_project(root.path()).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        root.path(),
        100_000,
    )
    .unwrap();
    let mut unread: Vec<_> = inputs
        .unread
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry.reason))
        .collect();
    unread.sort_unstable_by_key(|entry| entry.0);
    assert_eq!(
        unread,
        [
            (".env.binary", Refusal::NotText),
            (".env.large", Refusal::TooLarge)
        ]
    );
}

#[test]
fn a_git_lfs_pointer_is_not_the_file() {
    // Bug: Without its LFS objects, a checkout holds a small pointer in place of a source file, and
    // the scan counted the file as read.
    let root = tempdir().unwrap();
    let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n";
    fs::write(root.path().join("app.ts"), pointer).unwrap();
    fs::write(root.path().join("notes.ts"), format!("// {pointer}")).unwrap();
    let listing = list_project(root.path()).unwrap();
    let io = ProjectIo::new(&listing);
    let read = |name| io.read(&RelPath::parse(name).unwrap(), 1024);
    assert!(read("app.ts").is_err());
    assert!(read("notes.ts").is_ok());
}

#[test]
fn dotenv_entry_overhead_counts_against_the_scan_text_budget() {
    let root = tempdir().unwrap();
    let content = "A=1\nB=2\nC=3\n";
    fs::write(root.path().join(".env"), content).unwrap();
    let listing = list_project(root.path()).unwrap();
    let budget = content.len() as u64 + 3 * 64;
    let request = |budget| {
        crate::core::engine_facts::session_request(
            &listing,
            true,
            0,
            &|| false,
            root.path(),
            budget,
        )
    };

    assert!(matches!(
        request(budget - 1),
        Err(AuditFailure::TextBudget(_))
    ));
    assert_eq!(request(budget).unwrap().remaining_text_bytes, 0);
}

#[test]
fn env_templates_are_not_double_charged_by_database_preflight() {
    let root = tempdir().unwrap();
    let templates = [".env.example", ".env.sample", ".env.template"];
    let content = "APP_DEBUG=true\n";
    for template in templates {
        fs::write(root.path().join(template), content).unwrap();
    }
    let listing = list_project(root.path()).unwrap();
    let budget = (templates.len() * content.len()) as u64;
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        root.path(),
        budget,
    )
    .unwrap();
    assert!(inputs.request.host.local_env.is_empty());
    assert_eq!(inputs.remaining_text_bytes, budget);
}

#[test]
fn git_index_read_failure_does_not_answer_untracked() {
    let root = tempdir().unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(root.path())
        .status()
        .unwrap()
        .success());
    fs::write(root.path().join(".git/index"), "invalid index").unwrap();
    let listing = list_project(root.path()).unwrap();
    let io = ProjectIo::new(&listing);
    assert!(io
        .git_tracked(&[RelPath::parse("tracked.rs").unwrap()])
        .is_err());
}

#[test]
fn offers_carry_no_url_or_credential() {
    // A database offer can expose credentials or a connection URL.
    let offers = database_offers(
        "DATABASE_URL=postgres://user:pw@localhost/db\n\nSHADOW_DATABASE_URL=postgres://user:pw@localhost/shadow\n",
        true,
    );
    let wire = serde_json::to_string(&offers).unwrap();
    for secret in ["postgres://", "user", "pw"] {
        assert!(!wire.contains(secret));
    }
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&wire).unwrap(),
        serde_json::json!([{"id": "db-1", "engine": "postgres"}, {"id": "db-2", "engine": "postgres"}]),
    );
}

#[test]
fn no_offers_without_the_flag() {
    // Database targets can be offered without explicit inspection consent.
    assert!(database_offers("DATABASE_URL=postgres://user:pw@localhost/db\n", false).is_empty());
}

#[test]
fn a_public_database_host_is_never_offered() {
    // A hosted database can be offered to the local database inspector.
    assert!(
        database_offers("DATABASE_URL=postgres://user:pw@db.example.com/db\n", true).is_empty()
    );
}

#[test]
fn tracked_files_answer_from_git() {
    // A Git want can miss indexed files or report untracked files as indexed.
    let root = tempdir().unwrap();
    for file in ["tracked.rs", "untracked.rs", "another.rs"] {
        fs::write(root.path().join(file), "content").unwrap();
    }
    for args in [&["init"][..], &["add", "tracked.rs"]] {
        let output = std::process::Command::new("git")
            .current_dir(root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
    }
    let listing = list_project(root.path()).unwrap();
    let io = ProjectIo::new(&listing);
    let request = test_session(&listing, vec![]);
    let tracked = RelPath::parse("tracked.rs").unwrap();
    let untracked = RelPath::parse("untracked.rs").unwrap();
    let mut budget = ReadBudget::new(0, 0);
    assert_eq!(
        answer(
            &request,
            &mut budget,
            &io,
            &Want::GitTracked {
                paths: vec![untracked, tracked.clone(), tracked.clone()],
            },
        )
        .into_parts(),
        (
            WantAnswer::GitTracked {
                tracked: vec![tracked.clone()]
            },
            vec![]
        ),
    );
    for (path, reason) in [
        (tracked, Refusal::AlreadyAnswered),
        (RelPath::parse("missing.rs").unwrap(), Refusal::NotListed),
    ] {
        assert_eq!(
            answer(
                &request,
                &mut budget,
                &io,
                &Want::GitTracked { paths: vec![path] }
            )
            .into_parts(),
            (WantAnswer::Refused { reason }, vec![]),
        );
    }
}

#[test]
fn a_deleted_or_grown_file_is_refused_after_listing() {
    // Stale file metadata can permit an oversized or missing file read.
    let temp = tempdir().unwrap();
    let file = temp.path().join("app.rs");
    fs::write(&file, b"small").unwrap();
    let listing = list_project(temp.path()).unwrap();
    let io = ProjectIo::new(&listing);
    let path = RelPath::parse("app.rs").unwrap();
    let want = Want::File { path: path.clone() };
    let mut budget = ReadBudget::new(100, 5);

    assert_eq!(io.read(&path, 5).unwrap(), b"small");
    fs::write(&file, b"this file has grown").unwrap();
    assert_eq!(io.read(&path, 5).unwrap(), b"this f");
    assert_eq!(
        answer(
            &crate::core::engine_io::test_session(&listing, vec![]),
            &mut budget,
            &io,
            &want
        )
        .into_parts(),
        (
            WantAnswer::Refused {
                reason: Refusal::TooLarge
            },
            vec![]
        ),
    );
    fs::remove_file(file).unwrap();
    let mut budget = ReadBudget::new(100, 5);
    assert_eq!(
        answer(
            &crate::core::engine_io::test_session(&listing, vec![]),
            &mut budget,
            &io,
            &want
        )
        .into_parts(),
        (
            WantAnswer::Refused {
                reason: Refusal::Unavailable
            },
            vec![]
        ),
    );
}

#[cfg(unix)]
#[test]
fn project_io_refuses_replaced_directories_and_in_root_symlinks() {
    // A directory or file swapped after listing can redirect a read through a symlink.
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let src = temp.path().join("src");
    let outside_src = temp.path().join("outside_src");
    let file = temp.path().join("app.rs");
    fs::create_dir(&outside_src).unwrap();
    fs::write(outside_src.join("lib.rs"), b"normal").unwrap();
    fs::create_dir(&src).unwrap();
    fs::write(src.join("lib.rs"), b"normal").unwrap();
    fs::write(outside.path().join("lib.rs"), b"secret").unwrap();
    fs::write(&file, b"local!").unwrap();
    let listing = list_project(temp.path()).unwrap();
    let io = ProjectIo::new(&listing);

    fs::rename(&src, temp.path().join("moved")).unwrap();
    symlink("moved", &src).unwrap();
    fs::remove_dir_all(&outside_src).unwrap();
    symlink(outside.path(), &outside_src).unwrap();
    fs::remove_file(&file).unwrap();
    symlink("moved/lib.rs", &file).unwrap();

    let mut budget = ReadBudget::new(100, 50);
    for path in ["src/lib.rs", "outside_src/lib.rs", "app.rs"] {
        let want = Want::File {
            path: RelPath::parse(path).unwrap(),
        };
        assert_eq!(
            answer(
                &crate::core::engine_io::test_session(&listing, vec![]),
                &mut budget,
                &io,
                &want
            )
            .into_parts(),
            (
                WantAnswer::Refused {
                    reason: Refusal::Unavailable
                },
                vec![]
            ),
        );
    }
}

#[test]
fn database_offer_from_an_ignored_env_file_is_answered() {
    // Dropping ignored files makes their database offers unreachable.
    use sitecmd_protocol::engine_abi::DatabaseEngine;

    let temp = tempdir().unwrap();
    fs::write(temp.path().join(".gitignore"), ".env\n").unwrap();
    let content = b"DATABASE_URL=sqlite:local.db\n";
    fs::write(temp.path().join(".env"), content).unwrap();
    let database = rusqlite::Connection::open(temp.path().join("local.db")).unwrap();
    database
        .execute("CREATE TABLE example (id INTEGER PRIMARY KEY)", [])
        .unwrap();
    drop(database);
    let listing = list_project(temp.path()).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        listing.root(),
        100,
    )
    .unwrap();
    let io = ProjectIo::with_offers(&listing, &inputs.files, &inputs.databases, None);
    let path = RelPath::parse(".env").unwrap();
    assert!(listing.wire().get(&path).unwrap().ignored);
    assert_eq!(
        inputs.request.options.databases,
        [DatabaseTargetOffer {
            id: "db-1".into(),
            engine: DatabaseEngine::Sqlite
        }],
    );
    let mut budget = ReadBudget::new(100, 50);
    assert_eq!(listing.read_file(&path, 50).unwrap(), content);
    let want = Want::File { path };
    assert_eq!(
        answer(
            &crate::core::engine_io::test_session(&listing, vec![]),
            &mut budget,
            &io,
            &want
        )
        .into_parts(),
        (
            WantAnswer::Refused {
                reason: Refusal::NotListed
            },
            vec![]
        ),
    );
    let want = Want::DatabaseSchema {
        target: "db-1".into(),
    };
    let (answer_metadata, answer_bytes) =
        answer(&inputs.request, &mut budget, &io, &want).into_parts();
    let WantAnswer::DatabaseSchema { snapshot } = answer_metadata else {
        panic!("expected a schema snapshot, received {answer_metadata:?}");
    };
    assert!(answer_bytes.is_empty());
    assert_eq!(snapshot.tables, ["example"]);
    assert_eq!(snapshot.columns.len(), 1);
    assert_eq!(snapshot.columns[0].name, "id");
    assert_eq!(snapshot.source.unwrap().relative_path, "local.db");
}

#[cfg(unix)]
#[test]
fn sqlite_inspection_reads_the_verified_file_not_a_swapped_link() {
    let project = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(
        project.path().join(".env"),
        "DATABASE_URL=sqlite:data/local.db\n",
    )
    .unwrap();
    let data = project.path().join("data");
    fs::create_dir(&data).unwrap();
    let path = data.join("local.db");
    for (path, table) in [
        (&path, "verified_table"),
        (&outside.path().join("local.db"), "outside_table"),
    ] {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute(&format!("CREATE TABLE {table} (id INTEGER)"), [])
            .unwrap();
    }
    let listing = list_project(project.path()).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        listing.root(),
        1024,
    )
    .unwrap();
    let [offer] = inputs.request.options.databases.as_slice() else {
        panic!("expected one verified SQLite offer");
    };
    let io = ProjectIo::with_offers(&listing, &inputs.files, &inputs.databases, None);
    assert_eq!(
        io.database_schema(offer).unwrap().tables,
        ["verified_table"]
    );
    fs::rename(&data, project.path().join("old-data")).unwrap();
    std::os::unix::fs::symlink(outside.path(), &data).unwrap();

    let tables = io.database_schema(offer).map(|snapshot| snapshot.tables);
    assert_eq!(
        tables, None,
        "SQLite followed a parent link swapped in after discovery"
    );
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_classifies_only_builtin_text_lower() {
    crate::core::postgres_test_support::with_live_postgres_test_db("index_lower", |temp, _, client| {
        client.batch_execute(
            "CREATE SCHEMA fixture_index;
             CREATE FUNCTION fixture_index.lower(text) RETURNS text LANGUAGE SQL IMMUTABLE RETURN $1;
             CREATE TABLE lower_target (email VARCHAR(255), active_span daterange);
             CREATE INDEX builtin_text ON lower_target(pg_catalog.lower(email));
             CREATE INDEX builtin_range ON lower_target(pg_catalog.lower(active_span));
             CREATE INDEX custom_function ON lower_target(fixture_index.lower(email::text));",
        ).unwrap();
        let snapshot = requested_database_snapshot(temp.path(), true);
        let keys: Vec<_> = snapshot.indexes.iter()
            .filter(|index| index.table == "lower_target")
            .flat_map(|index| &index.expression_keys)
            .collect();
        use sitecmd_protocol::engine_abi::SchemaIndexExpression::{LowerColumn, Other};
        assert_eq!(keys, [
            &Other { position: 0 },
            &LowerColumn { position: 0, column: "email".into() },
            &Other { position: 0 },
        ]);
    }).unwrap();
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_preserves_expression_and_partial_index_facts() {
    crate::core::postgres_test_support::with_live_postgres_test_db(
        "index_facts",
        |temp, _, client| {
            client
                .batch_execute(
                    "CREATE TABLE users (tenant_id INTEGER, email VARCHAR(255), active BOOLEAN);
                 CREATE UNIQUE INDEX users_email ON users(lower(email)) INCLUDE (tenant_id);
                 CREATE UNIQUE INDEX users_active_email ON users(email) WHERE active;
                 CREATE UNIQUE INDEX users_mixed ON users(tenant_id, (email || 'fixture-literal'));
                 CREATE INDEX users_active ON users(active);",
                )
                .unwrap();
            let wire =
                serde_json::to_value(requested_database_snapshot(temp.path(), true)).unwrap();
            let indexes = wire["indexes"].as_array().unwrap();

            assert!(indexes.contains(&serde_json::json!({
                "table": "users", "columns": [], "unique": true,
                "expression_keys": [{ "kind": "lower_column", "position": 0, "column": "email" }]
            })));
            assert!(indexes.contains(&serde_json::json!({
                "table": "users", "columns": ["email"], "unique": true, "partial": true
            })));
            assert!(indexes.contains(&serde_json::json!({
                "table": "users", "columns": ["tenant_id"], "unique": true,
                "expression_keys": [{ "kind": "other", "position": 1 }]
            })));
            assert!(!wire.to_string().contains("fixture-literal"));

            let legacy =
                serde_json::to_value(requested_database_snapshot(temp.path(), false)).unwrap();
            let legacy_indexes: Vec<_> = legacy["indexes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|index| index["table"] == "users")
                .collect();
            assert_eq!(
                legacy_indexes,
                [
                    &serde_json::json!({ "table": "users", "columns": ["active"], "unique": false }),
                    &serde_json::json!({ "table": "users", "columns": ["tenant_id"], "unique": false }),
                ]
            );
        },
    )
    .unwrap();
}

#[test]
fn sqlite_inventories_configured_drizzle_history() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join(".env"), "DATABASE_URL=sqlite:local.db\n").unwrap();
    let conn = rusqlite::Connection::open(temp.path().join("local.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER);
         CREATE TABLE \"migration-history\" (id INTEGER);
         INSERT INTO \"migration-history\" VALUES (1), (2);
         CREATE TABLE __drizzle_migrations (id INTEGER);
         INSERT INTO __drizzle_migrations VALUES (1);",
    )
    .unwrap();
    fs::write(
        temp.path().join("drizzle.config.ts"),
        "export default defineConfig({
            // migrations: { table: 'comment' },
            dbCredentials: { migrations: { table: 'nested' } },
            'migrations': { table: 'migration-history' },
        });",
    )
    .unwrap();

    let snapshot = requested_database_snapshot(temp.path(), false);
    assert_eq!(snapshot.migration_names.drizzle_count, Some(2));
    assert_eq!(snapshot.tables, ["users"]);

    fs::remove_file(temp.path().join("drizzle.config.ts")).unwrap();
    let snapshot = requested_database_snapshot(temp.path(), false);
    assert_eq!(snapshot.migration_names.drizzle_count, Some(1));
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_inventories_configured_drizzle_history() {
    crate::core::postgres_test_support::with_live_postgres_test_db("drizzle_history", |temp, _, client| {
        client.batch_execute(
            "CREATE SCHEMA \"MigrationSchema\";
             CREATE TABLE \"MigrationSchema\".\"MigrationHistory\" (id INTEGER);
             INSERT INTO \"MigrationSchema\".\"MigrationHistory\" VALUES (1), (2);
             CREATE TABLE public.\"MigrationHistory\" (id INTEGER);
             INSERT INTO public.\"MigrationHistory\" VALUES (1);
             CREATE TABLE public.__drizzle_migrations (id INTEGER);",
        ).unwrap();
        fs::write(
            temp.path().join("drizzle.config.mjs"),
            "export default { migrations: { table: 'MigrationHistory', schema: 'MigrationSchema' } };",
        ).unwrap();

        let snapshot = requested_database_snapshot(temp.path(), false);
        assert_eq!(snapshot.migration_names.drizzle_count, Some(2));
        assert!(snapshot.tables.iter().any(|name| name == "MigrationHistory"));
        assert_eq!(snapshot.tables.iter().filter(|name| *name == "MigrationHistory").count(), 1);
    }).unwrap();
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_runs_no_policy_of_another_role() {
    // Bug: Reading the migration table ran the row security policy that its owner had written.
    crate::core::postgres_test_support::with_live_postgres_test_db(
        "row_policy",
        |temp, url, client| {
            client
                .batch_execute(
                    "DROP ROLE IF EXISTS sitecmd_policy_reader;
             CREATE ROLE sitecmd_policy_reader LOGIN PASSWORD 'fixture';
             CREATE TABLE _prisma_migrations (migration_name TEXT);
             INSERT INTO _prisma_migrations VALUES ('0001_first');
             GRANT SELECT ON _prisma_migrations TO sitecmd_policy_reader;",
                )
                .unwrap();
            let mut url = url::Url::parse(url).unwrap();
            url.set_username("sitecmd_policy_reader").unwrap();
            url.set_password(Some("fixture")).unwrap();
            fs::write(
                temp.path().join(".env.local"),
                format!("DATABASE_URL={url}\n"),
            )
            .unwrap();
            let project = list_project(temp.path()).unwrap();
            let mut schema = |change: &str| {
                client.batch_execute(change).unwrap();
                let inputs = crate::core::engine_facts::session_request(
                    &project,
                    true,
                    0,
                    &|| false,
                    project.root(),
                    1024,
                )
                .unwrap();
                let io = ProjectIo::with_offers(&project, &inputs.files, &inputs.databases, None);
                io.database_schema(&inputs.request.options.databases[0])
            };
            let open = schema("");
            let guarded = schema(
                "ALTER TABLE _prisma_migrations ENABLE ROW LEVEL SECURITY;
             CREATE POLICY all_rows ON _prisma_migrations USING (true);",
            );
            schema("DROP OWNED BY sitecmd_policy_reader; DROP ROLE sitecmd_policy_reader;");
            assert_eq!(
                open.unwrap().migration_names.prisma.unwrap(),
                ["0001_first"]
            );
            assert!(guarded.is_none());
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_runs_no_view_named_like_the_migration_table() {
    // Bug: A table in capitals counted as Prisma's, but the query read the lower-case name, so it
    // ran the functions of another role's view.
    crate::core::postgres_test_support::with_live_postgres_test_db(
        "migration_view",
        |temp, _, client| {
            client
                .batch_execute(
                    r#"CREATE TABLE "_PRISMA_MIGRATIONS" (migration_name TEXT);
             CREATE VIEW _prisma_migrations AS SELECT 'from a view'::text AS migration_name;"#,
                )
                .unwrap();
            let names = requested_database_snapshot(temp.path(), false).migration_names;
            assert_eq!(names.prisma, None);
        },
    )
    .unwrap();
}

fn requested_database_snapshot(
    root: &std::path::Path,
    index_facts: bool,
) -> sitecmd_protocol::engine_abi::SchemaSnapshot {
    let listing = list_project(root).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        listing.root(),
        1024,
    )
    .unwrap();
    let [offer] = inputs.request.options.databases.as_slice() else {
        panic!("expected a single database offer");
    };
    let io = ProjectIo::with_offers(&listing, &inputs.files, &inputs.databases, None);
    let target = offer.id.clone();
    let want = if index_facts {
        Want::DatabaseSchemaWithIndexFacts { target }
    } else {
        Want::DatabaseSchema { target }
    };
    let (WantAnswer::DatabaseSchema { snapshot }, _) =
        answer(&inputs.request, &mut ReadBudget::new(0, 0), &io, &want).into_parts()
    else {
        panic!("expected a database schema snapshot");
    };
    snapshot
}

#[test]
fn remote_mysql_targets_produce_only_redacted_audit_facts() {
    let root = tempdir().unwrap();
    fs::write(
        root.path().join(".env.local"),
        "DATABASE_URL='mysql://fixture-user:fixture%40password@catalog.example:3306/private-db?secret=fixture-query'\n\
         REPLICA_MYSQL_URL=mysql2://fixture-user@192.0.2.10/replica-db\n",
    )
    .unwrap();
    let listing = list_project(root.path()).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        listing.root(),
        1024,
    )
    .unwrap();

    assert!(inputs.request.options.databases.is_empty());
    let wire = serde_json::to_value(&inputs.request).unwrap();
    assert_eq!(
        wire["host"]["remote_database"],
        serde_json::json!({
            "path": ".env.local",
            "summary": ".env.local defines DATABASE_URL -> mysql remote host; .env.local defines REPLICA_MYSQL_URL -> mysql remote host",
        })
    );
    assert!(!wire.to_string().contains("fixture"));
}

#[test]
fn database_ids_follow_discovery_order_across_engines() {
    // Grouping offers by engine can renumber targets found earlier in the dotenv file.
    use sitecmd_protocol::engine_abi::DatabaseEngine;

    let root = tempdir().unwrap();
    drop(rusqlite::Connection::open(root.path().join("local.db")).unwrap());
    fs::write(
        root.path().join(".env"),
        "DATABASE_URL=postgres://user:pw@localhost/db\nDIRECT_URL=sqlite:local.db\nSHADOW_DATABASE_URL=sqlite:local.db\n",
    )
    .unwrap();
    let listing = list_project(root.path()).unwrap();
    let inputs = crate::core::engine_facts::session_request(
        &listing,
        true,
        0,
        &|| false,
        listing.root(),
        1024,
    )
    .unwrap();
    assert_eq!(
        inputs.request.options.databases,
        [
            DatabaseTargetOffer {
                id: "db-1".into(),
                engine: DatabaseEngine::Postgres
            },
            DatabaseTargetOffer {
                id: "db-2".into(),
                engine: DatabaseEngine::Sqlite
            },
        ],
    );
}

#[test]
#[ignore = "requires SITECMD_POSTGRES_TEST_URL pointing at a localhost Postgres maintenance database"]
fn postgres_live_host_answers_an_opaque_schema_request() {
    // Bug: Local Postgres inspection can lose the target or schema between listing and the host answer.
    use crate::core::{
        engine_facts::session_request, postgres_test_support::with_live_postgres_test_db,
    };
    use sitecmd_protocol::engine_abi::{DatabaseEngine, Want, WantAnswer};

    with_live_postgres_test_db("host_answer", |temp, database_url, client| {
        client
            .batch_execute("CREATE TABLE fixture_items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)")
            .unwrap();
        let project = crate::core::project_listing::list_project(temp.path()).unwrap();
        let inputs = session_request(&project, true, 0, &|| false, project.root(), 1024).unwrap();
        let [offer] = inputs.request.options.databases.as_slice() else {
            panic!("expected one opted-in database target");
        };
        assert_eq!(offer.engine, DatabaseEngine::Postgres);
        assert!(!serde_json::to_string(&inputs.request)
            .unwrap()
            .contains(database_url));

        let io = super::ProjectIo::with_offers(&project, &inputs.files, &inputs.databases, None);
        let want = Want::DatabaseSchema {
            target: offer.id.clone(),
        };
        let response = sitecmd_engine_host::wants::answer(
            &inputs.request,
            &mut sitecmd_engine_host::wants::ReadBudget::new(0, 0),
            &io,
            &want,
        );
        let (WantAnswer::DatabaseSchema { snapshot }, bytes) = response.into_parts() else {
            panic!("expected a Postgres schema snapshot");
        };
        assert!(bytes.is_empty());
        assert!(snapshot.tables.iter().any(|table| table == "fixture_items"));
        assert!(snapshot.columns.iter().any(|column| {
            column.table == "fixture_items" && column.name == "name" && column.not_null
        }));
        assert!(!serde_json::to_string(&snapshot)
            .unwrap()
            .contains(database_url));
    })
    .expect("run the localhost Postgres fixture");
}
