use crate::core::database_snapshot::drizzle::{DrizzleMigrations, DEFAULT_TABLE};
use crate::core::database_snapshot::schema::{schema, Table};
use crate::core::database_targets::PostgresTarget;
use sitecmd_protocol::engine_abi::{
    SchemaIndex, SchemaIndexExpression, SchemaSnapshot, SchemaSource,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Config as PostgresConfig, NoTls, Row, Transaction};

const PRISMA_TABLE: &str = "_prisma_migrations";
const POSTGRES_MAX_IDENTIFIER_BYTES: usize = 63;
const POSTGRES_MAX_INDEX_KEYS: i16 = 32;

pub(in crate::core) fn inspect_local_postgres_database(
    target: &PostgresTarget,
    drizzle: &DrizzleMigrations,
    deadline: Instant,
) -> Option<SchemaSnapshot> {
    // A separate runtime lets the synchronous host wait without nesting Tokio runtimes.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                let snapshot = runtime.block_on(async {
                    tokio::time::timeout_at(deadline.into(), inspect(target, drizzle))
                        .await
                        .ok()
                        .flatten()
                });
                // A system resolver still running on the blocking pool must not hold up the caller.
                runtime.shutdown_background();
                snapshot
            })
            .ok()?
            .join()
            .ok()
            .flatten()
    })
}

async fn inspect(target: &PostgresTarget, drizzle: &DrizzleMigrations) -> Option<SchemaSnapshot> {
    let mut opened = None;
    for config in postgres_configs(&target.connection_url).ok()? {
        match config.connect(NoTls).await {
            Ok(connection) => opened = Some(connection),
            Err(error) if nothing_answered(&error) => continue,
            // The password goes to the first server that answers, and to no other.
            Err(_) => {}
        }
        break;
    }
    let (mut client, connection) = opened?;
    // Drive the connection within the inspection future so expiry drops the socket.
    tokio::select! {
        biased;
        snapshot = read_schema(target, drizzle, &mut client) => snapshot,
        _ = connection => None,
    }
}

async fn read_schema(
    target: &PostgresTarget,
    drizzle: &DrizzleMigrations,
    client: &mut Client,
) -> Option<SchemaSnapshot> {
    let _ = client
        .simple_query("SET statement_timeout = '3000ms'")
        .await;
    let _ = client
        .simple_query("SET idle_in_transaction_session_timeout = '3000ms'")
        .await;
    // Metadata inspection is intentionally incapable of writing even when
    // the supplied local role has write privileges. Every catalog query
    // below runs inside this server-enforced read-only transaction.
    let transaction = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .ok()?;
    // Deparse user-defined functions with their schema qualifiers. A row security policy could run
    // another role's functions as this one, so PostgreSQL refuses such a table instead.
    transaction
        .batch_execute("SET LOCAL search_path = pg_catalog; SET LOCAL row_security = off")
        .await
        .ok()?;

    let table_rows = transaction
        .query(
            "SELECT n.nspname, c.relname
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p')
           AND n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg_toast%'
           AND n.nspname NOT LIKE 'pg_temp_%'
         ORDER BY n.nspname, c.relname",
            &[],
        )
        .await
        .ok()?;

    let migration_tables = table_rows
        .iter()
        .map(table_key)
        .collect::<Option<Vec<_>>>()?;

    let prisma_table = migration_tables
        .iter()
        .find(|(_, table_name)| table_name == PRISMA_TABLE);
    let has_prisma_migrations_table = prisma_table.is_some();
    let applied_prisma_migrations = if let Some(table) = prisma_table {
        let query = format!("SELECT migration_name FROM {}", stored_rows(table));
        let rows = transaction.query(&query, &[]).await.ok()?;
        let mut migrations = HashSet::new();
        for row in rows {
            migrations.insert(row.try_get::<_, String>(0).ok()?.to_ascii_lowercase());
        }
        migrations
    } else {
        HashSet::new()
    };

    let drizzle_table = migration_tables
        .iter()
        .filter(|(namespace, name)| {
            name == drizzle.table()
                && drizzle
                    .schema
                    .as_ref()
                    .is_none_or(|schema| namespace == schema)
        })
        .min_by_key(|(namespace, _)| namespace != "drizzle");
    let applied_drizzle_migration_count = if let Some(table) = drizzle_table {
        let query = format!("SELECT COUNT(*) FROM {}", stored_rows(table));
        let row = transaction.query_one(&query, &[]).await.ok()?;
        Some(row.try_get::<_, i64>(0).ok()?.max(0) as usize)
    } else {
        None
    };

    let selected: Vec<_> = migration_tables
        .iter()
        .filter(|key| {
            let (_, name) = key;
            name != PRISMA_TABLE
                && !name.eq_ignore_ascii_case(DEFAULT_TABLE)
                && drizzle_table != Some(*key)
        })
        .cloned()
        .collect();
    let tables = read_table_metadata(&transaction, selected).await?;

    Some(schema(
        SchemaSource {
            absolute_path: target.absolute_path.to_string_lossy().into_owned(),
            relative_path: target.relative_path.clone(),
            database_name: target.database_name.clone(),
            host: target.host.clone(),
        },
        tables,
        has_prisma_migrations_table.then_some(applied_prisma_migrations),
        applied_drizzle_migration_count,
    ))
}

type TableKey = (String, String);

#[derive(Default)]
struct TableMetadata {
    columns: Vec<String>,
    non_null: HashSet<String>,
    text_columns: HashSet<String>,
    indexes: BTreeMap<String, SchemaIndex>,
    foreign_keys: HashSet<String>,
}

async fn read_table_metadata(
    transaction: &Transaction<'_>,
    selected: Vec<TableKey>,
) -> Option<Vec<Table>> {
    if selected.is_empty() {
        return Some(Vec::new());
    }
    let (schemas, names): (Vec<_>, Vec<_>) = selected
        .iter()
        .map(|(s, t)| (s.as_str(), t.as_str()))
        .unzip();
    let params: &[&(dyn ToSql + Sync)] = &[&schemas, &names];
    let mut metadata: HashMap<TableKey, TableMetadata> = HashMap::new();
    for row in transaction.query(
        "SELECT c.table_schema::text, c.table_name::text, c.column_name::text, c.is_nullable = 'NO',
                c.data_type IN ('text', 'character varying', 'character')
         FROM information_schema.columns c
         JOIN unnest($1::text[], $2::text[]) AS selected(schema_name, table_name)
           ON c.table_schema::text = selected.schema_name AND c.table_name::text = selected.table_name
         ORDER BY c.table_schema, c.table_name, c.ordinal_position",
        params,
    ).await.ok()? {
        let table = metadata.entry(table_key(&row)?).or_default();
        let name: String = row.try_get(2).ok()?;
        if row.try_get::<_, bool>(3).ok()? {
            table.non_null.insert(name.to_ascii_lowercase());
        }
        if row.try_get::<_, bool>(4).ok()? {
            table.text_columns.insert(name.clone());
        }
        table.columns.push(name);
    }
    for row in transaction.query(
        "SELECT n.nspname::text, t.relname::text, i.relname::text, ix.indisunique,
                ix.indpred IS NOT NULL, a.attname::text, key.position::integer,
                CASE WHEN key.attnum = 0 THEN pg_catalog.pg_get_indexdef(i.oid, key.position::integer, true) END
         FROM pg_catalog.pg_class t
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
         JOIN unnest($1::text[], $2::text[]) AS selected(schema_name, table_name)
           ON n.nspname::text = selected.schema_name AND t.relname::text = selected.table_name
         JOIN pg_catalog.pg_index ix ON t.oid = ix.indrelid AND ix.indisvalid AND ix.indnkeyatts <= $3::smallint
         JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid
         JOIN pg_catalog.unnest(ix.indkey) WITH ORDINALITY AS key(attnum, position)
           ON key.position <= ix.indnkeyatts
         LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = key.attnum
         ORDER BY n.nspname, t.relname, i.relname, key.position",
        &[&schemas, &names, &POSTGRES_MAX_INDEX_KEYS],
    ).await.ok()? {
        let key = table_key(&row)?;
        let table = metadata.entry(key.clone()).or_default();
        let index = table.indexes.entry(row.try_get(2).ok()?).or_insert(SchemaIndex {
            table: key.1,
            unique: row.try_get(3).ok()?,
            partial: row.try_get(4).ok()?,
            columns: Vec::new(),
            expression_keys: Vec::new(),
        });
        if let Some(column) = row.try_get::<_, Option<&str>>(5).ok()? {
            index.columns.push(column.to_ascii_lowercase());
        } else {
            let position = u32::try_from(row.try_get::<_, i32>(6).ok()?).ok()?.checked_sub(1)?;
            let expression = row.try_get::<_, Option<&str>>(7).ok()?;
            let column = expression.and_then(lowered_column).filter(|name| table.text_columns.contains(*name));
            index.expression_keys.push(match column {
                Some(column) => SchemaIndexExpression::LowerColumn { position, column: column.to_ascii_lowercase() },
                None => SchemaIndexExpression::Other { position },
            });
        }
    }
    for row in transaction.query(
        "SELECT tc.table_schema::text, tc.table_name::text, kcu.column_name::text
         FROM information_schema.table_constraints tc
         JOIN unnest($1::text[], $2::text[]) AS selected(schema_name, table_name)
           ON tc.table_schema::text = selected.schema_name AND tc.table_name::text = selected.table_name
         JOIN information_schema.key_column_usage kcu
           ON tc.constraint_name = kcu.constraint_name
          AND tc.constraint_schema = kcu.constraint_schema
          AND tc.table_schema = kcu.table_schema
          AND tc.table_name = kcu.table_name
         WHERE tc.constraint_type = 'FOREIGN KEY'",
        params,
    ).await.ok()? {
        metadata.entry(table_key(&row)?).or_default().foreign_keys.insert(
            row.try_get::<_, String>(2).ok()?.to_ascii_lowercase(),
        );
    }
    let mut tables = Vec::with_capacity(selected.len());
    for key in selected {
        let table = metadata.remove(&key).unwrap_or_default();
        tables.push(Table {
            name: key.1,
            columns: table.columns,
            non_null_columns: table.non_null,
            indexes: table.indexes.into_values().collect(),
            foreign_key_columns: table.foreign_keys,
        });
    }
    Some(tables)
}

fn lowered_column(expression: &str) -> Option<&str> {
    let expression = expression.strip_prefix("pg_catalog.").unwrap_or(expression);
    let argument = expression.strip_prefix("lower(")?.strip_suffix(')')?;
    let column = argument
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(")::text"))
        .or_else(|| argument.strip_suffix("::text"))
        .unwrap_or(argument);
    let column = if let Some(quoted) = column.strip_prefix('"') {
        quoted.strip_suffix('"')?
    } else {
        if column.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        column
    };
    let mut bytes = column.bytes();
    if column.len() > POSTGRES_MAX_IDENTIFIER_BYTES
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return None;
    }
    Some(column)
}

fn table_key(row: &Row) -> Option<TableKey> {
    Some((row.try_get(0).ok()?, row.try_get(1).ok()?))
}

fn nothing_answered(error: &dyn std::error::Error) -> bool {
    use std::io::ErrorKind::{
        AddrNotAvailable, ConnectionRefused, HostUnreachable, NetworkUnreachable, TimedOut,
    };
    error
        .source()
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .is_some_and(|error| {
            matches!(
                error.kind(),
                AddrNotAvailable
                    | ConnectionRefused
                    | HostUnreachable
                    | NetworkUnreachable
                    | TimedOut
            )
        })
}

fn postgres_configs(connection_url: &str) -> Result<Vec<PostgresConfig>, String> {
    let mut configs = crate::core::database_targets::local_postgres_connections(connection_url)?;
    for config in &mut configs {
        config.connect_timeout(crate::constants::CODE_SCAN_DATABASE_CONNECT_TIMEOUT);
    }
    Ok(configs)
}

/// All rows of a table. PostgreSQL samples only stored rows, so it refuses a view that took the
/// table's name since it was listed, and that could run its owner's functions as this role.
fn stored_rows((schema, table): &TableKey) -> String {
    format!(
        "ONLY {}.{} TABLESAMPLE SYSTEM (100)",
        quote_postgres_identifier(schema),
        quote_postgres_identifier(table)
    )
}

fn quote_postgres_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use crate::constants::CODE_SCAN_DATABASE_CONNECT_TIMEOUT;
    use crate::core::database_snapshot::postgres::{
        inspect_local_postgres_database, lowered_column, postgres_configs,
    };
    use crate::core::database_snapshot::DrizzleMigrations;
    use crate::core::database_targets::PostgresTarget;
    use std::path::PathBuf;

    #[tokio::test]
    async fn a_silent_postgres_server_times_out() {
        use std::time::{Duration, Instant};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        const SHORT: Duration = Duration::from_millis(200);
        const HARNESS_TIMEOUT: Duration = Duration::from_secs(3);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = PostgresTarget {
            absolute_path: PathBuf::from("/tmp/.env.local"),
            relative_path: ".env.local".into(),
            connection_url: format!(
                "postgres://{}?sslmode=disable",
                listener.local_addr().unwrap()
            ),
            database_name: None,
            host: None,
        };
        let inspection = tokio::task::spawn_blocking(move || {
            inspect_local_postgres_database(
                &target,
                &DrizzleMigrations::default(),
                Instant::now() + SHORT,
            )
        });
        let test_deadline = Instant::now() + HARNESS_TIMEOUT;
        let startup = tokio::time::timeout_at(test_deadline.into(), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut startup = Vec::new();
            stream.read_to_end(&mut startup).await.unwrap();
            startup
        })
        .await
        .expect("the inspection closes the socket before the server times out");
        assert!(
            !startup.is_empty(),
            "the client initiated the startup handshake"
        );
        assert!(inspection.await.unwrap().is_none());
    }

    #[test]
    fn postgres_index_lower_column_labels_have_a_byte_limit() {
        let longest = "a".repeat(63);
        assert_eq!(
            lowered_column(&format!("lower({longest})")),
            Some(longest.as_str())
        );
        let oversized = "a".repeat(64);
        assert_eq!(lowered_column(&format!("lower({oversized})")), None);
    }

    #[test]
    fn postgres_index_expression_labels_cover_catalog_spellings_without_a_server() {
        for (expression, column) in [
            ("lower(email::text)", "email"),
            ("lower((email)::text)", "email"),
            ("pg_catalog.lower(\"Email\")", "Email"),
        ] {
            assert_eq!(lowered_column(expression), Some(column));
        }
        for expression in [
            "project.lower(email)",
            "lower(email || 'fixture-literal')",
            "lower('fixture-literal')",
        ] {
            assert_eq!(lowered_column(expression), None);
        }
    }

    #[test]
    fn table_metadata_uses_three_catalog_queries_for_any_number_of_tables() {
        let source = include_str!("postgres.rs")
            .split_once("#[cfg(test)]")
            .unwrap()
            .0;
        let table_loop = source
            .split_once("for key in selected")
            .or_else(|| source.split_once("for row in table_rows"))
            .unwrap()
            .1;
        let per_table = table_loop.matches(".query(").count();
        let metadata_queries = [
            "FROM information_schema.columns",
            "JOIN pg_catalog.pg_index",
            "FROM information_schema.table_constraints",
        ];
        let total = metadata_queries
            .iter()
            .map(|sql| source.matches(sql).count())
            .sum::<usize>();
        assert_eq!(total, 3);
        assert_eq!(per_table * 200, 0, "per-table catalog round trips");
    }

    #[test]
    fn postgres_inspection_applies_a_connection_deadline_before_connecting() {
        let configs = postgres_configs("postgres://localhost/sitecmd").expect("postgres config");

        assert_eq!(configs.len(), 2);
        for config in configs {
            assert_eq!(
                config.get_connect_timeout(),
                Some(&CODE_SCAN_DATABASE_CONNECT_TIMEOUT),
            );
        }
    }

    #[test]
    fn a_password_goes_only_to_the_first_server_that_answers() {
        // Bug: When a server turned the login down, the next address of the URL got the password.
        use std::net::TcpListener;
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let [first, second] = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let port = |server: &TcpListener| server.local_addr().unwrap().port();
        let ports = [&closed, &first, &second].map(port);
        drop(closed);
        let answers = std::thread::spawn(move || first.accept().map(drop));
        let hosts = ports.map(|port| format!("127.0.0.1:{port}")).join(",");
        let target = PostgresTarget {
            absolute_path: PathBuf::from("/tmp/.env.local"),
            relative_path: ".env.local".into(),
            connection_url: format!("postgres://user:pw@{hosts}/app"),
            database_name: None,
            host: None,
        };
        let deadline = crate::core::database_snapshot::inspection_deadline(None);
        let snapshot =
            inspect_local_postgres_database(&target, &DrizzleMigrations::default(), deadline);
        assert!(snapshot.is_none());
        answers.join().unwrap().unwrap();
        second.set_nonblocking(true).unwrap();
        assert_eq!(
            second.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn live_inspection_does_not_panic_inside_a_tokio_runtime() {
        // Inspection can be called from a Tokio runtime.
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(async {
            inspect_local_postgres_database(
                &PostgresTarget {
                    absolute_path: PathBuf::from("/tmp/.env.local"),
                    relative_path: ".env.local".into(),
                    connection_url: "postgres://localhost:59999/none".into(),
                    database_name: None,
                    host: None,
                },
                &DrizzleMigrations::default(),
                crate::core::database_snapshot::inspection_deadline(None),
            )
        });
        assert!(result.is_none());
    }
}
