use crate::core::database_snapshot::schema::{schema, Table};
use crate::core::database_targets::PostgresTarget;
use ::postgres::types::ToSql;
use ::postgres::{Config as PostgresConfig, NoTls, Row, Transaction};
use sitecmd_protocol::engine_abi::{SchemaSnapshot, SchemaSource};
use std::collections::{HashMap, HashSet};

pub(in crate::core) fn inspect_local_postgres_database(
    target: &PostgresTarget,
) -> Option<SchemaSnapshot> {
    let PostgresTarget {
        absolute_path,
        relative_path,
        connection_url,
        database_name,
        host,
    } = target;
    let database_name = database_name.clone();
    let host = host.clone();
    // The synchronous Postgres client creates its own runtime, so isolate it on
    // an OS thread rather than nesting that runtime inside Tokio.
    let connection_url = connection_url.to_string();
    let absolute_path = absolute_path.clone();
    let relative_path = relative_path.clone();
    std::thread::spawn(move || -> Option<SchemaSnapshot> {
        let mut client = postgres_config(&connection_url).ok()?.connect(NoTls).ok()?;
        let _ = client.simple_query("SET statement_timeout = '3000ms'");
        let _ = client.simple_query("SET idle_in_transaction_session_timeout = '3000ms'");
        // Metadata inspection is intentionally incapable of writing even when
        // the supplied local role has write privileges. Every catalog query
        // below runs inside this server-enforced read-only transaction.
        let mut transaction = client.build_transaction().read_only(true).start().ok()?;

        let table_rows = transaction
            .query(
                "SELECT n.nspname, c.relname
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind IN ('r', 'p')
               AND n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND n.nspname NOT LIKE 'pg_toast%'
               AND n.nspname NOT LIKE 'pg_temp_%'
             ORDER BY n.nspname, c.relname",
                &[],
            )
            .ok()?;

        let migration_tables = table_rows
            .iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect::<Vec<_>>();

        let has_prisma_migrations_table = migration_tables
            .iter()
            .any(|(_, table_name)| table_name.eq_ignore_ascii_case("_prisma_migrations"));
        let applied_prisma_migrations = if let Some((schema_name, _)) = migration_tables
            .iter()
            .find(|(_, table_name)| table_name.eq_ignore_ascii_case("_prisma_migrations"))
        {
            let rows = transaction
                .query(
                    &format!(
                        "SELECT migration_name FROM {}._prisma_migrations ORDER BY migration_name",
                        quote_postgres_identifier(schema_name)
                    ),
                    &[],
                )
                .ok()?;
            let mut migrations = HashSet::new();
            for row in rows {
                migrations.insert(row.try_get::<_, String>(0).ok()?.to_ascii_lowercase());
            }
            migrations
        } else {
            HashSet::new()
        };

        let has_drizzle_migrations_table = migration_tables
            .iter()
            .any(|(_, table_name)| table_name.eq_ignore_ascii_case("__drizzle_migrations"));
        let applied_drizzle_migration_count = if let Some((schema_name, _)) = migration_tables
            .iter()
            .find(|(_, table_name)| table_name.eq_ignore_ascii_case("__drizzle_migrations"))
        {
            let row = transaction
                .query_one(
                    &format!(
                        "SELECT COUNT(*) FROM {}.__drizzle_migrations",
                        quote_postgres_identifier(schema_name)
                    ),
                    &[],
                )
                .ok()?;
            row.try_get::<_, i64>(0).ok()?.max(0) as usize
        } else {
            0
        };

        let selected: Vec<_> = migration_tables
            .into_iter()
            .filter(|(_, name)| {
                !name.eq_ignore_ascii_case("_prisma_migrations")
                    && !name.eq_ignore_ascii_case("__drizzle_migrations")
            })
            .collect();
        let tables = read_table_metadata(&mut transaction, selected)?;

        Some(schema(
            SchemaSource {
                absolute_path: absolute_path.to_string_lossy().into_owned(),
                relative_path,
                database_name,
                host,
            },
            tables,
            has_prisma_migrations_table.then_some(applied_prisma_migrations),
            has_drizzle_migrations_table.then_some(applied_drizzle_migration_count),
        ))
    })
    .join()
    .ok()
    .flatten()
}

type TableKey = (String, String);

#[derive(Default)]
struct TableMetadata {
    columns: Vec<String>,
    non_null: HashSet<String>,
    indexed: HashSet<String>,
    unique_indexes: HashMap<String, HashSet<String>>,
    foreign_keys: HashSet<String>,
}

fn read_table_metadata(
    transaction: &mut Transaction<'_>,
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
        "SELECT c.table_schema::text, c.table_name::text, c.column_name::text, c.is_nullable = 'NO'
         FROM information_schema.columns c
         JOIN unnest($1::text[], $2::text[]) AS selected(schema_name, table_name)
           ON c.table_schema::text = selected.schema_name AND c.table_name::text = selected.table_name
         ORDER BY c.table_schema, c.table_name, c.ordinal_position",
        params,
    ).ok()? {
        let table = metadata.entry(table_key(&row)?).or_default();
        let name: String = row.try_get(2).ok()?;
        if row.try_get::<_, bool>(3).ok()? {
            table.non_null.insert(name.to_ascii_lowercase());
        }
        table.columns.push(name);
    }
    for row in transaction.query(
        "SELECT n.nspname::text, t.relname::text, i.relname::text, ix.indisunique, a.attname::text
         FROM pg_class t
         JOIN pg_namespace n ON n.oid = t.relnamespace
         JOIN unnest($1::text[], $2::text[]) AS selected(schema_name, table_name)
           ON n.nspname::text = selected.schema_name AND t.relname::text = selected.table_name
         JOIN pg_index ix ON t.oid = ix.indrelid
         JOIN pg_class i ON i.oid = ix.indexrelid
         JOIN unnest(ix.indkey) AS key(attnum) ON key.attnum > 0
         JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = key.attnum",
        params,
    ).ok()? {
        let table = metadata.entry(table_key(&row)?).or_default();
        let column = row.try_get::<_, String>(4).ok()?.to_ascii_lowercase();
        table.indexed.insert(column.clone());
        if row.try_get::<_, bool>(3).ok()? {
            let index_name = row.try_get(2).ok()?;
            table.unique_indexes.entry(index_name).or_default().insert(column);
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
    ).ok()? {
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
            indexed_columns: table.indexed,
            unique_index_groups: table.unique_indexes.into_values().collect(),
            foreign_key_columns: table.foreign_keys,
        });
    }
    Some(tables)
}

fn table_key(row: &Row) -> Option<TableKey> {
    Some((row.try_get(0).ok()?, row.try_get(1).ok()?))
}

fn postgres_config(connection_url: &str) -> Result<PostgresConfig, String> {
    let mut config =
        crate::core::database_targets::validated_local_postgres_config(connection_url)?;
    config.connect_timeout(crate::constants::CODE_SCAN_DATABASE_CONNECT_TIMEOUT);
    Ok(config)
}

fn quote_postgres_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use crate::constants::CODE_SCAN_DATABASE_CONNECT_TIMEOUT;
    use crate::core::database_snapshot::postgres::{
        inspect_local_postgres_database, postgres_config,
    };
    use crate::core::database_targets::PostgresTarget;
    use std::path::PathBuf;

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
            "JOIN pg_index",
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
        let config = postgres_config("postgres://localhost/sitecmd").expect("postgres config");

        assert_eq!(
            config.get_connect_timeout(),
            Some(&CODE_SCAN_DATABASE_CONNECT_TIMEOUT),
        );
    }

    #[test]
    fn live_inspection_does_not_panic_inside_a_tokio_runtime() {
        // The synchronous client must stay off the async runtime.
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(async {
            inspect_local_postgres_database(&PostgresTarget {
                absolute_path: PathBuf::from("/tmp/.env.local"),
                relative_path: ".env.local".into(),
                connection_url: "postgres://localhost:59999/none".into(),
                database_name: None,
                host: None,
            })
        });
        assert!(result.is_none());
    }
}
