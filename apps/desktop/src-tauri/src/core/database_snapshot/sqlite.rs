use crate::core::database_snapshot::drizzle::{DrizzleMigrations, DEFAULT_TABLE};
use crate::core::database_snapshot::schema::{schema, Table};
use rusqlite::Connection;
use sitecmd_protocol::engine_abi::{
    SchemaIndex, SchemaIndexExpression, SchemaSnapshot, SchemaSource,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub(in crate::core) fn inspect_local_sqlite_file(
    root: &Path,
    path: &Path,
    drizzle: &DrizzleMigrations,
) -> Option<SchemaSnapshot> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).ok()?;
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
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
            .prepare(&format!("PRAGMA table_info({})", quoted_table))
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
            relative_path: relative_database_path(root, path),
            absolute_path: path.to_string_lossy().into_owned(),
            database_name: None,
            host: None,
        },
        tables,
        has_prisma_migrations_table.then_some(applied_prisma_migrations),
        applied_drizzle_migration_count,
    ))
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

pub(in crate::core) fn relative_database_path(root: &Path, canonical_path: &Path) -> String {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root = std::path::absolute(&root).unwrap_or(root);
    let mut root_components = root.components().peekable();
    let mut database_components = canonical_path.components().peekable();
    while root_components.peek().is_some() && root_components.peek() == database_components.peek() {
        root_components.next();
        database_components.next();
    }

    let mut relative = PathBuf::new();
    for component in root_components {
        if matches!(component, std::path::Component::Normal(_)) {
            relative.push("..");
        }
    }
    for component in database_components {
        if let std::path::Component::Normal(name) = component {
            relative.push(name);
        }
    }
    relative.to_string_lossy().replace('\\', "/")
}

fn quote_sqlite_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use crate::core::database_snapshot::sqlite::inspect_local_sqlite_file;
    use crate::core::database_snapshot::DrizzleMigrations;
    use rusqlite::Connection;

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

        let snapshot =
            inspect_local_sqlite_file(temp.path(), &path, &DrizzleMigrations::default()).unwrap();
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

        let snapshot =
            inspect_local_sqlite_file(temp.path(), &path, &DrizzleMigrations::default()).unwrap();
        assert_eq!(snapshot.tables, ["users"]);
        assert!(snapshot
            .indexes
            .iter()
            .any(|index| { index.columns == ["tenant_id"] && !index.unique }));
        assert!(snapshot.indexes.iter().any(|index| {
            index.columns == ["tenant_id"] && index.unique && !index.expression_keys.is_empty()
        }));
    }

    #[test]
    fn unavailable_audit_root_does_not_drop_the_database_snapshot() {
        let temp = tempfile::tempdir().expect("temporary fixture");
        let path = temp.path().join("local.db");
        drop(Connection::open(&path).expect("fixture database"));
        let root = temp.path().join("unavailable");

        let snapshot = inspect_local_sqlite_file(&root, &path, &DrizzleMigrations::default())
            .expect("root canonicalization failure must not drop database evidence");

        assert_eq!(snapshot.source.unwrap().relative_path, "../local.db");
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
            inspect_local_sqlite_file(temp.path(), &path, &DrizzleMigrations::default()).is_none(),
            "a partial snapshot would make missing-migration evidence inaccurate"
        );
    }
}
