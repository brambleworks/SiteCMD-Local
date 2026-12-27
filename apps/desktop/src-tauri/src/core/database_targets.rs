use std::path::{Path, PathBuf};
use std::str::FromStr;
use tokio_postgres::config::Host as PostgresHost;
use tokio_postgres::Config as PostgresConfig;
use url::Url;

mod discovery;
mod env;
pub(super) use crate::core::database_targets::discovery::{
    collect_local_targets, PostgresTarget, Target,
};
pub(super) use crate::core::database_targets::env::summarize_remote_local_dev_database_targets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDatabaseKind {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDatabaseTarget {
    pub kind: LocalDatabaseKind,
    pub host: Option<String>,
    pub database: Option<String>,
}

#[tracing::instrument(skip(raw))]
pub fn validate_local_database_target(raw: &str) -> Result<LocalDatabaseTarget, String> {
    let normalized = strip_wrapping_quotes(raw.trim());
    if normalized.is_empty() {
        return Err("Database target is empty.".into());
    }

    if looks_like_sqlite_target(normalized) {
        return Ok(LocalDatabaseTarget {
            kind: LocalDatabaseKind::Sqlite,
            host: None,
            database: sqlite_database_name(normalized),
        });
    }

    let scheme = normalized
        .split_once(':')
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .unwrap_or_default();

    if is_mysql_database_target(normalized) {
        return Err(
            "MySQL and MariaDB inspection is not supported. SiteCMD currently inspects only local SQLite and PostgreSQL targets."
                .into(),
        );
    }

    if matches!(scheme.as_str(), "postgres" | "postgresql") {
        let config = validated_local_postgres_config(normalized)?;
        let host = config.get_hosts().first().map(postgres_host_display);
        return Ok(LocalDatabaseTarget {
            kind: LocalDatabaseKind::Postgres,
            host,
            database: config.get_dbname().map(str::to_string),
        });
    }

    let parsed = Url::parse(normalized).map_err(|_| {
        "Only explicit local SQLite or PostgreSQL database URLs are allowed for DB deep scans."
            .to_string()
    })?;

    let kind = match parsed.scheme() {
        "sqlite" | "file" => LocalDatabaseKind::Sqlite,
        _ => {
            return Err(format!(
                "Unsupported database scheme '{}'. Only local SQLite or PostgreSQL targets are allowed.",
                parsed.scheme()
            ))
        }
    };

    Ok(LocalDatabaseTarget {
        kind,
        host: None,
        database: sqlite_database_name(normalized),
    })
}

pub fn is_mysql_database_target(raw: &str) -> bool {
    let normalized = strip_wrapping_quotes(raw.trim());
    normalized.split_once(':').is_some_and(|(scheme, _)| {
        matches!(
            scheme.to_ascii_lowercase().as_str(),
            "mysql" | "mysql2" | "mariadb"
        )
    })
}

/// Reject non-local driver targets, including libpq `hostaddr` and multi-host
/// fallbacks, before opening a socket.
pub fn validated_local_postgres_config(raw: &str) -> Result<PostgresConfig, String> {
    let normalized = strip_wrapping_quotes(raw.trim());
    if !normalized
        .split_once(':')
        .is_some_and(|(scheme, _)| matches!(scheme, "postgres" | "postgresql"))
    {
        return Err("Only PostgreSQL URLs can be inspected as PostgreSQL targets.".to_string());
    }

    let config = PostgresConfig::from_str(normalized)
        .map_err(|error| format!("Invalid local PostgreSQL URL: {error}"))?;
    // A line break here would reach whatever listens on the port as a line of its own.
    let texts = [config.get_user(), config.get_dbname()];
    let texts = texts.into_iter().flatten().map(str::as_bytes);
    if texts
        .chain(config.get_password())
        .any(|text| text.iter().any(u8::is_ascii_control))
    {
        return Err("A PostgreSQL URL can't contain control characters.".into());
    }
    if config.get_hosts().is_empty() && config.get_hostaddrs().is_empty() {
        return Err(
            "DB deep scans require an explicit local loopback host or Unix socket. Remote or ambiguous database targets are not allowed."
                .to_string(),
        );
    }

    for host in config.get_hosts() {
        match host {
            PostgresHost::Tcp(host) if !is_local_db_host(host) => {
                return Err(format!(
                    "Remote database host '{}' is not allowed for DB deep scans. Use SQLite, localhost, 127.0.0.1, ::1, or a local Unix socket instead.",
                    host
                ));
            }
            PostgresHost::Tcp(_) => {}
            #[cfg(unix)]
            PostgresHost::Unix(path) if !path.is_absolute() => {
                return Err(
                    "PostgreSQL Unix socket targets must use an absolute local path.".to_string(),
                );
            }
            #[cfg(unix)]
            PostgresHost::Unix(_) => {}
        }
    }
    for address in config.get_hostaddrs() {
        if !address.is_loopback() {
            return Err(format!(
                "Remote PostgreSQL hostaddr '{}' is not allowed for DB deep scans.",
                address
            ));
        }
    }

    Ok(config)
}

/// The connections that a project's URL may ask for, one for each address. Its other settings stay
/// out, because server options can load a library into the server.
pub(super) fn local_postgres_connections(raw: &str) -> Result<Vec<PostgresConfig>, String> {
    let url = validated_local_postgres_config(raw)?;
    let mut config = PostgresConfig::new();
    config.ssl_mode(url.get_ssl_mode());
    if let Some(user) = url.get_user() {
        config.user(user);
    }
    if let Some(password) = url.get_password() {
        config.password(password);
    }
    if let Some(database) = url.get_dbname() {
        config.dbname(database);
    }
    let port = |index| match url.get_ports() {
        [] => Ok(5432),
        [port] => Ok(*port),
        ports => ports
            .get(index)
            .copied()
            .ok_or("The PostgreSQL URL names a host without a port."),
    };
    let at = |address: &str, port| config.clone().host(address).port(port).clone();
    let mut connections = Vec::new();
    for (index, address) in url.get_hostaddrs().iter().enumerate() {
        connections.push(at(&address.to_string(), port(index)?));
    }
    if !connections.is_empty() {
        return Ok(connections);
    }
    for (index, host) in url.get_hosts().iter().enumerate() {
        let port = port(index)?;
        match host {
            // No name reaches the resolver, which could answer with another machine. A server
            // often listens on the IPv4 address alone, and any program can take the other.
            PostgresHost::Tcp(name) if name.eq_ignore_ascii_case("localhost") => {
                connections.extend([at("127.0.0.1", port), at("::1", port)]);
            }
            PostgresHost::Tcp(address) => {
                connections.push(at(address, port));
            }
            #[cfg(unix)]
            PostgresHost::Unix(directory) => {
                use std::os::unix::fs::FileTypeExt;
                // A checkout can hold a link to another program's socket, but never a socket.
                let socket = directory.join(format!(".s.PGSQL.{port}"));
                if !socket
                    .symlink_metadata()
                    .is_ok_and(|socket| socket.file_type().is_socket())
                {
                    return Err("The PostgreSQL URL names a folder without a socket.".into());
                }
                connections.push(config.clone().host_path(directory).port(port).clone());
            }
        }
    }
    Ok(connections)
}

fn postgres_host_display(host: &PostgresHost) -> String {
    match host {
        PostgresHost::Tcp(host) => host.clone(),
        #[cfg(unix)]
        PostgresHost::Unix(path) => path.to_string_lossy().into_owned(),
    }
}

#[tracing::instrument(skip(raw, project_root, env_file_path), fields(has_env_file = env_file_path.is_some()))]
pub fn resolve_local_sqlite_path(
    raw: &str,
    project_root: &Path,
    env_file_path: Option<&Path>,
) -> Option<PathBuf> {
    let candidate = sqlite_candidate_path(raw, project_root, env_file_path)?;
    bound_local_sqlite_path(&candidate, project_root)
}

fn sqlite_candidate_path(
    raw: &str,
    project_root: &Path,
    env_file_path: Option<&Path>,
) -> Option<PathBuf> {
    let target = validate_local_database_target(raw).ok()?;
    if target.kind != LocalDatabaseKind::Sqlite {
        return None;
    }

    let normalized = strip_wrapping_quotes(raw.trim());
    let lower = normalized.to_ascii_lowercase();
    if normalized == ":memory:" || lower == "sqlite::memory:" || lower == "file::memory:" {
        return None;
    }

    let path_value = normalized
        .strip_prefix("sqlite:")
        .or_else(|| normalized.strip_prefix("file:"))
        .unwrap_or(normalized);
    let path_value = path_value
        .split_once('?')
        .map_or(path_value, |(path, _)| path);
    let slashes = path_value.bytes().take_while(|&byte| byte == b'/').count();
    let path_value = match slashes {
        0 | 1 => path_value,
        _ if path_value[slashes..].starts_with('\\') => return None,
        2 => &path_value[2..],
        _ if cfg!(windows) && Path::new(&path_value[slashes..]).is_absolute() => {
            &path_value[slashes..]
        }
        _ => &path_value[slashes - 1..],
    };
    if matches!(
        path_value.as_bytes(),
        [b'\\', b'/' | b'\\', ..] | [b'/', b'\\', ..]
    ) {
        return None;
    }
    let candidate = Path::new(path_value);
    let candidate = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if matches!(
        candidate.components().next(),
        Some(std::path::Component::Prefix(_))
    ) {
        return None;
    } else if let Some(env_path) = env_file_path.and_then(Path::parent) {
        env_path.join(candidate)
    } else {
        project_root.join(candidate)
    };

    Some(candidate)
}

fn bound_local_sqlite_path(candidate: &Path, project_root: &Path) -> Option<PathBuf> {
    let root = project_root.canonicalize().ok()?;
    let dir = crate::core::safe_fs::open_project_dir(&root).ok()?;
    scoped_sqlite_path(candidate, project_root, &root, &dir).map(|relative| root.join(relative))
}

fn scoped_sqlite_path(
    candidate: &Path,
    project_root: &Path,
    root: &Path,
    directory: &cap_std::fs::Dir,
) -> Option<PathBuf> {
    let relative = candidate
        .strip_prefix(project_root)
        .or_else(|_| candidate.strip_prefix(root))
        .ok()?;
    let resolved = directory.canonicalize(relative).ok()?;
    (!resolved.as_os_str().is_empty() && resolved != Path::new(".")).then_some(resolved)
}

fn strip_wrapping_quotes(value: &str) -> &str {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            return &value[1..value.len() - 1];
        }
    }
    value
}

fn looks_like_sqlite_target(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower == ":memory:"
        || lower.starts_with("sqlite:")
        || lower.starts_with("file:")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".db")
}

fn sqlite_database_name(value: &str) -> Option<String> {
    let stripped = strip_wrapping_quotes(value);
    if stripped == ":memory:" {
        return Some(":memory:".into());
    }

    if let Some(rest) = stripped.strip_prefix("sqlite:") {
        return Some(rest.trim_start_matches('/').to_string());
    }

    if let Some(rest) = stripped.strip_prefix("file:") {
        return Some(rest.to_string());
    }

    Some(stripped.to_string())
}

/// Compares the host exactly as the driver receives it.
fn is_local_db_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::core::database_targets::{
        bound_local_sqlite_path, local_postgres_connections, resolve_local_sqlite_path,
        validate_local_database_target, validated_local_postgres_config, LocalDatabaseKind,
    };
    use tempfile::tempdir;
    use tokio_postgres::config::{Host as PostgresHost, SslMode};
    use tokio_postgres::Config as PostgresConfig;

    #[test]
    fn accepts_local_postgres_url() {
        let target =
            validate_local_database_target("postgresql://postgres:postgres@localhost:5432/sitecmd")
                .unwrap();
        assert_eq!(target.kind, LocalDatabaseKind::Postgres);
        assert_eq!(target.host.as_deref(), Some("localhost"));
        assert_eq!(target.database.as_deref(), Some("sitecmd"));
    }

    #[test]
    fn rejects_mysql_urls_as_unsupported_for_inspection() {
        for url in [
            "mysql://root:root@127.0.0.1:3306/sitecmd",
            "mysql2://root:root@localhost:3306/sitecmd",
            "mariadb://root:root@localhost:3306/sitecmd",
        ] {
            let error = validate_local_database_target(url)
                .expect_err("unsupported database engines must fail explicitly");
            assert!(
                error.contains("MySQL and MariaDB inspection is not supported"),
                "unexpected error for {url}: {error}"
            );
        }
    }

    #[test]
    fn accepts_sqlite_targets() {
        let file_target = validate_local_database_target("file:./dev.db").unwrap();
        assert_eq!(file_target.kind, LocalDatabaseKind::Sqlite);

        let memory_target = validate_local_database_target(":memory:").unwrap();
        assert_eq!(memory_target.kind, LocalDatabaseKind::Sqlite);
    }

    #[test]
    fn accepts_local_unix_socket_target() {
        let target =
            validate_local_database_target("postgresql:///sitecmd?host=/var/run/postgresql")
                .unwrap();
        assert_eq!(target.kind, LocalDatabaseKind::Postgres);
        assert_eq!(target.host.as_deref(), Some("/var/run/postgresql"));
    }

    #[test]
    fn rejects_remote_postgres_hosts() {
        let error =
            validate_local_database_target("postgresql://user:pass@db.supabase.co:5432/postgres")
                .unwrap_err();
        assert!(error.contains("Remote database host"));
    }

    #[test]
    fn rejects_non_loopback_container_hostnames() {
        let error = validate_local_database_target("postgres://postgres:postgres@db:5432/sitecmd")
            .unwrap_err();
        assert!(error.contains("Remote database host"));
    }

    #[test]
    fn rejects_remote_hostaddr_even_when_the_visible_host_is_localhost() {
        let error = validated_local_postgres_config(
            "postgresql://user@localhost/sitecmd?hostaddr=203.0.113.8",
        )
        .expect_err("remote hostaddr must not override localhost");
        assert!(error.contains("hostaddr"), "{error}");
    }

    #[test]
    fn rejects_additional_remote_query_hosts() {
        let error = validated_local_postgres_config(
            "postgresql:///sitecmd?host=localhost,db.example.com&load_balance_hosts=random",
        )
        .expect_err("every fallback host must be local");
        assert!(error.contains("db.example.com"), "{error}");
    }

    #[test]
    fn rejects_remote_comma_separated_url_hosts() {
        let error = validated_local_postgres_config(
            "postgresql://user@localhost:5432,192.0.2.4:5432/sitecmd",
        )
        .expect_err("every URL host must be local");
        assert!(error.contains("192.0.2.4"), "{error}");
    }

    #[test]
    fn accepts_multiple_loopback_candidates_even_with_random_load_balancing() {
        let config = validated_local_postgres_config(
            "postgresql://user@localhost:5432,127.0.0.1:5432/sitecmd?load_balance_hosts=random",
        )
        .expect("all resolved candidates are loopback");
        assert_eq!(config.get_hosts().len(), 2);
        assert!(config.get_hostaddrs().is_empty());
    }

    #[test]
    fn a_padded_host_is_not_a_local_one() {
        // Bug: The check looked at a trimmed copy, and the driver then resolved the original name.
        for url in [
            "postgres://user@%20%2Fx.example.com/app",
            "postgres:///app?host=[/x.example.com",
            "postgres:///app?host=[localhost]",
            "postgres://user@%20localhost/app",
        ] {
            assert!(validated_local_postgres_config(url).is_err(), "{url}");
        }
    }

    #[test]
    fn a_connection_keeps_only_the_settings_it_needs() {
        // Bug: `options` in a checkout's URL told a local server which library to load.
        let connections = local_postgres_connections(
            "postgres://user:pw@localhost:5433,127.0.0.1:5434/app?options=-c%20a%3Db&application_name=x&sslmode=disable&load_balance_hosts=random",
        )
        .unwrap();
        let mut expected = PostgresConfig::new();
        expected
            .user("user")
            .password("pw")
            .dbname("app")
            .ssl_mode(SslMode::Disable);
        let at = |address: &str, port| expected.clone().host(address).port(port).clone();
        assert_eq!(
            connections,
            [
                at("127.0.0.1", 5433),
                at("::1", 5433),
                at("127.0.0.1", 5434)
            ]
        );

        let address = local_postgres_connections("postgres://localhost/app?hostaddr=127.0.0.2");
        assert_eq!(
            address.unwrap()[0].get_hosts(),
            [PostgresHost::Tcp("127.0.0.2".into())]
        );
    }

    #[test]
    fn a_line_break_in_a_url_reaches_no_service() {
        // Bug: `%0D%0A` in a name put a line of the checkout's choosing on any local port.
        for url in [
            "postgres://a%0D%0Ab@localhost:6379/app",
            "postgres://user:a%0Ab@localhost/app",
            "postgres://localhost/a%0Ab",
        ] {
            let error = validated_local_postgres_config(url).unwrap_err();
            assert!(error.contains("control characters"), "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_a_postgres_socket() {
        // Bug: A committed link named like PostgreSQL's socket led to any other program's socket.
        use std::os::unix::net::UnixListener;

        let directory = tempdir().unwrap();
        let url = format!("postgres:///app?host={}", directory.path().display());
        let socket = directory.path().join(".s.PGSQL.5432");
        let other = directory.path().join("other");
        let _other = UnixListener::bind(&other).unwrap();
        std::os::unix::fs::symlink(&other, &socket).unwrap();
        assert!(local_postgres_connections(&url).is_err());

        std::fs::remove_file(&socket).unwrap();
        let _socket = UnixListener::bind(&socket).unwrap();
        assert!(local_postgres_connections(&url).is_ok());
    }

    #[test]
    fn resolves_sqlite_double_slash_and_file_triple_slash_urls() {
        let project = tempdir().unwrap();
        let db = project.path().join("dev.db");
        std::fs::write(&db, "").unwrap();
        let expected = db.canonicalize().unwrap();
        #[cfg(unix)]
        let file_url = format!("file://{}", db.display());
        #[cfg(windows)]
        let file_url = format!("file:///{}", db.to_string_lossy().replace('\\', "/"));

        for url in ["sqlite://dev.db", file_url.as_str()] {
            assert_eq!(
                resolve_local_sqlite_path(url, project.path(), None),
                Some(expected.clone()),
                "{url}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_sqlite_network_and_device_prefixes() {
        let project = tempdir().unwrap();
        for (url, path) in [
            (r"file:\\fixture\local.db", r"\\fixture\local.db"),
            (r"file:\\?\local.db", r"\\?\local.db"),
            (r"file:\\.\local.db", r"\\.\local.db"),
            (r"file://\fixture.db", r"\fixture.db"),
        ] {
            std::fs::write(project.path().join(path), "").unwrap();
            assert!(
                resolve_local_sqlite_path(url, project.path(), None).is_none(),
                "{url}"
            );
        }
    }

    #[test]
    fn resolves_relative_sqlite_paths_against_env_file() {
        let dir = tempdir().unwrap();
        let env_dir = dir.path().join("apps/web");
        std::fs::create_dir_all(env_dir.join("data")).unwrap();
        let db = env_dir.join("data/dev.db");
        std::fs::write(&db, "").unwrap();
        let path = resolve_local_sqlite_path(
            "file:./data/dev.db",
            dir.path(),
            Some(&env_dir.join(".env.local")),
        );
        assert_eq!(path, Some(db.canonicalize().unwrap()));
    }

    #[test]
    fn security_regression_rejects_absolute_sqlite_paths_outside_project() {
        let project = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let database = outside.path().join("other.db");
        std::fs::write(&database, "").unwrap();

        let path = resolve_local_sqlite_path(
            &format!("file:{}", database.display()),
            project.path(),
            Some(&project.path().join(".env.local")),
        );
        assert!(path.is_none());
    }

    #[test]
    fn security_regression_rejects_relative_sqlite_paths_that_escape_project() {
        let workspace = tempdir().unwrap();
        let project = workspace.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(workspace.path().join("other.db"), "").unwrap();

        let path = resolve_local_sqlite_path(
            "file:../other.db",
            &project,
            Some(&project.join(".env.local")),
        );
        assert!(path.is_none());
    }

    #[test]
    fn security_regression_rejects_sqlite_symlinks_that_escape_project() {
        let project = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_db = outside.path().join("outside.db");
        std::fs::write(&outside_db, "").unwrap();
        let linked_db = project.path().join("linked.db");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_db, &linked_db).expect("symlink db");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&outside_db, &linked_db).expect("symlink db");

        let path = bound_local_sqlite_path(&linked_db, project.path());

        assert!(path.is_none());
    }
    #[test]
    fn dot_root_rejects_unlisted_sqlite() {
        let outside = tempdir().unwrap();
        let database = outside.path().join("other.db");
        std::fs::write(&database, "").unwrap();
        let root = Path::new(".");
        assert!(!database
            .canonicalize()
            .unwrap()
            .starts_with(root.canonicalize().unwrap()));

        assert!(bound_local_sqlite_path(&database, root).is_none());
    }
}
