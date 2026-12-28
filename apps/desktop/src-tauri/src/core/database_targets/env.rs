use crate::core::database_targets::{
    is_local_db_host, is_mysql_database_target, validate_local_database_target,
};
use sitecmd_protocol::database_env::{
    is_local_dev_env_file, looks_like_database_url_key, looks_like_literal_database_url,
    EnvFileSnapshot,
};

pub(in crate::core) fn summarize_remote_local_dev_database_targets(
    env_files: &[EnvFileSnapshot],
) -> Option<(&EnvFileSnapshot, String)> {
    let mut findings = Vec::new();

    for file in env_files
        .iter()
        .filter(|file| is_local_dev_env_file(&file.relative_path))
    {
        for (key, value) in file.entries_in_order() {
            if !looks_like_database_url_key(key) || !looks_like_literal_database_url(value) {
                continue;
            }

            let summary = if is_mysql_database_target(value) {
                is_remote_mysql_target(value).then_some("mysql remote host")
            } else if is_postgres_database_target(value)
                && validate_local_database_target(value).is_err()
                && !looks_like_container_service_host(value)
            {
                Some("postgres remote host")
            } else {
                None
            };
            if let Some(summary) = summary {
                findings.push((
                    file,
                    format!("{} defines {} -> {}", file.relative_path, key, summary),
                ));
            }
        }
    }

    if findings.is_empty() {
        return None;
    }

    let anchor = findings[0].0;
    let summary = findings
        .iter()
        .map(|(_, detail)| detail.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Some((anchor, summary))
}

fn is_postgres_database_target(value: &str) -> bool {
    value
        .trim()
        .trim_matches(['"', '\''])
        .split_once(':')
        .is_some_and(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("postgres") || scheme.eq_ignore_ascii_case("postgresql")
        })
}

pub(super) fn is_remote_mysql_target(value: &str) -> bool {
    let normalized = value.trim().trim_matches(['"', '\'']);
    let Some((_, target)) = normalized.split_once("://") else {
        return false;
    };
    let authority = target.split(['/', '?', '#']).next().unwrap_or_default();
    let address = authority
        .rsplit_once('@')
        .map_or(authority, |(_, address)| address);
    // Parse only the address after discarding userinfo and the rest of the URL.
    url::Url::parse(&format!("mysql://{address}"))
        .ok()
        .is_some_and(|url| {
            url.host_str().is_some_and(|host| {
                let address = host.trim_matches(['[', ']']);
                !is_local_db_host(address) && !is_container_service_host(host)
            })
        })
}

/// Recognize single-label container DNS hosts as local infrastructure.
/// The deep-scan connection gate still requires loopback.
fn looks_like_container_service_host(value: &str) -> bool {
    let normalized = value.trim().trim_matches('"').trim_matches('\'');
    let Ok(url) = url::Url::parse(normalized) else {
        return false;
    };
    url.host_str().is_some_and(is_container_service_host)
}

fn is_container_service_host(host: &str) -> bool {
    !host.is_empty() && !host.contains('.') && !host.contains(':')
}

#[cfg(test)]
mod tests {
    use crate::core::database_targets::env::summarize_remote_local_dev_database_targets;
    use sitecmd_protocol::database_env::parse_env_file;

    #[test]
    fn remote_database_summaries_follow_declaration_order() {
        // Iterating the lookup map can reorder remote database declarations.
        let first = "PRIMARY_DATABASE_URL=postgres://user:pw@first.example/db";
        let second = "REPLICA_DATABASE_URL=postgres://user:pw@second.example/db";
        let forward = parse_env_file(
            ".env.local".into(),
            ".env.local".into(),
            format!("{first}\n{second}"),
        )
        .unwrap();
        let mut reverse = forward.clone();
        reverse.content = format!("{second}\n{first}");

        let first_summary = ".env.local defines PRIMARY_DATABASE_URL -> postgres remote host";
        let second_summary = ".env.local defines REPLICA_DATABASE_URL -> postgres remote host";
        for (file, expected) in [
            (forward, format!("{first_summary}; {second_summary}")),
            (reverse, format!("{second_summary}; {first_summary}")),
        ] {
            let (_, summary) = summarize_remote_local_dev_database_targets(&[file]).unwrap();
            assert_eq!(summary, expected);
        }
    }
}
