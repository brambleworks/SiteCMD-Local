//! Keyed code finding identities for autofix locate.

use std::path::Path;

use sitecmd_protocol::identity::code_producer_rule_id;
use sitecmd_protocol::sync::ProjectFingerprintKey;

use crate::core::audit::audit_project;

/// The Code Scan rule behind a canonical check ID, or `None` for a web check.
pub fn code_slug(check_id: &str) -> Option<&str> {
    check_id
        .strip_prefix("code_scan.")
        .filter(|slug| !slug.is_empty())
}

/// Every code issue in this checkout as `(check_id, identity, path, line)`.
///
/// The row is the printed line, so it stays a plain tuple rather than a
/// struct that only `locate` would ever read.
#[allow(clippy::type_complexity)]
pub fn identities(
    root: &Path,
    key: &ProjectFingerprintKey,
) -> Result<Vec<(String, String, String, Option<u32>)>, String> {
    let report = audit_project(root, Default::default())?;
    Ok(report
        .issues
        .into_iter()
        .map(|issue| {
            let identity =
                key.location_hash(code_producer_rule_id(&issue.id), &issue.relative_path);
            (issue.check_id, identity, issue.relative_path, issue.line)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sitecmd_protocol::sync::ProjectFingerprintKey;

    fn standin_fixture_repo() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("app/api/signin")).unwrap();
        std::fs::write(
            temp.path().join("app/api/signin/fixture-findings.txt"),
            "\nFixture checkout line that must not enter an artifact.\n",
        )
        .unwrap();
        temp
    }

    #[test]
    fn code_slug_reads_code_scan_ids_only() {
        assert_eq!(code_slug("code_scan.open-redirect"), Some("open-redirect"));
        assert_eq!(code_slug("security.headers.x_content_type_options"), None);
    }

    #[test]
    fn standin_lists_a_module_finding_with_its_keyed_identity() {
        // Locate can omit the keyed identity needed to request a finding.
        let temp = standin_fixture_repo();
        let key = ProjectFingerprintKey::from_bytes([7_u8; 32]);
        let rows = identities(temp.path(), &key).unwrap();
        assert!(rows.iter().any(
            |(check, identity, path, _)| check == "code_scan.standin.rule"
                && *identity
                    == key.location_hash("standin.rule", "app/api/signin/fixture-findings.txt")
                && path == "app/api/signin/fixture-findings.txt"
        ));
    }
}
