//! Fixtures the connected command tests share: a clean checkout to audit, a
//! site's connection export with its secrets, and clients built against a
//! local double of the connected service.

use std::path::{Path, PathBuf};

use crate::connected_export::{encode_site_connection, ExportSource, ImportedSiteConnection};
use crate::connected_service::ConnectedServiceClient;

pub(crate) const ENVIRONMENT_URL: &str = "https://example.com";
pub(crate) const CI_TOKEN: &str = "sitecmd_ci_0123456789abcdef0123456789abcdef";

/// Build every client against the local double instead of the endpoint this
/// build was configured with.
pub(crate) fn through(
    origin: &str,
) -> impl Fn(&str) -> Result<ConnectedServiceClient, String> + '_ {
    move |token| ConnectedServiceClient::for_test_endpoint(origin, token)
}

/// An export file and a CI token set under a test-specific variable.
pub(crate) fn exported_site(
    directory: &Path,
    site_id: &str,
    variable_prefix: &str,
) -> (ExportSource, String) {
    let export = directory.join("connection.json");
    let rendered = encode_site_connection(&ImportedSiteConnection {
        site_id: site_id.into(),
        environment_scope_key: ENVIRONMENT_URL.into(),
        fingerprint_key_version: 1,
        fingerprint_key: [7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN],
    })
    .expect("export");
    std::fs::write(&export, rendered.as_slice()).expect("write export");
    let token_env = format!("{variable_prefix}_TOKEN");
    std::env::set_var(&token_env, CI_TOKEN);
    (ExportSource::File(export), token_env)
}

/// A one-commit git checkout with a finding for the audit to report, clean so
/// its basis can be exact. Answers the checkout guard, root and head commit.
pub(crate) fn clean_checkout() -> (tempfile::TempDir, PathBuf, String) {
    let repo = crate::test_home::tempdir();
    let root = repo.path().to_path_buf();
    std::fs::write(
        root.join("package.json"),
        "{\"name\": \"cli-submit-fixture\", \"version\": \"1.0.0\"}\n",
    )
    .expect("project marker");
    std::fs::write(
        root.join("app.js"),
        "export function render(input) {\n  return eval(input);\n}\n",
    )
    .expect("source file");

    let git = |args: &[&str]| {
        let run = crate::core::git::run_git_command(
            &root,
            args,
            crate::constants::AUTOFIX_GIT_TIMEOUT,
            None,
        )
        .expect("git command");
        assert!(run.ok(), "git {args:?}: {}", run.stderr);
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "one commit"]);

    let (head, clean) =
        crate::core::git::checkout_head_and_clean(&root.to_string_lossy()).expect("checkout");
    assert!(clean, "fixture checkout is dirty");
    (repo, root, head)
}
