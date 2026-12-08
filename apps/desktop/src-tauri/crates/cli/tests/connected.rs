use std::process::Command;

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::cli_binary;

#[test]
fn connected_without_submit_is_a_usage_error() {
    let result = Command::new(cli_binary())
        .args(["connected", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(
        stderr.contains("sitecmd connected --submit --dry-run"),
        "{stderr}"
    );
}

#[test]
fn connected_rejects_the_database_option() {
    let result = Command::new(cli_binary())
        .args(["connected", "--submit", "--dry-run", "--db", "sitecmd.db"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains("Unknown option: --db"), "{stderr}");
}
