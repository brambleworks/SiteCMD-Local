use std::process::Command;

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::cli_binary;

#[test]
fn gate_runtime_error_exits_two() {
    let directory = tempfile::tempdir().unwrap();
    let result = Command::new(cli_binary())
        .args([
            "gate",
            "--connection-env",
            "SITECMD_TEST_MISSING_GATE_EXPORT",
        ])
        .env_remove("SITECMD_TEST_MISSING_GATE_EXPORT")
        .current_dir(directory.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.starts_with("Error: ") && stderr.contains("SITECMD_TEST_MISSING_GATE_EXPORT"),
        "{stderr}"
    );
    assert!(!stderr.contains("--help"), "{stderr}");
}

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

fn assert_ref_is_unknown(args: &[&str]) {
    let result = Command::new(cli_binary())
        .args(args)
        .args(["--deployment-id", "run-42", "--commit", "c0ffee1"])
        .env_remove("SITECMD_CI_TOKEN")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains("Unknown option: --ref"), "{stderr}");
}

#[test]
fn deploy_refuses_the_ref_flag() {
    assert_ref_is_unknown(&["deploy", "--ref", "main", "--site", "site_42"]);
}

#[test]
fn connected_submit_refuses_the_ref_flag() {
    assert_ref_is_unknown(&[
        "connected",
        "--submit",
        "--dry-run",
        "--ref",
        "main",
        "--connection-export",
        "site.sitecmd",
    ]);
}

#[test]
fn deployment_help_lists_environments_without_a_ref_flag() {
    for command in ["deploy", "connected"] {
        let result = Command::new(cli_binary())
            .args([command, "--help"])
            .output()
            .unwrap();
        assert!(result.status.success());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(!stderr.contains("--ref "), "{stderr}");
        assert!(
            stderr.contains("production, preview, staging, or development"),
            "{stderr}"
        );
    }
}
