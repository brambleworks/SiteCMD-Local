use std::process::Command;

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::cli_binary;

#[test]
fn extra_connection_argument_never_echoes_an_expanded_secret() {
    let fragment = "fingerprint_key:synthetic-key-fixture";
    for args in [
        &["gate", "--connection-export", "schema_version:1"][..],
        &["connected"],
        &["deploy"],
        &["scan", "--url", "https://example.com"],
        &["init", "https://example.com"],
        &["fix"],
        &["watch"],
        &["check"],
        &["rules"],
        &["audit", "."],
    ] {
        let output = Command::new(cli_binary())
            .args(args)
            .arg(fragment)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!stderr.contains(fragment), "{stderr}");
        assert!(
            stderr.contains(&format!("sitecmd {} --help", args[0])),
            "{stderr}"
        );
    }
}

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
        stderr.starts_with("Error: ")
            && stderr.contains("The variable named by --connection-env is missing or empty."),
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

#[test]
fn credential_flags_reject_inlined_values_without_echoing_them() {
    for (flag, value, expected) in [
        (
            "--connection-env",
            "sitecmd-ci-fixture-credential",
            "--connection-env needs a variable name",
        ),
        (
            "--token-env",
            "sitecmd-ci-fixture-credential",
            "--token-env needs a variable name",
        ),
        (
            "--connection-export",
            "{fingerprint_key:fixture}",
            "--connection-export needs a file path",
        ),
    ] {
        let result = Command::new(cli_binary())
            .args(["gate", flag, value])
            .output()
            .unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(!stderr.contains(value), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[test]
fn missing_or_empty_default_connection_explains_secret_setup() {
    for value in [None, Some("")] {
        let mut command = Command::new(cli_binary());
        command.arg("gate");
        if let Some(value) = value {
            command.env("SITECMD_CONNECTION", value);
        } else {
            command.env_remove("SITECMD_CONNECTION");
        }
        let result = command.output().unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(stderr.contains("Map the SITECMD_CONNECTION secret into this step's environment. If the repository has no secret, run `sitecmd connect <url>` from its checkout."), "{stderr}");
    }
}
