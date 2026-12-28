use std::process::Command;

#[path = "support/cli_binary.rs"]
mod cli_binary;
#[path = "support/saved_scan.rs"]
mod saved_scan;
use cli_binary::cli_binary;

const OPTION_VALUE_FIXTURE: &str =
    "{site_id:synthetic-site-fixture,fingerprint_key:synthetic-key-fixture}";

fn assert_safe_option_error(output: std::process::Output, expected: &str) {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2), "expected {expected}");
    for fragment in [
        "synthetic-site-fixture",
        "fingerprint_key",
        "synthetic-key-fixture",
    ] {
        assert!(!stderr.contains(fragment), "expected {expected}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(fragment),
            "expected {expected}"
        );
    }
    assert!(
        stderr.contains(expected),
        "expected {expected}, got {stderr}"
    );
}

#[test]
fn missing_option_values_do_not_swallow_an_inline_connection_secret() {
    let token = format!("--connection-export={OPTION_VALUE_FIXTURE}");
    for (args, flag) in [
        (&["deploy"][..], "--ordering-epoch"),
        (&["deploy"][..], "--publish-sequence"),
        (&["connected", "--submit"][..], "--ordering-epoch"),
        (&["connected", "--submit"][..], "--publish-sequence"),
        (&["audit", "."][..], "--format"),
        (&["rules"][..], "--format"),
    ] {
        let output = Command::new(cli_binary())
            .args(args)
            .arg(flag)
            .arg(&token)
            .output()
            .unwrap();
        assert_safe_option_error(output, &format!("Missing value for {flag}"));
    }
}

#[test]
fn connect_refuses_to_expose_secrets_without_a_terminal() {
    let output = Command::new(cli_binary())
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "connect",
            "https://example.com",
            "--repo",
            "example/repo",
            "--connect-origin",
            "http://127.0.0.1:1",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("Run sitecmd connect in a terminal"));
}

#[test]
fn autofix_help_only_lists_local_commands() {
    let output = Command::new(cli_binary())
        .args(["autofix", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stderr).unwrap();
    assert!(help.contains("apply"));
    assert!(help.contains("locate"));
    for command in ["prepare-job", "build-job", "publish-job"] {
        assert!(!help.contains(command));
        let output = Command::new(cli_binary())
            .args(["autofix", command])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("Unknown command."));
    }
}

#[test]
fn invalid_option_values_do_not_echo_the_supplied_secret() {
    let directory = tempfile::tempdir().unwrap();
    for (args, flag) in [
        (&["deploy"][..], "--ordering-epoch"),
        (&["connected", "--submit"][..], "--publish-sequence"),
        (&["scan"][..], "--timeout"),
        (&["scan"][..], "--categories"),
        (&["scan"][..], "--output"),
        (&["watch"][..], "--interval"),
        (&["fix"][..], "--category"),
        (&["rules"][..], "--format"),
        (&["audit", "."][..], "--format"),
        (&["audit", "."][..], "--fail-on"),
        (&["audit", "."][..], "--baseline"),
        (&["autofix", "apply"][..], "--only"),
        (&["autofix", "locate"][..], "--path"),
    ] {
        let output = Command::new(cli_binary())
            .current_dir(directory.path())
            .args(args)
            .arg(flag)
            .arg(OPTION_VALUE_FIXTURE)
            .output()
            .unwrap();
        assert_safe_option_error(output, flag);
    }
}

#[test]
fn runtime_option_validation_does_not_echo_the_supplied_secret() {
    use sitecmd_runtime::cli::{write_config, CliConfig};

    let directory = tempfile::tempdir().unwrap();
    let dot_dir = directory.path().join(".sitecmd");
    write_config(&dot_dir, &CliConfig::new("https://example.com", "Fixture")).unwrap();
    saved_scan::save(
        directory.path(),
        &dot_dir,
        r#"{"url":"https://example.com","mode":"predeploy","scanType":"health",
            "categories":[],"durationMs":1,"timestamp":"2026-11-14T00:00:00Z",
            "issues":[{"checkId":"security.csp","category":"security","title":"CSP",
            "description":"","status":"fail","severity":"high"}]}"#,
    );

    for (args, flag) in [
        (&["fix"][..], "--type"),
        (&["fix"][..], "--id"),
        (&["scan"][..], "--env"),
        (&["watch"][..], "--env"),
    ] {
        let output = saved_scan::use_home(&mut Command::new(cli_binary()), directory.path())
            .current_dir(directory.path())
            .args(args)
            .arg(flag)
            .arg(OPTION_VALUE_FIXTURE)
            .output()
            .unwrap();
        assert_safe_option_error(output, flag);
    }

    let blocking_file = "synthetic-key-fixture";
    std::fs::write(directory.path().join(blocking_file), "").unwrap();
    std::fs::write(directory.path().join("package.json"), "{}\n").unwrap();
    let path = format!("{blocking_file}/report");
    for (args, flag) in [
        (&["audit", "."][..], "--output"),
        (&["engine", "info"][..], "--save"),
    ] {
        let output = saved_scan::use_home(&mut Command::new(cli_binary()), directory.path())
            .current_dir(directory.path())
            .args(args)
            .arg(flag)
            .arg(&path)
            .output()
            .unwrap();
        assert_safe_option_error(output, flag);
    }
}

#[test]
fn mistyped_commands_get_help_without_echoing_the_word() {
    for (prefix, typo, hint) in [
        (&[][..], "scna", "sitecmd --help"),
        (&["autofix"][..], "loacte", "sitecmd autofix --help"),
        (&["engine"][..], "inof", "sitecmd engine --help"),
    ] {
        let result = Command::new(cli_binary())
            .args(prefix)
            .arg(typo)
            .output()
            .unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(!stderr.contains(typo));
        assert!(stderr.contains("Unknown command."), "{stderr}");
        assert!(stderr.contains(hint), "{stderr}");
    }
}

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
        &["login"],
        &["logout"],
        &["connect", "https://example.com"],
        &["autofix", "locate"],
        &["autofix", "apply"],
        &["engine", "info"],
    ] {
        let output = Command::new(cli_binary())
            .args(args)
            .arg(fragment)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!stderr.contains("fingerprint_key"), "{args:?}");
        assert!(!stderr.contains("synthetic-key-fixture"), "{args:?}");
        assert!(stderr.contains("An extra argument was given."), "{args:?}");
        assert!(
            stderr.contains(&format!("sitecmd {} --help", args[0])),
            "{args:?}"
        );
    }
}

#[test]
fn unknown_connection_option_never_echoes_an_inline_secret() {
    let field = "fingerprint_key";
    let key = "synthetic-key-fixture";
    let site = "synthetic-site-fixture";
    let value = format!("{{site_id:{site},{field}:{key}}}");
    for args in [
        &["gate"][..],
        &["connected"],
        &["deploy"],
        &["init"],
        &["scan"],
        &["fix"],
        &["watch"],
        &["check"],
        &["rules"],
        &["audit"],
        &["connect"],
        &["login"],
        &["logout"],
        &["autofix", "locate"],
        &["autofix", "apply"],
        &["engine", "info"],
        &["autofix"],
        &["engine"],
        &[],
    ] {
        for (token, diagnostic) in [
            (
                format!("--connection-export={value}"),
                "Unknown option: --connection-export",
            ),
            (format!("--{value}"), "Unknown option."),
        ] {
            let output = Command::new(cli_binary())
                .args(args)
                .arg(token)
                .output()
                .unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert!(!stderr.contains(field), "{args:?}");
            assert!(!stderr.contains(key), "{args:?}");
            assert!(!stderr.contains(site), "{args:?}");
            assert!(stderr.contains(diagnostic), "{args:?}");
            let command = args.first().copied().unwrap_or("scan");
            assert!(
                stderr.contains(&format!("sitecmd {command} --help")),
                "{args:?}"
            );
        }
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
