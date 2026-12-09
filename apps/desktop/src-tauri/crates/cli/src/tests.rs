use super::*;

#[test]
fn gate_fail_on_consumes_exactly_one_value() {
    let args = parse_gate_args(
        [
            "--connection-export",
            "connection.sitecmd",
            "--fail-on",
            "medium",
            "--strict",
            "--path",
            ".",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .expect("valid gate arguments");

    assert_eq!(args.threshold, "medium");
    assert!(args.strict);
    assert_eq!(args.project_path, Some(".".into()));
}

#[test]
fn gate_fail_on_is_valid_as_the_last_option() {
    let args = parse_gate_args(
        [
            "--connection-export",
            "connection.sitecmd",
            "--fail-on",
            "high",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .expect("valid gate arguments");

    assert_eq!(args.threshold, "high");
}

#[test]
fn category_options_accept_exactly_the_ten_keys() {
    // A category option accepts an old word or misses a key.
    let keys = "security, domain_https, email, seo, ai_visibility, performance, accessibility, privacy, polish, reliability";
    for key in keys.split(", ") {
        assert!(
            parse_scan_args(["--categories", key].into_iter().map(str::to_string)).is_ok(),
            "scan rejects {key}"
        );
        assert!(
            parse_fix_args(["--category", key].into_iter().map(str::to_string)).is_ok(),
            "fix rejects {key}"
        );
    }
    for key in [
        "compliance",
        "config",
        "code_quality",
        "health",
        "uptime",
        "domain-https",
        "ai-search",
        "",
        "seo,email",
    ] {
        let expected = format!("--category must be a category key. Choose from {keys}.");
        let fix_error = parse_fix_args(["--category", key].into_iter().map(str::to_string)).err();
        assert_eq!(fix_error, Some(expected.clone()), "fix accepts {key}");
        if key != "seo,email" {
            let scan_error =
                parse_scan_args(["--categories", key].into_iter().map(str::to_string)).err();
            assert_eq!(
                scan_error,
                Some(format!("--categories must be a comma-separated list of category keys. Choose from {keys}.")),
                "scan accepts {key}"
            );
        }
    }
}

#[test]
fn scan_has_no_type_option() {
    // Scan still accepts a phase option that bypasses category selection.
    let error = parse_scan_args(["--type", "security"].into_iter().map(str::to_string)).err();
    assert_eq!(error.as_deref(), Some("Unknown option: --type"));
}

#[test]
fn categories_are_normalized_and_deduplicated() {
    // Category filters lose normalization or repeat the same selection.
    let args = parse_scan_args(
        ["--categories", " SEO , email,seo"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("normalized categories");
    assert_eq!(args.categories, Some(vec![Category::Seo, Category::Email]));
    for value in ["seo,", ",seo", "seo, ,email"] {
        let error = parse_scan_args(["--categories", value].into_iter().map(str::to_string))
            .err()
            .expect("empty category rejected");
        assert_eq!(error, "--categories must be a comma-separated list of category keys. Choose from security, domain_https, email, seo, ai_visibility, performance, accessibility, privacy, polish, reliability.");
    }
    let fix = parse_fix_args(
        ["--category", " EMAIL ", "--type", "config"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("normalized fix category and applicability");
    assert_eq!(fix.category, Some(Category::Email));
    assert_eq!(fix.type_filter.as_deref(), Some("config"));
}

#[test]
fn cwv_and_no_browser_are_unknown_flags() {
    // Bug: The scan parser still accepts flags for a local browser pass.
    for flag in ["--cwv", "--no-browser"] {
        let error = parse_scan_args([flag.to_string()].into_iter())
            .err()
            .unwrap();
        assert_eq!(error, format!("Unknown option: {flag}"));
    }
}

#[test]
fn check_accepts_fail_on() {
    let check =
        parse_check_args(["--fail-on", "high"].into_iter().map(str::to_string)).expect("fail-on");
    assert_eq!(check.fail_on, Some(Severity::High));
}

#[test]
fn gate_refuses_db_as_an_unknown_option() {
    let error = parse_gate_args(
        [
            "--connection-export",
            "connection.json",
            "--db",
            "sitecmd.db",
        ]
        .into_iter()
        .map(String::from),
    )
    .unwrap_err();

    assert_eq!(error, "Unknown option: --db");
}

#[test]
fn gate_names_the_file_its_verdict_is_written_to() {
    let args = parse_gate_args(
        [
            "--connection-export",
            "c.sitecmd",
            "--outputs",
            "gate-outputs.txt",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .expect("outputs");
    assert_eq!(args.outputs, Some("gate-outputs.txt".into()));

    let bare = parse_gate_args(
        ["--connection-export", "c.sitecmd"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("no outputs");
    assert_eq!(bare.outputs, None);
}

#[test]
fn gate_validates_fail_on() {
    let new = parse_gate_args(
        ["--connection-export", "c.sitecmd", "--fail-on", "medium"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("fail-on");
    assert_eq!(new.threshold, "medium");
    let rejected = parse_gate_args(
        ["--connection-export", "c.sitecmd", "--fail-on", "urgent"]
            .into_iter()
            .map(str::to_string),
    )
    .expect_err("unknown severity");
    assert!(rejected.contains("--fail-on must be critical, high, medium, or low"));
}

#[test]
fn scan_accepts_fail_on() {
    let args =
        parse_scan_args(["--fail-on", "high"].into_iter().map(str::to_string)).expect("fail-on");
    assert_eq!(args.fail_on, Some(Severity::High));
}

#[test]
fn deployment_ids_and_targets_survive_both_parsers() {
    for target in ["production", "preview", "staging", "development"] {
        let flags = [
            "--deployment-id",
            "github:owner/repo+42",
            "--commit",
            "c0ffee1",
            "--target",
            target,
        ];
        let deploy =
            parse_deploy_args(flags.into_iter().map(str::to_string)).expect("provider flags");
        assert_eq!(
            deploy.deployment.provider_deployment_id.as_str(),
            "github:owner/repo+42"
        );
        assert_eq!(deploy.deployment.target.as_deref(), Some(target));
        let submit = parse_connected_args(
            ["--submit", "--connection-export", "site.sitecmd"]
                .into_iter()
                .chain(flags)
                .map(str::to_string),
        )
        .expect("provider submit flags");
        assert_eq!(
            submit.deployment.provider_deployment_id.as_str(),
            "github:owner/repo+42"
        );
        assert_eq!(submit.deployment.target.as_deref(), Some(target));
    }
}

#[test]
fn missing_and_empty_deployment_flags_report_which_flag_is_required() {
    let cases: [(&str, &[&str]); 2] = [
        ("--deployment-id", &["--commit", "c0ffee1"]),
        (
            "--ordering-authority",
            &[
                "--deployment-id",
                "run-42",
                "--commit",
                "c0ffee1",
                "--published",
                "--ordering-epoch",
                "1",
                "--publish-sequence",
                "1",
            ],
        ),
    ];
    let errors = cases.map(|(flag, args)| {
        let supplied_values: [&[&str]; 2] = [&[], &[flag, ""]];
        supplied_values.map(|supplied| {
            parse_deploy_args(args.iter().chain(supplied).map(|arg| (*arg).to_owned()))
                .expect_err("required deployment flag")
        })
    });
    assert_eq!(
        errors,
        [
            ["--deployment-id is required and cannot be empty"; 2],
            ["--ordering-authority is required and cannot be empty"; 2],
        ]
    );
}

#[test]
fn i4_uppercase_sha_reports_case_instead_of_lost_length() {
    // I4: the constructor discarded uppercase input before the flag validator saw it.
    let error = parse_deploy_args(
        ["--deployment-id", "run-42", "--commit", "C0FFEE1"]
            .into_iter()
            .map(str::to_string),
    )
    .expect_err("case error");
    assert_eq!(
        error,
        "--commit must be lowercase; the service matches deployment SHAs exactly"
    );
}

#[test]
fn login_and_logout_parse_only_the_connect_origin() {
    // Bug: authentication commands can accept ignored arguments or print a secret argument.
    let parsed = login_dispatch::parse_login_args(
        ["--connect-origin", "https://connect.example"]
            .into_iter()
            .map(str::to_string),
    )
    .unwrap();
    assert_eq!(
        parsed.connect_origin.as_deref(),
        Some("https://connect.example")
    );
    assert!(login_dispatch::parse_login_args(std::iter::empty())
        .unwrap()
        .connect_origin
        .is_none());
    for args in [
        vec!["--connect-origin"],
        vec!["secret-bearer"],
        vec!["--token", "secret-bearer"],
        vec![
            "--connect-origin",
            "https://first.example",
            "--connect-origin",
            "https://second.example",
        ],
    ] {
        let error = login_dispatch::parse_login_args(args.into_iter().map(str::to_string))
            .err()
            .unwrap();
        assert!(!error.contains("secret-bearer"));
    }
}

#[test]
fn login_interruption_uses_the_shell_exit_status() {
    // Bug: interrupted authentication can exit as an ordinary refusal.
    assert_eq!(sitecmd_runtime::cli::login::failure_exit_code(""), 130);
}

#[test]
fn site_not_in_account_exits_two_with_closed_json() {
    // Bug: The CLI dispatcher prints extra fields or returns the wrong status for an unlisted site.
    const CHILD: &str = "SITECMD_HOSTED_REFUSAL_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let status = dispatch_scan_with(
            ["--url", "https://example.com", "--json"]
                .map(str::to_string)
                .into_iter(),
            |args| {
                assert!(args.json);
                Err(scan::ScanFailure::Hosted(
                    sitecmd_runtime::cli::hosted::HostedError::SiteNotInAccount,
                ))
            },
        );
        std::process::exit(if status == ExitCode::from(2) { 2 } else { 99 });
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::site_not_in_account_exits_two_with_closed_json",
            "--quiet",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout.lines().last(),
        Some(r#"{"error":{"code":"site_not_in_account"}}"#)
    );
}

#[test]
fn hosted_comparison_failure_after_a_scan_keeps_one_json_document() {
    use sitecmd_runtime::cli::hosted::HostedError;

    const CHILD: &str = "SITECMD_HOSTED_REPORT_REFUSAL_CHILD";
    const REPORT: &str = r#"{"issues":[],"error":{"code":"previous_report_unavailable"}}"#;
    if std::env::var_os(CHILD).is_some() {
        let status = dispatch_scan_with(
            ["--url", "https://example.com", "--diff", "--json"]
                .map(str::to_string)
                .into_iter(),
            |_| {
                println!("{REPORT}");
                Err(scan::ScanFailure::Hosted(HostedError::ReportPrinted(
                    Box::new(HostedError::PreviousReportUnavailable),
                )))
            },
        );
        std::process::exit(if status == ExitCode::from(2) { 2 } else { 99 });
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::hosted_comparison_failure_after_a_scan_keeps_one_json_document",
            "--quiet",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with('{'))
        .collect();
    assert_eq!(json, [REPORT]);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Run sitecmd scan --diff"), "{stderr}");
}

#[test]
fn gate_uses_the_connection_secret_or_the_named_environment_variable() {
    for (flags, name) in [
        (&[][..], "SITECMD_CONNECTION"),
        (
            &["--connection-env", "CUSTOM_CONNECTION"][..],
            "CUSTOM_CONNECTION",
        ),
    ] {
        let args = parse_gate_args(flags.iter().map(|arg| (*arg).to_owned())).unwrap();
        assert_eq!(args.connection_export, ExportSource::Env(name.into()));
    }
}

#[test]
fn submissions_and_deployments_use_the_connection_secret_or_the_named_environment_variable() {
    for (flags, name) in [
        (&[][..], "SITECMD_CONNECTION"),
        (
            &["--connection-env", "CUSTOM_CONNECTION"][..],
            "CUSTOM_CONNECTION",
        ),
    ] {
        let deploy = ["--deployment-id", "run-1", "--commit", "c0ffee1"]
            .into_iter()
            .chain(flags.iter().copied());
        let submit = std::iter::once("--submit").chain(deploy.clone());
        let expected = ExportSource::Env(name.into());
        assert_eq!(
            parse_deploy_args(deploy.map(str::to_owned))
                .unwrap()
                .connection_export,
            expected
        );
        assert_eq!(
            parse_connected_args(submit.map(str::to_owned))
                .unwrap()
                .connection_export,
            expected
        );
    }
}
