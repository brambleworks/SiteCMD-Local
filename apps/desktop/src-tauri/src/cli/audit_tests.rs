use super::*;
use std::path::Path;
use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn audit_output_refuses_a_linked_destination() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    let target = root.join("original.txt");
    let output = root.join("results.sarif");
    std::fs::write(&target, "original").unwrap();
    std::os::unix::fs::symlink(&target, &output).unwrap();

    let error = write_report(&output, "report", Path::new(".")).unwrap_err();
    assert!(
        error.contains("symbolic link")
            && error.contains("--output")
            && !error.contains("results.sarif"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(target).unwrap(), "original");
}

#[cfg(unix)]
#[test]
fn absolute_audit_output_creates_directories_below_a_linked_parent() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    std::os::unix::fs::symlink(outside.path(), root.join("reports")).unwrap();

    write_report(
        &root.join("reports/nested/results.sarif"),
        "report",
        Path::new("."),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(outside.path().join("nested/results.sarif")).unwrap(),
        "report"
    );
}

#[cfg(unix)]
#[test]
fn an_absolute_audit_output_inside_the_project_refuses_a_linked_parent() {
    // Bug: A committed `reports` link moved the report out of the project when CI spelled the
    // path as $GITHUB_WORKSPACE/reports/results.json.
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let checkout = project.path().join("checkout");
    std::fs::create_dir_all(checkout.join("app")).unwrap();
    std::fs::create_dir(checkout.join(".git")).unwrap();
    std::os::unix::fs::symlink(outside.path(), checkout.join("reports")).unwrap();
    std::os::unix::fs::symlink(&checkout, project.path().join("alias")).unwrap();

    for spelling in [&checkout, &project.path().join("alias")] {
        let output = spelling.join("reports/nested/results.json");
        let error = write_report(&output, "report", &checkout).unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
        // An audit of a subfolder still belongs to the same checkout.
        let error = write_report(&output, "report", &checkout.join("app")).unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
        let dotted = spelling.join("app/../reports/nested/results.json");
        let error = write_report(&dotted, "report", &checkout).unwrap_err();
        assert!(error.contains("`..`"), "{error}");
        let safe = spelling.join("safe/results.json");
        write_report(&safe, "report", &checkout).unwrap();
        assert_eq!(std::fs::read_to_string(&safe).unwrap(), "report");
    }
    // Bug: A link to a folder below the top one went unrecognized, so the next link was followed.
    let alias = project.path().join("app-alias");
    std::os::unix::fs::symlink(checkout.join("app"), &alias).unwrap();
    std::os::unix::fs::symlink(outside.path(), checkout.join("app/reports")).unwrap();
    let output = alias.join("reports/nested/results.json");
    let error = write_report(&output, "report", &checkout).unwrap_err();
    assert!(error.contains("symbolic link"), "{error}");
    write_report(&alias.join("safe/results.json"), "report", &checkout).unwrap();
    assert!(checkout.join("app/safe/results.json").exists());
    assert!(!outside.path().join("nested").exists());
}

#[cfg(unix)]
#[test]
fn relative_audit_output_refuses_a_linked_parent() {
    let cwd = std::env::current_dir().unwrap();
    let project = tempfile::tempdir_in(&cwd).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), project.path().join("reports")).unwrap();
    let relative = project.path().strip_prefix(cwd).unwrap();

    let error = write_report(
        &relative.join("reports/nested/results.sarif"),
        "report",
        Path::new("."),
    )
    .unwrap_err();
    assert!(error.contains("symbolic link"), "{error}");
    assert!(!outside.path().join("nested").exists());
    write_report(
        &relative.join("safe/nested/results.sarif"),
        "report",
        Path::new("."),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(project.path().join("safe/nested/results.sarif")).unwrap(),
        "report"
    );
}

#[cfg(unix)]
#[test]
fn audit_output_preserves_default_and_existing_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let project = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    let ordinary = root.join("ordinary.txt");
    let report = root.join("report.txt");
    std::fs::write(&ordinary, "ordinary").unwrap();
    let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    write_report(&report, "first", Path::new(".")).unwrap();
    assert_eq!(mode(&report), mode(&ordinary));

    std::fs::set_permissions(&report, std::fs::Permissions::from_mode(0o640)).unwrap();
    write_report(&report, "second", Path::new(".")).unwrap();
    assert_eq!(mode(&report), 0o640);
    assert_eq!(std::fs::read_to_string(report).unwrap(), "second");
}

#[cfg(unix)]
#[test]
fn audit_baseline_reads_a_regular_file_below_a_linked_parent() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let parent = project.path().join("linked");
    std::fs::write(outside.path().join("previous.json"), empty_baseline()).unwrap();
    std::os::unix::fs::symlink(outside.path(), &parent).unwrap();

    assert!(read_baseline(&parent.join("previous.json"))
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
fn empty_baseline() -> String {
    serde_json::json!({
        "fingerprintVersion": crate::core::audit::fingerprints::SARIF_KEY,
        "issues": [],
        "ignoredFindings": [],
    })
    .to_string()
}

#[test]
fn audit_baseline_accepts_json_reports_larger_than_the_http_body_limit() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("baseline.json");
    let count = 5_000;
    let finding = |ordinal| {
        serde_json::json!({
            "fingerprint": crate::core::audit::fingerprints::fingerprint("rule", "src/app.js", ordinal),
            "severity": "low",
            "description": "x".repeat(2048),
        })
    };
    let report = serde_json::json!({
        "fingerprintVersion": crate::core::audit::fingerprints::SARIF_KEY,
        "issues": (0..count / 2).map(finding).collect::<Vec<_>>(),
        "ignoredFindings": (count / 2..count).map(finding).collect::<Vec<_>>(),
    });
    let contents = serde_json::to_string_pretty(&report).unwrap();
    assert!(contents.len() as u64 > crate::constants::MAX_BODY_SIZE);
    std::fs::write(&path, contents).unwrap();

    assert_eq!(read_baseline(&path).unwrap().len(), count);
}

#[test]
fn invalid_audit_baseline_fails_before_scanning_the_checkout() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("baseline.json");
    std::fs::write(&path, "not JSON").unwrap();
    let args = AuditArgs {
        project_path: dir.path().join("absent"),
        format: CodeScanReportFormat::Json,
        fail_on: None,
        output: None,
        baseline: Some(path),
        inspect_local_databases: false,
    };

    let error = run_audit(&args).unwrap_err();
    assert!(
        error.contains("is not a sitecmd audit JSON report"),
        "{error}"
    );
}

#[test]
fn audit_refuses_to_write_the_report_over_its_baseline() {
    // Bug: A failed audit saves its new findings as known, so the next run passes.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("baseline.json");
    std::fs::write(&path, "kept").unwrap();
    let args = AuditArgs {
        project_path: dir.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: Some(Severity::High),
        output: Some(dir.path().join(".").join("baseline.json")),
        baseline: Some(path.clone()),
        inspect_local_databases: false,
    };

    let error = run_audit(&args).unwrap_err();
    assert!(error.contains("cannot name the --baseline file"), "{error}");
    assert_eq!(std::fs::read_to_string(path).unwrap(), "kept");
}

#[cfg(unix)]
#[test]
fn a_linked_baseline_is_refused_before_anything_resolves_it() {
    // Bug: The check for one file under two names followed a committed baseline link, which reaches
    // a network path on Windows.
    let dir = TempDir::new().unwrap();
    let output = dir.path().join("report.json");
    let baseline = dir.path().join("baseline.json");
    std::fs::write(&output, "{}").unwrap();
    std::os::unix::fs::symlink(&output, &baseline).unwrap();
    let args = AuditArgs {
        project_path: dir.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: None,
        output: Some(output),
        baseline: Some(baseline),
        inspect_local_databases: false,
    };
    let error = run_audit(&args).unwrap_err();
    assert!(error.starts_with("Could not read the file"), "{error}");
}

#[cfg(unix)]
#[test]
fn audit_baseline_refuses_a_linked_json_report() {
    let project = tempfile::tempdir().unwrap();
    let target = project.path().join("previous.json");
    let baseline = project.path().join("baseline.json");
    std::fs::write(&target, empty_baseline()).unwrap();
    std::os::unix::fs::symlink(target, &baseline).unwrap();

    let error = read_baseline(&baseline).unwrap_err();
    assert!(
        error.contains("symbolic link") && error.contains("--baseline"),
        "{error}"
    );
}

pub(super) fn run_audit(args: &AuditArgs) -> Result<AuditOutcome, String> {
    let outcome = run_with_interrupt(args, &crate::cli::engine::Interrupt::new())?;
    if let Some(path) = &args.output {
        write_report(path, &outcome.rendered, Path::new("."))?;
    }
    Ok(outcome)
}

fn fixture_token() -> String {
    ["sk", "_live_", "abcdefghijklmnopqrstu"].concat()
}

fn report_project() -> TempDir {
    let project = TempDir::new().expect("temp project");
    std::fs::create_dir_all(project.path().join("src")).expect("source directory");
    std::fs::write(
        project.path().join("src/fixture-findings.txt"),
        format!("const key = \"{}\";\n", fixture_token()),
    )
    .expect("source fixture");
    project
}

#[test]
fn parses_every_supported_report_option() {
    let args = parse_args([
        ".".into(),
        "--format".into(),
        "review".into(),
        "--fail-on".into(),
        "high".into(),
        "--output".into(),
        "reports/sitecmd.md".into(),
    ])
    .expect("valid audit args");

    assert_eq!(args.project_path, PathBuf::from("."));
    assert_eq!(args.format, CodeScanReportFormat::Review);
    assert_eq!(args.fail_on, Some(Severity::High));
    assert_eq!(args.output, Some(PathBuf::from("reports/sitecmd.md")));
    assert!(!args.inspect_local_databases);
}

#[test]
fn local_database_inspection_requires_an_explicit_flag() {
    let args = parse_args([".".into(), "--inspect-local-databases".into()])
        .expect("valid local database opt-in");
    assert!(args.inspect_local_databases);
}

#[test]
fn mysql_inspection_fails_with_an_explicit_unsupported_engine_error() {
    let project = TempDir::new().expect("temp project");
    std::fs::write(
        project.path().join("package.json"),
        r#"{ "name": "mysql-inspection-fixture" }"#,
    )
    .expect("project manifest");
    std::fs::write(
        project.path().join(".env.local"),
        "DATABASE_URL=mysql://root:fixture@localhost:3306/example\n",
    )
    .expect("local env fixture");
    let args = AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Summary,
        fail_on: None,
        output: None,
        inspect_local_databases: true,
        baseline: None,
    };

    let error = run_audit(&args).expect_err("unsupported database inspection must fail closed");

    assert!(error.contains("DATABASE_URL from .env.local"), "{error}");
    assert!(
        error.contains("MySQL and MariaDB inspection is not supported"),
        "{error}"
    );
}

#[test]
fn rejects_missing_paths_and_unknown_formats() {
    assert!(parse_args(Vec::<String>::new())
        .expect_err("path is required")
        .contains("Missing project path"));
    assert!(parse_args([".".into(), "--format".into(), "xml".into()])
        .expect_err("format is bounded")
        .contains("--format must be one of"));
}

#[test]
fn standin_applies_the_threshold_to_the_module_finding() {
    // A failing finding can be rendered without failing the requested threshold.
    let project = report_project();
    let args = AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: Some(Severity::Low),
        output: None,
        inspect_local_databases: false,
        baseline: None,
    };

    let outcome = run_audit(&args).expect("audit completes");
    let report: serde_json::Value =
        serde_json::from_str(&outcome.rendered).expect("valid report json");
    assert!(outcome.threshold_failed);
    assert!(report["issues"]
        .as_array()
        .is_some_and(|issues| !issues.is_empty()));
}

#[test]
fn standin_redacts_detected_credentials_from_every_report_format() {
    // A module can include credential-shaped evidence in a report.
    let raw_token = fixture_token();
    let project = report_project();
    std::fs::rename(
        project.path().join("src/fixture-findings.txt"),
        project.path().join("src/fixture-evidence.txt"),
    )
    .unwrap();

    for format in [
        CodeScanReportFormat::Summary,
        CodeScanReportFormat::Json,
        CodeScanReportFormat::Markdown,
        CodeScanReportFormat::Review,
        CodeScanReportFormat::Github,
        CodeScanReportFormat::Sarif,
    ] {
        let args = AuditArgs {
            project_path: project.path().to_path_buf(),
            format,
            fail_on: None,
            output: None,
            inspect_local_databases: false,
            baseline: None,
        };

        let outcome = run_audit(&args).expect("audit completes");
        assert!(
            !outcome.rendered.contains(&raw_token),
            "{format:?} output exposed the detected credential"
        );
    }
}

#[test]
fn writes_the_requested_report_file() {
    let project = report_project();
    let output = project.path().join("reports/sitecmd-review.md");
    let args = AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Review,
        fail_on: None,
        output: Some(output.clone()),
        inspect_local_databases: false,
        baseline: None,
    };

    let outcome = run_audit(&args).expect("audit completes");
    assert_eq!(
        std::fs::read_to_string(output).expect("report file"),
        outcome.rendered
    );
}

#[test]
fn standin_baseline_from_a_previous_json_report_keeps_old_findings_from_failing() {
    // An acknowledged finding can keep failing the threshold on later scans.
    let project = report_project();
    let first = run_audit(&AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: Some(Severity::Low),
        output: None,
        inspect_local_databases: false,
        baseline: None,
    })
    .expect("first audit");
    assert!(first.threshold_failed);
    let baselines = TempDir::new().unwrap();
    let baseline_path = baselines.path().join("sitecmd-baseline.json");
    std::fs::write(&baseline_path, &first.rendered).expect("baseline file");

    let second = run_audit(&AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: Some(Severity::Low),
        output: None,
        inspect_local_databases: false,
        baseline: Some(baseline_path),
    })
    .expect("baselined audit");
    let report: serde_json::Value = serde_json::from_str(&second.rendered).expect("json");
    assert!(
        !second.threshold_failed,
        "known findings must not fail forever"
    );
    assert_eq!(report["baselineCount"], 1);
    assert_eq!(report["issues"][0]["inBaseline"], true);
}

#[test]
fn a_suppression_without_a_severity_is_pointed_out() {
    // Bug: Nothing said that such an entry also accepts a worse finding later.
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), "{}").unwrap();
    std::fs::create_dir(project.path().join(".sitecmd")).unwrap();
    let summary = |matcher: &str| {
        let config = format!(
            r#"{{"version":1,"url":"https://example.com","name":"fixture","code_scan":{{"suppressions":[{{"match":{matcher},"reason":"Reviewed."}}]}}}}"#
        );
        std::fs::write(project.path().join(".sitecmd/config.json"), config).unwrap();
        run_audit(&AuditArgs {
            project_path: project.path().to_path_buf(),
            format: CodeScanReportFormat::Summary,
            fail_on: None,
            output: None,
            inspect_local_databases: false,
            baseline: None,
        })
        .unwrap()
        .rendered
    };
    let open = summary(r#"{"path":"old/**"}"#);
    assert!(
        open.contains("Suppressions without `severity`: 1."),
        "{open}"
    );
    let bound = summary(r#"{"path":"old/**","severity":"low"}"#);
    assert!(!bound.contains("without `severity`"), "{bound}");
}

#[test]
fn standin_an_expired_suppression_fails_the_threshold_despite_the_baseline() {
    // Bug: A baseline saved while a finding was suppressed hides it after the expiry date.
    let project = report_project();
    let sitecmd_dir = project.path().join(".sitecmd");
    std::fs::create_dir(&sitecmd_dir).unwrap();
    std::fs::write(
        sitecmd_dir.join("config.json"),
        r#"{
  "version": 1,
  "url": "https://example.com",
  "name": "expiry fixture",
  "code_scan": {
    "suppressions": [
      {
        "match": { "path": "src/fixture-findings.txt" },
        "reason": "Accepted until the next release.",
        "expires": "2026-03-01"
      }
    ]
  }
}"#,
    )
    .unwrap();
    let baselines = TempDir::new().unwrap();
    let baseline = baselines.path().join("baseline.json");
    let audit = |time: &str, baseline: Option<PathBuf>| {
        let args = AuditArgs {
            project_path: project.path().to_path_buf(),
            format: CodeScanReportFormat::Json,
            fail_on: Some(Severity::Low),
            output: None,
            inspect_local_databases: false,
            baseline,
        };
        let context = crate::cli::output::OutputContext {
            terminal: false,
            ci: false,
        };
        let now = time.parse::<jiff::Timestamp>().unwrap().as_millisecond();
        run_with_output_at(&args, context, now).unwrap()
    };

    let saved = audit("2026-02-01T12:00:00Z", None);
    assert!(!saved.threshold_failed);
    std::fs::write(&baseline, &saved.rendered).unwrap();

    assert!(!audit("2026-03-01T12:00:00Z", Some(baseline.clone())).threshold_failed);
    let expired = audit("2026-03-02T12:00:00Z", Some(baseline));
    assert!(expired.threshold_failed);
    let report: serde_json::Value = serde_json::from_str(&expired.rendered).unwrap();
    assert_eq!(report["issues"][0]["inBaseline"], false);
}

#[test]
fn standin_the_json_report_omits_the_generating_machines_checkout_path() {
    // An active or suppressed finding can expose the machine path in a committed baseline,
    // or show a domain or emit category beside the rule's one category.
    let project = report_project();
    let project_dir = project.path().to_string_lossy().into_owned();
    let args = AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: None,
        output: None,
        inspect_local_databases: false,
        baseline: None,
    };

    let active = run_audit(&args).expect("audit completes");
    let report: serde_json::Value =
        serde_json::from_str(&active.rendered).expect("valid report json");
    assert_eq!(
        report["issues"][0]["relativePath"],
        "src/fixture-findings.txt"
    );
    assert!(
        report["issues"][0].get("absolutePath").is_none(),
        "{}",
        active.rendered
    );
    assert_eq!(report["issues"][0]["category"], "reliability");
    assert!(report["issues"][0].get("domain").is_none());
    assert!(
        !active.rendered.contains(&project_dir),
        "a committed baseline would publish {project_dir}"
    );

    let sitecmd_dir = project.path().join(".sitecmd");
    std::fs::create_dir_all(&sitecmd_dir).expect("sitecmd config directory");
    std::fs::write(
        sitecmd_dir.join("config.json"),
        r#"{
  "version": 1,
  "url": "https://example.com",
  "name": "path disclosure fixture",
  "code_scan": {
    "suppressions": [
      {
        "match": {
          "rule": "code_scan.standin.rule",
          "path": "src/fixture-findings.txt"
        },
        "reason": "The credential-shaped value is an inert scanner fixture."
      }
    ]
  }
}"#,
    )
    .expect("suppression config");

    let suppressed = run_audit(&args).expect("suppressed audit completes");
    let suppressed_report: serde_json::Value =
        serde_json::from_str(&suppressed.rendered).expect("valid report json");
    assert_eq!(suppressed_report["ignoredCount"], 1);
    assert!(
        suppressed_report["ignoredFindings"][0]
            .get("absolutePath")
            .is_none(),
        "{}",
        suppressed.rendered
    );
    assert_eq!(
        suppressed_report["ignoredFindings"][0]["category"],
        "reliability"
    );
    assert!(suppressed_report["ignoredFindings"][0]
        .get("domain")
        .is_none());
    assert!(
        !suppressed.rendered.contains(&project_dir),
        "a committed baseline would publish {project_dir}"
    );
}

#[test]
fn standin_sarif_owns_rule_metadata_locations_and_fingerprints() {
    // SARIF can omit the module rule, fingerprint, or location needed by code hosting.
    let project = report_project();
    let outcome = run_audit(&AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Sarif,
        fail_on: None,
        output: None,
        inspect_local_databases: false,
        baseline: None,
    })
    .expect("sarif audit");
    let sarif: serde_json::Value = serde_json::from_str(&outcome.rendered).expect("json");
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "SiteCMD Code Scan");
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_eq!(rule["id"], "code_scan.standin.rule");
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "code_scan.standin.rule");
    assert_eq!(result["level"], "note");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/fixture-findings.txt"
    );
    assert_eq!(
        result["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );
    assert!(result["partialFingerprints"]["sitecmd/v3"]
        .as_str()
        .is_some_and(|value| value.starts_with("sitecmd/v3:sha256:")));
    assert_eq!(result["baselineState"], "new");
    assert!(
        !outcome.rendered.contains(&fixture_token()),
        "SARIF must not leak the credential"
    );
}

#[test]
fn standin_sarif_keeps_suppressed_results() {
    // SARIF can silently discard suppressed results or mark them actionable.
    let project = report_project();
    let sitecmd_dir = project.path().join(".sitecmd");
    std::fs::create_dir_all(&sitecmd_dir).expect("config dir");
    std::fs::write(
        sitecmd_dir.join("config.json"),
        r#"{"version":1,"url":"https://example.com","name":"s","code_scan":{"suppressions":[{"match":{"rule":"code_scan.standin.rule","path":"src/fixture-findings.txt"},"reason":"Inert fixture."}]}}"#,
    )
    .expect("config");
    let outcome = run_audit(&AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Sarif,
        fail_on: Some(Severity::Low),
        output: None,
        inspect_local_databases: false,
        baseline: None,
    })
    .expect("sarif audit");
    let sarif: serde_json::Value = serde_json::from_str(&outcome.rendered).expect("json");
    assert!(!outcome.threshold_failed);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["suppressions"][0]["kind"], "external");
    assert_eq!(
        results[0]["suppressions"][0]["justification"],
        "Configured suppression."
    );
}

#[test]
fn standin_incomplete_engine_coverage_appears_in_cli_json() {
    let project = report_project();
    let lines: Vec<_> = (1..=12).collect();
    std::fs::write(
        project.path().join("src/fixture-findings.txt"),
        "fixture finding\n".repeat(lines.len()),
    )
    .unwrap();
    let path = "src/unreadable.txt";
    std::fs::File::create(project.path().join(path))
        .unwrap()
        .set_len(sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES + 1)
        .unwrap();
    let mut args = AuditArgs {
        project_path: project.path().to_path_buf(),
        format: CodeScanReportFormat::Json,
        fail_on: None,
        output: None,
        inspect_local_databases: false,
        baseline: None,
    };
    let outcome = run_audit(&args).expect("audit completes with a file refusal");
    let report: serde_json::Value = serde_json::from_str(&outcome.rendered).unwrap();
    assert_eq!(
        report["coverage"],
        serde_json::json!([{"relativePath": path, "reason": "too_large"}])
    );
    assert_eq!(report["issueCount"], lines.len());
    assert_eq!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|issue| issue["line"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        lines
    );

    for &(format, name) in CodeScanReportFormat::ALL {
        if format == CodeScanReportFormat::Json {
            continue;
        }
        args.format = format;
        let output = run_audit(&args).unwrap().rendered;
        let note =
            "Code Scan coverage incomplete. Affected inputs (1): file exceeds the size limit (1).";
        match format {
            CodeScanReportFormat::Sarif => {
                let sarif: serde_json::Value = serde_json::from_str(&output).unwrap();
                let warning = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"][0];
                assert_eq!(warning["level"], "warning");
                assert_eq!(warning["message"]["text"], note);
            }
            CodeScanReportFormat::Github => assert!(output.contains(&format!("::warning::{note}"))),
            _ => assert!(output.contains(note), "{name}"),
        }
    }
}
