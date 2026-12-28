use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::cli_binary;
#[path = "support/saved_scan.rs"]
mod saved_scan;
use std::time::{Duration, Instant};

#[path = "support/local_page.rs"]
mod local_page;
use local_page::{with_local_page, with_local_pages, write_hosted_artifact};

use serde_json::Value;
use sitecmd_runtime::cli::lane::LOCAL_CHECKS_NOTICE as PENDING;

#[test]
fn watch_does_not_announce_a_secret_shaped_invalid_url() {
    let directory = tempfile::tempdir().unwrap();
    let result = cli(directory.path())
        .args(["watch", "--url", "{fingerprint_key:synthetic-key-fixture}"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(!stderr.contains("Watching"));
    assert!(!stderr.contains("fingerprint_key") && !stderr.contains("synthetic-key-fixture"));
}

#[test]
fn autofix_does_not_echo_a_secret_shaped_non_directory_path() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("synthetic-key-fixture");
    std::fs::write(&path, "").unwrap();
    let result = cli(directory.path())
        .args(["autofix", "apply", "--path"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8(result.stderr)
        .unwrap()
        .contains("synthetic-key-fixture"));
}

fn scan_page(args: &[&str], respond: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    with_local_page(respond, |url, directory| {
        cli(directory)
            .args(["scan", "--url", url])
            .args(args)
            .output()
            .unwrap()
    })
}

fn cli(directory: &Path) -> Command {
    let mut command = Command::new(cli_binary());
    command.current_dir(directory).env_remove("RUST_LOG");
    saved_scan::use_home(&mut command, directory);
    command
}

fn isolated_git_config(root: &Path) -> std::path::PathBuf {
    let config = root.join("empty.gitconfig");
    std::fs::write(&config, "").unwrap();
    config
}

fn isolated_git(mut command: Command, config: &Path) -> Command {
    command
        .env("GIT_CONFIG_GLOBAL", config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    command
}

#[test]
fn check_install_preserves_existing_pre_push_hooks() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = isolated_git_config(root);
    assert!(isolated_git(Command::new("git"), &config)
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap()
        .success());
    std::fs::create_dir(root.join(".sitecmd")).unwrap();
    let path = root.join(".git/hooks/pre-push");
    std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();

    let output = isolated_git(cli(root), &config)
        .args(["check", "--install", "--strict"])
        .output()
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "#!/bin/sh\nexit 1\n"
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("sitecmd check --strict"));
}

#[test]
fn check_install_uses_the_configured_hook_directory() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = isolated_git_config(root);
    for args in [
        &["init", "-q"][..],
        &["config", "core.hooksPath", "custom-hooks"],
    ] {
        assert!(isolated_git(Command::new("git"), &config)
            .args(args)
            .current_dir(root)
            .status()
            .unwrap()
            .success());
    }
    std::fs::create_dir(root.join(".sitecmd")).unwrap();
    let subdirectory = root.join("subdirectory");
    std::fs::create_dir(&subdirectory).unwrap();

    let output = isolated_git(cli(&subdirectory), &config)
        .args(["check", "--install"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(root.join("custom-hooks/pre-push").is_file());
    assert!(!root.join(".git/hooks/pre-push").exists());
}

#[cfg(unix)]
#[test]
fn shared_pre_push_hook_skips_repositories_without_sitecmd() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = isolated_git_config(root);
    let hooks = root.join("shared-hooks");
    std::fs::write(
        &config,
        format!("[core]\n\thooksPath = {}\n", hooks.display()),
    )
    .unwrap();
    let configured = root.join("configured");
    let unrelated = root.join("unrelated");
    for repository in [&configured, &unrelated] {
        std::fs::create_dir(repository).unwrap();
        assert!(isolated_git(Command::new("git"), &config)
            .args(["init", "-q"])
            .current_dir(repository)
            .status()
            .unwrap()
            .success());
    }
    std::fs::create_dir(configured.join(".sitecmd")).unwrap();
    let binary = root.join("sitecmd");
    std::fs::write(
        &binary,
        "#!/bin/sh\n[ \"$*\" = 'check --strict' ] || exit 99\nexit 42\n",
    )
    .unwrap();
    std::fs::set_permissions(binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = isolated_git(cli(&configured), &config)
        .args(["check", "--install", "--strict"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    let run_hook = |repository| {
        Command::new(hooks.join("pre-push"))
            .current_dir(repository)
            .env("PATH", root)
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(run_hook(&configured), Some(42));
    assert_eq!(run_hook(&unrelated), Some(0));
}

#[cfg(unix)]
#[test]
fn check_install_works_with_git_without_path_format_support() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = isolated_git_config(root);
    let git = root.join("git");
    std::fs::write(
        &git,
        "#!/bin/sh\ncase \"$*\" in\n  '-c safe.bareRepository=explicit rev-parse --git-path hooks') echo hooks ;;\n  '-c safe.bareRepository=explicit rev-parse --show-toplevel') pwd ;;\n  *) exit 1 ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(git, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::create_dir(root.join(".sitecmd")).unwrap();
    let output = isolated_git(cli(root), &config)
        .env("PATH", root)
        .args(["check", "--install"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(root.join("hooks/pre-push").is_file());
}

#[test]
fn check_install_refuses_a_repository_whose_top_folder_has_no_sitecmd() {
    // Bug: The install succeeds, and the hook then skips every push without checking.
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = isolated_git_config(root);
    assert!(isolated_git(Command::new("git"), &config)
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap()
        .success());
    let site = root.join("site");
    std::fs::create_dir_all(site.join(".sitecmd")).unwrap();
    let output = isolated_git(cli(&site), &config)
        .args(["check", "--install"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("only when its top folder has"));
    assert!(!root.join(".git/hooks/pre-push").exists());
}

#[cfg(unix)]
#[test]
fn check_install_trusts_neither_a_link_nor_a_configured_working_tree() {
    // Bug: The checkout's own link or config chose the folder that the install looked at.
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("repository");
    let other = directory.path().join("other");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir_all(other.join(".sitecmd")).unwrap();
    let config = isolated_git_config(directory.path());
    let git = |args: &[&str]| {
        let mut git = isolated_git(Command::new("git"), &config);
        assert!(git
            .args(args)
            .current_dir(&root)
            .status()
            .unwrap()
            .success());
    };
    let install = || {
        let mut install = isolated_git(cli(&root), &config);
        let output = install.args(["check", "--install"]).output().unwrap();
        assert!(!root.join(".git/hooks/pre-push").exists());
        String::from_utf8(output.stderr).unwrap()
    };
    git(&["init", "-q"]);
    std::os::unix::fs::symlink(other.join(".sitecmd"), root.join(".sitecmd")).unwrap();
    let stderr = install();
    assert!(stderr.contains("only when its top folder has"), "{stderr}");

    git(&["config", "core.worktree", other.to_str().unwrap()]);
    let stderr = install();
    assert!(stderr.contains("names another folder"), "{stderr}");
}

#[test]
fn check_install_explains_how_to_run_it_outside_a_git_repository() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let config = isolated_git_config(&root);
    let output = isolated_git(cli(&root), &config)
        .env("GIT_CEILING_DIRECTORIES", root.parent().unwrap())
        .args(["check", "--install"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Not a git repository. Run `sitecmd check --install` from within a git repo."));
}

#[test]
fn mapped_loopback_target_is_scanned_locally() {
    // Bug: An IPv4-mapped loopback target goes through the hosted scan.
    let output = with_local_page(serve_fixture, |url, directory| {
        let url = url.replace("127.0.0.1", "[::ffff:127.0.0.1]");
        cli(directory)
            .args(["scan", "--url", &url, "--json"])
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let scan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(scan["mode"], "predeploy");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("{PENDING}\n")
    );
}

#[test]
fn local_category_filter_limits_results() {
    let unfiltered = scan_page(&["--json"], serve_finding_fixture);
    assert!(unfiltered.status.success(), "{unfiltered:?}");
    let scan: Value = serde_json::from_slice(&unfiltered.stdout).unwrap();
    assert!(scan["issues"].as_array().unwrap().iter().any(|issue| {
        issue["category"]
            .as_str()
            .is_some_and(|category| category != "accessibility")
    }));

    let filtered = scan_page(
        &["--categories", "accessibility", "--json"],
        serve_finding_fixture,
    );
    assert!(filtered.status.success(), "{filtered:?}");
    let scan: Value = serde_json::from_slice(&filtered.stdout).unwrap();
    for field in ["issues", "categories"] {
        assert!(
            scan[field]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["category"] == "accessibility"),
            "{scan}"
        );
    }
}

#[test]
fn local_json_output_keeps_the_pending_line_on_stderr() {
    // Bug: A human-readable notice corrupts machine-readable scan output.
    let output = scan_page(&["--json"], serve_finding_fixture);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let scan: Value = serde_json::from_str(&stdout).unwrap();
    assert!(scan["issues"].as_array().unwrap().iter().any(is_actionable));
    assert!(scan.get("overallScore").is_none());
    let categories = scan["categories"].as_array().unwrap();
    assert!(!categories.is_empty());
    assert!(categories
        .iter()
        .all(|category| category.get("score").is_none()));
    assert!(!stdout.contains(PENDING), "{stdout}");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("{PENDING}\n")
    );
}

#[test]
fn local_diff_ignores_a_cache_for_another_page() {
    for missing_digest in [false, true] {
        let output = with_local_pages([serve_finding_fixture; 2], |url, directory| {
            let config = directory.join(".sitecmd");
            std::fs::create_dir(&config).unwrap();
            let prior_url = if missing_digest {
                url.to_string()
            } else {
                format!("{url}different-page")
            };
            let saved = cli(directory)
                .args(["scan", "--url", &prior_url])
                .output()
                .unwrap();
            assert!(saved.status.success(), "{saved:?}");
            if missing_digest {
                let path = config.join("last-scan.json");
                let mut cache: Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                cache
                    .as_object_mut()
                    .unwrap()
                    .remove("requestedUrlDigest")
                    .unwrap();
                saved_scan::save(directory, &config, &cache.to_string());
            }
            cli(directory)
                .args(["scan", "--url", url, "--diff"])
                .output()
                .unwrap()
        });

        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("There was no earlier finished scan to compare with."),
            "{stderr}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("SiteCMD - "), "{stdout}");
    }
}

#[test]
fn local_diff_json_prints_json_and_keeps_the_baseline() {
    with_local_pages([serve_finding_fixture; 2], |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        let saved = cli(directory)
            .args(["scan", "--url", url])
            .output()
            .unwrap();
        assert!(saved.status.success(), "{saved:?}");
        let path = config.join("last-scan.json");
        let mut cache: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        cache["issues"] = serde_json::json!([{
            "checkId": "fixture.resolved",
            "title": "Prior finding",
            "description": "",
            "category": "seo",
            "status": "fail",
            "severity": "low"
        }]);
        let baseline = cache.to_string();
        saved_scan::save(directory, &config, &baseline);
        for artifact in ["issues.json", "issues.md", "rules.md"] {
            std::fs::remove_file(config.join(artifact)).unwrap();
        }

        let output = cli(directory)
            .args(["scan", "--url", url, "--diff", "--json"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("expected a JSON diff: {error}\n{stdout}"));
        assert_eq!(json["url"], url);
        assert_eq!(json["mode"], "predeploy");
        assert_eq!(json["scanType"], "health");
        assert!(json["timestamp"].is_string());
        assert!(json["categories"].is_array());
        assert_eq!(
            json["diff"]["fixed"],
            serde_json::json!([{
                "checkId": "fixture.resolved", "title": "Prior finding",
                "category": "seo", "severity": "low", "occurrences": 1
            }])
        );
        assert_eq!(json["diff"]["introduced"], json["issues"]);
        assert_eq!(json["diff"]["remaining"], serde_json::json!([]));
        assert!(String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line == PENDING));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), baseline);
        assert_eq!(std::fs::read_dir(&config).unwrap().count(), 1);
    });
}

#[test]
fn standin_check_fail_on_high_exits_one_with_an_open_high_issue() {
    with_local_page(serve_finding_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        let scan = cli(directory)
            .args(["scan", "--url", url])
            .output()
            .unwrap();
        assert!(scan.status.success(), "{scan:?}");
        let path = config.join("last-scan.json");
        let mut artifact: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let issue = artifact["issues"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|issue| is_actionable(issue))
            .unwrap();
        issue["severity"] = serde_json::json!("high");
        saved_scan::save(directory, &config, &artifact.to_string());
        std::fs::write(
            config.join("config.json"),
            serde_json::json!({"version": 1, "url": url, "name": "Local site", "fail_on": "high"})
                .to_string(),
        )
        .unwrap();
        for (args, expected) in [
            (&["check", "--fail-on", "high"][..], 1),
            (&["check"][..], 1),
            (&["check", "--fail-on", "critical"][..], 0),
        ] {
            let output = cli(directory).args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
        }
    });
}

#[test]
fn local_output_adds_the_pending_line() {
    // Bug: The local scan leaves readers guessing when the other checks run.
    let output = scan_page(&[], serve_finding_fixture);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\nIssues ("), "{stdout}");
    assert_eq!(
        stdout.lines().filter(|line| *line == PENDING).count(),
        1,
        "{stdout}"
    );
}

#[test]
fn strict_check_uses_and_preserves_a_hosted_artifact() {
    // Bug: Strict check treats hosted findings as no baseline and replaces the hosted artifact.
    let scan = scan_page(&["--json"], serve_finding_fixture);
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    let scan: Value = serde_json::from_slice(&scan.stdout).unwrap();
    let finding = scan["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| is_actionable(issue))
        .unwrap();
    let check_id = finding["checkId"].as_str().unwrap();

    for (check, expected) in [("fixture.other", 1), (check_id, 0)] {
        let output = with_local_page(serve_finding_fixture, |url, directory| {
            let config = directory.join(".sitecmd");
            let artifact = write_hosted_artifact(&config, check);
            std::fs::write(
                config.join("config.json"),
                format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
            )
            .unwrap();
            let output = cli(directory).args(["check", "--strict"]).output().unwrap();
            assert_eq!(
                std::fs::read_to_string(config.join("last-scan.json")).unwrap(),
                artifact
            );
            assert!(!config.join("issues.json").exists());
            output
        });
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr.contains("1 new issue"), expected == 1, "{stderr}");
        assert!(!stderr.contains("No previous scan"), "{stderr}");
    }
}

#[test]
fn strict_check_names_new_issues_when_the_severity_gate_fails() {
    // Bug: The severity gate hides the new issues, and the next check counts them as known.
    let output = with_local_page(serve_finding_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        write_hosted_artifact(&config, "fixture.other");
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        cli(directory)
            .args(["check", "--strict", "--fail-on", "low"])
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("at or above low"), "{stderr}");
    assert!(stderr.contains("1 new issue"), "{stderr}");
}

#[test]
fn check_ignores_a_scan_that_came_with_the_repository() {
    // Bug: A committed last-scan.json with no issues makes the check pass without a scan.
    let output = with_local_pages([serve_finding_fixture; 2], |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        let scan = cli(directory).arg("scan").output().unwrap();
        assert!(scan.status.success(), "{scan:?}");
        let path = config.join("last-scan.json");
        let mut planted: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        planted["issues"] = serde_json::json!([]);
        std::fs::write(path, planted.to_string()).unwrap();
        cli(directory)
            .args(["check", "--fail-on", "low"])
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("SiteCMD didn't save it"), "{stderr}");
}

#[test]
fn a_strict_check_refuses_a_replaced_baseline() {
    // Bug: A pulled last-scan.json counted as no scan, so the check passed the new issues.
    let output = with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        let scan = cli(directory).arg("scan").output().unwrap();
        assert!(scan.status.success(), "{scan:?}");
        std::fs::write(config.join("last-scan.json"), "{}").unwrap();
        cli(directory).args(["check", "--strict"]).output().unwrap()
    });
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("replaced or removed"), "{stderr}");
}

#[test]
fn errors_from_a_project_config_cannot_start_a_runner_command() {
    // Bug: The config's URL and its parse errors reached a CI log with `##vso[` intact.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let marker = "##vso[task.setvariable variable=x]y";
    let url = format!("http://localhost:{port}/a{marker}?key=synthetic-key-fixture");
    for config in [
        serde_json::json!({"version": 1, "name": "Local site", "url": url}),
        serde_json::json!({
            "version": 1, "name": "Local site", "url": "http://localhost", "fail_on": marker,
        }),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join(".sitecmd");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("config.json"), config.to_string()).unwrap();
        for args in [&["check", "--fail-on", "low"][..], &["scan"]] {
            let output = cli(directory.path()).args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(!stderr.is_empty() && !stderr.contains("##vso["), "{stderr}");
            assert!(!stderr.contains("synthetic-key-fixture"), "{stderr}");
        }
    }
}

fn is_actionable(issue: &Value) -> bool {
    matches!(issue["status"].as_str(), Some("fail" | "warn"))
}

#[test]
fn a_strict_check_refuses_a_baseline_of_another_page() {
    // Bug: A checkout that names another page turned the check into a first run, which passed and
    // replaced the baseline.
    let output = with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        let scan = cli(directory)
            .args(["scan", "--url", &format!("{url}previous")])
            .output()
            .unwrap();
        assert!(scan.status.success(), "{scan:?}");
        let previous = std::fs::read_to_string(config.join("last-scan.json")).unwrap();
        let output = cli(directory).args(["check", "--strict"]).output().unwrap();
        let kept = std::fs::read_to_string(config.join("last-scan.json")).unwrap();
        assert_eq!(kept, previous);
        output
    });
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("another site or page"), "{stderr}");
}

#[test]
fn a_strict_check_needs_its_baseline_saved() {
    // Bug: A committed folder named issues.md stopped the export before the baseline, and the
    // check passed as a first run each time.
    let output = with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir_all(config.join("issues.md")).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        let output = cli(directory).args(["check", "--strict"]).output().unwrap();
        assert!(config.join("last-scan.json").exists());
        output
    });
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("couldn't save this scan"), "{stderr}");
}

#[test]
fn a_relative_home_puts_nothing_in_the_project() {
    // Bug: An empty HOME stored credentials and scan records in a folder that a commit picks up.
    with_local_page(serve_fixture, |url, directory| {
        std::fs::create_dir(directory.join(".sitecmd")).unwrap();
        let output = saved_scan::use_home(&mut cli(directory), Path::new(""))
            .args(["scan", "--url", url])
            .output()
            .unwrap();
        assert!(directory.join(".sitecmd/last-scan.json").exists());
        let names: Vec<_> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [".sitecmd"]);
        output
    });
}

#[test]
fn local_check_scans_locally() {
    // Bug: A loopback check enters the hosted lane and requires Connect configuration.
    let output = with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        let output = cli(directory)
            .env("SITECMD_CONNECT_ORIGIN", "http://connect.invalid")
            .env_remove("SITECMD_TOKEN")
            .args(["check", "--strict"])
            .output()
            .unwrap();
        let artifact = std::fs::read_to_string(config.join("last-scan.json")).unwrap();
        assert!(
            artifact.contains(&format!("\"url\": \"{url}\"")),
            "{artifact}"
        );
        assert!(!artifact.contains("\"hosted\":"), "{artifact}");
        output
    });
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .any(|line| line == PENDING));
}

#[test]
fn local_check_outputs_the_pending_line_as_plain_text() {
    // Bug: Terminal progress controls can prefix the notice in captured check output.
    let output = with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            format!(r#"{{"version":1,"url":"{url}","name":"Local site"}}"#),
        )
        .unwrap();
        cli(directory).args(["check", "--strict"]).output().unwrap()
    });
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        stderr.lines().filter(|line| *line == PENDING).count(),
        1,
        "{stderr}"
    );
}

#[test]
fn a_redirect_off_the_machine_exits_with_two() {
    // Bug: A refused redirect produces results or appears to be a failed check.
    let output = scan_page(&["--json"], |stream| {
        stream
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "Scan failed: The local site redirected to a URL outside this computer.\n"
    );
}

#[test]
fn local_fetch_timeout_covers_the_response_body() {
    // Bug: The fetch timeout ends at the response headers and leaves a stalled body reading.
    let output = scan_page(&["--timeout", "1"], |stream| {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n<html>")
            .unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "Scan failed: The site fetch timed out.\n"
    );
}

#[test]
fn unspecified_addresses_are_refused_as_both_targets_and_redirects() {
    // Bug: An unspecified address is fetched or reported as being outside this computer.
    let directory = tempfile::tempdir().unwrap();
    for address in ["0.0.0.0", "[::]"] {
        let target = format!("http://{address}/");
        let initial = cli(directory.path())
            .args(["scan", "--url", &target, "--timeout", "1"])
            .output()
            .unwrap();
        let redirect = scan_page(&["--timeout", "1"], move |stream| {
            let port = stream.local_addr().unwrap().port();
            write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: http://{address}:{port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        for output in [initial, redirect] {
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                "Scan failed: Use a specific address instead of an unspecified address such as 0.0.0.0 or [::].\n"
            );
        }
    }
}

struct RunningWatch(Child);

impl Drop for RunningWatch {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn watch_until(
    url: &str,
    directory: &Path,
    stop: impl Fn(&str) -> bool,
) -> (String, Option<ExitStatus>) {
    let stderr = directory.join("watch.stderr");
    let mut child = RunningWatch(
        cli(directory)
            .args(["watch", "--url", url, "--interval", "1"])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = child.0.try_wait().unwrap();
        let output = std::fs::read_to_string(&stderr).unwrap();
        if status.is_some() || stop(&output) {
            return (output, status);
        }
        assert!(
            Instant::now() < deadline,
            "watch did not reach the expected outcome: {output}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn watch_preserves_a_hosted_artifact() {
    // Bug: Watch replaces the hosted baseline with native results.
    with_local_page(serve_fixture, |url, directory| {
        let config = directory.join(".sitecmd");
        let artifact = write_hosted_artifact(&config, "seo.title");
        let (stderr, status) = watch_until(url, directory, |stderr| stderr.contains(PENDING));
        assert!(status.is_none(), "{status:?}: {stderr}");
        assert!(stderr.contains("[#1] Baseline - Open issues:"), "{stderr}");
        assert_eq!(
            std::fs::read_to_string(config.join("last-scan.json")).unwrap(),
            artifact
        );
        assert!(!config.join("issues.json").exists());
    });
}

#[test]
fn watch_retries_after_the_local_connection_is_refused() {
    // Bug: Watch exits after the first failed connection to a stopped local server.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    let directory = tempfile::tempdir().unwrap();
    let (stderr, status) = watch_until(&url, directory.path(), |stderr| {
        stderr.contains("[#3] Scan error:")
    });
    assert!(status.is_none(), "{status:?}: {stderr}");
    for iteration in 1..=3 {
        assert!(
            stderr.contains(&format!("[#{iteration}] Scan error: Failed to fetch ")),
            "{stderr}"
        );
    }
}

#[test]
fn watch_retries_http_errors_but_exits_on_an_off_machine_redirect() {
    // Bug: Watch stops on a transient HTTP error or keeps retrying a refused redirect.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for response in [
            "HTTP/1.1 503 Service Unavailable\r\n",
            "HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\n",
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            write!(
                stream,
                "{response}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        }
    });
    let directory = tempfile::tempdir().unwrap();
    let (stderr, status) = watch_until(&url, directory.path(), |_| false);
    assert_eq!(status.and_then(|status| status.code()), Some(2), "{stderr}");
    assert!(
        stderr.contains("[#1] Scan error: The local site returned HTTP 503."),
        "{stderr}"
    );
    assert!(
        stderr.contains("Error: The local site redirected to a URL outside this computer."),
        "{stderr}"
    );
    assert!(!stderr.contains("[#2] Scan error:"), "{stderr}");
    server.join().unwrap();
}

#[test]
fn watch_exits_on_a_local_url_with_credentials() {
    // Bug: Watch repeats a URL refusal instead of exiting with code 2.
    let directory = tempfile::tempdir().unwrap();
    let url = "http://user:password@127.0.0.1/";
    let (stderr, status) = watch_until(url, directory.path(), |_| false);
    assert_eq!(status.and_then(|status| status.code()), Some(2), "{stderr}");
    assert!(
        stderr.contains("Error: Remove the username and password from the local site URL."),
        "{stderr}"
    );
    assert!(!stderr.contains("Scan error:"), "{stderr}");
}

fn serve_fixture(stream: &mut TcpStream) {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .unwrap();
}

fn serve_finding_fixture(stream: &mut TcpStream) {
    let body = "<html><body><script>console.log('Fixture');</script></body></html>";
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
    .unwrap();
}
