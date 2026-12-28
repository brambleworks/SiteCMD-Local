use serde_json::{json, Value};

use super::test_support::{fixture, success, Harness, Reply, REPOSITORY};
use super::*;

fn dropped() -> Reply {
    Reply {
        status: 0,
        body: Zeroizing::new(String::new()),
        retry_after: None,
    }
}

#[tokio::test]
async fn connect_accepts_a_ci_token_and_empty_provisioning_receipt() {
    let mut replies = success(1);
    replies.truncate(3);
    replies.push(Reply::json(
        200,
        serde_json::json!({"token":"sitecmd_ci_FIXTURE","repository":REPOSITORY}),
    ));
    replies.push(Reply::json(200, serde_json::json!({})));
    let harness = Harness::new(replies).await;
    let (result, _) = harness.run().await;
    assert!(
        result.is_ok(),
        "connect refused the CI token and receipt: {:?}",
        result.err()
    );
    assert_eq!(
        &harness.routes()[3..],
        [
            "POST /v1/connect/ci-token",
            "POST /v1/connect/secrets-provisioned"
        ]
    );
}
use crate::cli::connect_repo::github_repository;

#[test]
fn connect_coverage_escapes_control_characters_in_paths_and_rule_samples() {
    use crate::core::audit::{audit_project, coverage_notes, AuditOptions};
    use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
    use sitecmd_protocol::engine_abi::Refusal;

    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("package.json"), "{}\n").unwrap();
    let mut audit = audit_checkout(root.path()).unwrap();
    let mut report = audit_project(root.path(), AuditOptions::default()).unwrap();
    let path = "rules/\u{202e}file\nname.rules";
    report.coverage.push(CodeScanCoverageEntry {
        relative_path: path.into(),
        reason: Refusal::TooLarge,
    });
    report.skipped_scopes.rule_blocks_skipped = Some(1);
    report.skipped_scopes.rule_samples = Some(vec![format!("{path}:2:1: unsupported block")]);
    audit.coverage_notes = coverage_notes(&report);
    audit.refused_files = report.coverage;

    let mut output = Vec::new();
    warn_incomplete_coverage(&mut output, &audit).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(
        output
            .lines()
            .any(|line| line == r"  rules/file\nname.rules: file exceeds the size limit"),
        "{output:?}"
    );
    assert!(
        output
            .lines()
            .any(|line| line == r"rules/file\nname.rules:2:1: unsupported block"),
        "{output:?}"
    );
}

#[test]
fn connect_repository_accepts_github_remotes_only() {
    // Bug: SSH origins or non-GitHub remotes can identify the wrong repository.
    for remote in [
        "https://github.com/o/r",
        "https://github.com/o/r.git",
        "git@github.com:o/r.git",
        "ssh://git@github.com/o/r.git",
    ] {
        assert_eq!(github_repository(remote).as_deref(), Some("o/r"));
    }
    for remote in [
        "https://gitlab.com/o/r.git",
        "https://github.com.evil.test/o/r",
        "git@github.com.evil.com:o/r",
        "ssh://git@github.com.evil.com/o/r",
        "https://user@github.com/o/r",
        "https://github.com/o/r/extra",
        "git@github.com:o/../r",
        "https://user:secret@github.com/o/r",
    ] {
        assert!(github_repository(remote).is_none());
    }
}

#[test]
fn connect_origin_normalization_has_one_project_key() {
    // Bug: an audit registered with a trailing slash cannot be found for the snapshot.
    for address in [
        "https://Example.com/",
        "https://example.com",
        "https://EXAMPLE.com/path?query#hash",
    ] {
        assert_eq!(normalized_origin(address).unwrap(), "https://example.com");
    }
    for address in [
        "http://example.com",
        "example.com",
        "https://user:secret@example.com",
        "file:///tmp/project",
    ] {
        assert_eq!(
            normalized_origin(address).unwrap_err(),
            "The address must be the site's https address, such as https://example.com."
        );
    }
}

#[tokio::test]
async fn connect_reports_withheld_routes_and_continues_setup() {
    let mut replies = success(1);
    let mut baseline = super::test_support::fixture("baseline-bootstrapped");
    baseline["body"]["withheld_routes"] = json!(2);
    replies[2] = Reply::json(200, baseline["body"].clone());
    let harness = Harness::new(replies).await;
    let (result, stderr) = harness.run().await;
    assert!(result.is_ok());
    assert!(stderr.lines().any(
        |line| line == "SiteCMD left out 2 pages whose addresses look like they hold secrets."
    ));
    assert_eq!(
        harness.routes().last().unwrap(),
        "POST /v1/connect/secrets-provisioned"
    );
}

#[tokio::test]
async fn connect_reports_one_withheld_route_in_the_singular() {
    let mut replies = success(1);
    let mut baseline = super::test_support::fixture("baseline-bootstrapped");
    baseline["body"]["withheld_routes"] = json!(1);
    replies[2] = Reply::json(200, baseline["body"].clone());
    let harness = Harness::new(replies).await;
    let (result, stderr) = harness.run().await;
    assert!(result.is_ok());
    assert!(stderr
        .lines()
        .any(|line| line == "SiteCMD left out 1 page whose address looks like it holds a secret."));
}

#[tokio::test]
async fn connect_refused_baseline_never_requests_or_writes_secrets() {
    // Bug: a refused baseline can leave secrets for a key Connect never completed.
    for refusal in ["key-commitment-mismatch", "lookup-rate-limited"] {
        let mut replies = success(1);
        replies[2] = Reply::fixture(refusal);
        let harness = Harness::new(replies).await;
        let (result, _) = harness.run().await;
        let error = result.unwrap_err();
        let refusal = super::test_support::fixture(refusal);
        if refusal["body"]["code"] != "key_commitment_mismatch" {
            assert_eq!(error, "SiteCMD couldn't save this repository's first scan. Nothing was written to example-org/example-site. Try the same command again.");
        } else {
            assert!(error.starts_with("SiteCMD couldn't save this repository's first scan: "));
            assert!(error.ends_with("Nothing was written to example-org/example-site. Run the same command again once that's fixed."));
            assert!(error.contains(refusal["body"]["detail"].as_str().unwrap()));
        }
        assert_eq!(harness.routes().len(), 3);
    }
}

#[tokio::test]
async fn connect_validates_checkout_repository_and_url_before_contacting_connect() {
    // Bug: bad local inputs can request a code for an unrelated checkout or repository.
    let mut harness = Harness::new(success(1)).await;
    harness.args.url = "http://example.com".into();
    assert!(harness
        .run()
        .await
        .0
        .unwrap_err()
        .starts_with("The address must"));
    harness.args.url = "https://example.com".into();
    let checkout = harness.args.path.clone();
    let empty = tempfile::tempdir().unwrap();
    harness.args.path = Some(empty.path().to_path_buf());
    assert_eq!(
        harness.run().await.0.unwrap_err(),
        "Run sitecmd connect from a checkout of the site's repository."
    );
    harness.args.path = checkout;
    harness.args.repository = Some("owner/repo/extra".into());
    assert!(harness
        .run()
        .await
        .0
        .unwrap_err()
        .starts_with("Could not tell which GitHub repository this is."));
    assert!(harness.routes().is_empty());
}

#[tokio::test]
async fn connect_approval_fields_cannot_inject_terminal_output_or_invalid_keys() {
    // Bug: untrusted approval fields can inject terminal controls or wrap an invalid key version.
    for (field, value) in [
        (
            "repository",
            json!(format!("bad\u{1b}[2J\n{}", "x".repeat(300))),
        ),
        ("site_url", json!("https://site.example/\u{1b}\n")),
        // Bug: Another site's approval receives this checkout's findings and CI secrets.
        ("site_url", json!("https://other.example.com")),
        ("key_version", json!(0)),
        ("key_version", json!(65536)),
    ] {
        let mut replies = success(1);
        let mut approved: Value = serde_json::from_str(&replies[1].body).unwrap();
        approved[field] = value;
        replies[1] = Reply::json(200, approved);
        let harness = Harness::new(replies).await;
        let (result, stderr) = harness.run().await;
        let error = result.unwrap_err();
        assert!(!error.contains('\u{1b}') && !stderr.contains('\u{1b}'));
        assert_eq!(harness.routes().len(), 2);
    }
}

#[tokio::test]
async fn connect_empty_baseline_detail_uses_the_owner_approved_sentence() {
    // Bug: an empty Connect detail can expose a pending-copy placeholder instead of a recovery instruction.
    let mut replies = success(1);
    let mut refusal = super::test_support::fixture("key-commitment-mismatch");
    refusal["body"]["detail"] = json!("");
    replies[2] = Reply::json(409, refusal["body"].clone());
    let harness = Harness::new(replies).await;
    assert_eq!(harness.run().await.0.unwrap_err(), "SiteCMD couldn't save this repository's first scan. Nothing was written to example-org/example-site. Try the same command again.");
    assert_eq!(harness.routes().len(), 3);
}

mod standin_coverage {
    use super::*;

    #[tokio::test]
    async fn incomplete_first_connect_warns_and_requests_a_code() {
        let mut harness = Harness::new(success(1)).await;
        harness.args.rotate = true;
        let root = harness.args.path.as_ref().unwrap();
        std::fs::create_dir(root.join("assets")).unwrap();
        let paths: Vec<_> = (0..23)
            .map(|index| format!("assets/refused-{index}.txt"))
            .collect();
        for path in &paths {
            std::fs::write(root.join(path), [0xff]).unwrap();
        }

        let (result, stderr) = harness.run().await;
        assert_eq!(
            harness.routes().first().map(String::as_str),
            Some("POST /v1/cli/codes"),
            "first connect stopped before requesting a code: {result:?}"
        );
        assert!(result.is_ok(), "{result:?}");
        assert_incomplete_baseline(&harness, true, paths.iter().map(String::as_str));
        let (warning, approval) = stderr.split_once("To approve ").unwrap();
        assert!(warning.contains(
            "Warning: Code Scan couldn't cover the whole project. Connection setup will continue."
        ));
        let (_, details) = warning
            .split_once("Affected inputs (23): file is not text (23).\n")
            .unwrap();
        let (listed, hint) = details.split_once("and 3 more\n").expect(&stderr);
        let listed: std::collections::BTreeSet<_> = listed.lines().map(str::trim).collect();
        assert_eq!(listed.len(), 20, "{stderr}");
        assert!(listed.iter().all(|path| paths
            .iter()
            .any(|expected| *path == format!("{expected}: file is not text"))));
        assert_eq!(
            hint,
            "Run sitecmd audit --format json to list every skipped file.\nTo scan a skipped file, address the reason listed for it, then run sitecmd audit from the checkout.\nPut files that should be outside the audit in a directory listed in .gitignore.\n"
        );
        assert!(
            approval.contains("Nothing in files Code Scan couldn't read counts as fixed or clean.")
        );
        assert!(!approval.contains("After the new key takes effect"));
    }

    #[tokio::test]
    async fn incomplete_rotation_warns_and_requests_a_code() {
        let harness = Harness::new(success(2)).await;
        let root = harness.args.path.as_ref().unwrap();
        let oversized = "excluded/private-oversized.txt";
        let non_text = "excluded/private-nontext.txt";
        std::fs::create_dir(root.join("excluded")).unwrap();
        std::fs::File::create(root.join(oversized))
            .unwrap()
            .set_len(sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES + 1)
            .unwrap();
        std::fs::write(root.join(non_text), [0xff]).unwrap();

        let (result, stderr) = harness.run().await;
        assert_eq!(
            harness.routes().first().map(String::as_str),
            Some("POST /v1/cli/codes"),
            "rotation stopped before requesting a code: {result:?}"
        );
        assert!(result.is_ok(), "{result:?}");
        assert_incomplete_baseline(&harness, false, [oversized, non_text]);
        let (warning, approval) = stderr.split_once("To approve ").unwrap();
        for line in [
            "Warning: Code Scan couldn't cover the whole project. Connection setup will continue.",
            "  excluded/private-oversized.txt: file exceeds the size limit",
            "  excluded/private-nontext.txt: file is not text",
            "Run sitecmd audit --format json to list every skipped file.",
            "To scan a skipped file, address the reason listed for it, then run sitecmd audit from the checkout.",
            "Put files that should be outside the audit in a directory listed in .gitignore.",
        ] {
            assert!(warning.lines().any(|actual| actual == line), "{warning}");
        }
        assert!(approval.contains("After the new key takes effect, issues found only in files this scan couldn't read stop showing as open issues until a later connected scan finds them again."));
        assert!(!approval.contains("counts as fixed or clean"));

        std::fs::write(root.join(".gitignore"), "excluded/\n").unwrap();
        let audit = audit_checkout(root).unwrap();
        assert_eq!(audit.coverage_notes.file_count, 0);
    }

    fn assert_incomplete_baseline<'a>(
        harness: &Harness,
        rotate: bool,
        skipped_paths: impl IntoIterator<Item = &'a str>,
    ) {
        let requests = harness.requests.lock().unwrap();
        let root = harness.args.path.as_ref().unwrap();
        let canonical = root.canonicalize().unwrap();
        let private_paths = [
            root.to_str().unwrap(),
            canonical.to_str().unwrap(),
            "app.js",
        ];
        let assert_private = |path: &str| {
            let wire_path = serde_json::to_string(path).unwrap();
            let escaped = &wire_path[1..wire_path.len() - 1];
            assert!(
                requests.iter().all(|request| {
                    !request.route.contains(path)
                        && !request.body.contains(path)
                        && !request.body.contains(escaped)
                }),
                "checkout path reached a connection request: {path}"
            );
        };
        skipped_paths.into_iter().for_each(&assert_private);
        private_paths.into_iter().for_each(assert_private);
        let code_request: Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(code_request["rotate"], rotate);
        let baseline = requests
            .iter()
            .find(|request| request.route == "POST /v1/connect/baseline")
            .unwrap();
        let body: Value = serde_json::from_str(&baseline.body).unwrap();
        assert_eq!(body["snapshot"]["coverage"]["kind"], "project");
        assert_eq!(body["snapshot"]["coverage"]["complete"], false);
    }
}

#[test]
fn connect_normalizes_default_ports_from_the_parsed_host() {
    // Bug: raw authority splitting can reject the HTTPS default port that the shared parser canonicalizes away.
    for (address, expected) in [
        ("https://Example.com:443/path", "https://example.com"),
        ("https://[::1]:443/", "https://[::1]"),
        ("https:example.com:443/#://", "https://example.com"),
        (
            "https:/example.com:443/?next=https://a",
            "https://example.com",
        ),
    ] {
        assert_eq!(normalized_origin(address).unwrap(), expected);
    }
}

#[tokio::test]
async fn connect_rejects_nondefault_ports_in_approved_site_urls() {
    // Bug: a later :// can make raw authority splitting miss a port in Connect's returned site_url.
    for address in [
        "https:/example.com:8443/?next=https://a",
        "https:example.com:8443/#://x",
        r"https:\\example.com:8443/a://b",
        "https:\\example.com:8443/a://b",
        "https:example.com:8443",
    ] {
        let mut replies = success(1);
        let mut approved: Value = serde_json::from_str(&replies[1].body).unwrap();
        approved["site_url"] = json!(address);
        replies[1] = Reply::json(200, approved);
        let harness = Harness::new(replies).await;
        assert_eq!(
            harness.run().await.0.unwrap_err(),
            "SiteCMD returned an invalid site address"
        );
        assert_eq!(harness.routes().len(), 2);
    }
}

#[test]
fn connect_rejects_addresses_with_ports() {
    // Bug: dropping a site address's port can connect a different origin than the person supplied.
    for address in [
        "https://example.com:8443",
        "https:/example.com:8443/?next=https://a",
        "https:example.com:8443/#://x",
        r"https:\\example.com:8443/a://b",
        "https:\\example.com:8443/a://b",
        "https:example.com:8443",
        "https:///example.com:8443",
        "https:////example.com:8443/x",
        "https://\\example.com:8443",
    ] {
        assert_eq!(
            normalized_origin(address).unwrap_err(),
            "The address must be the site's https address, such as https://example.com."
        );
    }
}

#[test]
fn connect_display_text_enforces_the_printable_character_cap() {
    // Bug: invalid-repository rejection can make a claimed display-cap assertion vacuous.
    let value = format!("\u{1b}\n{}", "界".repeat(201));
    let display = printable(&value, 200);
    assert_eq!(display.chars().count(), 200);
    assert!(display.chars().all(|c| c == '界'));
}

#[tokio::test]
async fn connect_baseline_transport_failure_uses_w249() {
    // Bug: W25 can quote local transport text as though it were Connect's own detail.
    let mut replies = success(1);
    replies[2] = dropped();
    let harness = Harness::new(replies).await;
    assert_eq!(harness.run().await.0.unwrap_err(), "SiteCMD couldn't save this repository's first scan. Nothing was written to example-org/example-site. Try the same command again.");
    assert_eq!(harness.routes().len(), 3);
}

#[tokio::test]
async fn connect_baseline_preserves_approved_connection_and_epoch_details() {
    // Bug: narrowing the refusal set can erase approved connection-use and key-epoch recovery details.
    let mut answers: Vec<_> = [
        "baseline-recorded",
        "baseline-required",
        "connection-spent",
        "lookup-not-found",
        "key-commitment-mismatch",
    ]
    .into_iter()
    .map(|name| {
        let wire = fixture(name);
        (
            Reply::fixture(name),
            wire["body"]["detail"].as_str().unwrap().to_string(),
        )
    })
    .collect();
    for (code, detail) in [
        ("unclaimed_key_version", "No claim exists for this key version. Claim the rotation first; versions are assigned by the server, never adopted from a submission."),
        ("stale_key_version", "This evidence was hashed under a retired fingerprint key version. Update the key in this producer's secret store, then resubmit."),
        ("rotation_incomplete", "The rotation to this key version has not completed. Only a complete project snapshot through a governing door completes it; until then the previous version remains current."),
    ] {
        answers.push((Reply::json(409, json!({"code":code, "detail":detail})), detail.to_string()));
    }
    let baseline_required = fixture("baseline-required")["body"].clone();
    for status in [403, 503] {
        answers.push((
            Reply::json(status, baseline_required.clone()),
            baseline_required["detail"].as_str().unwrap().to_string(),
        ));
    }
    for (answer, expected) in answers {
        let mut replies = success(1);
        replies[2] = answer;
        let harness = Harness::new(replies).await;
        let error = harness.run().await.0.unwrap_err();
        assert_eq!(error, format!("SiteCMD couldn't save this repository's first scan: {expected} Nothing was written to example-org/example-site. Run the same command again once that's fixed."));
        assert_eq!(harness.routes().len(), 3);
    }
}
