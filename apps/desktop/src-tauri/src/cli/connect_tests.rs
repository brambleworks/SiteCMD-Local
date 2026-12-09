//! Connection setup contract exercised only against local HTTP doubles.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::test_support::{success, Harness, Reply, REPOSITORY};
use super::*;
use crate::cli::connect_repo::github_repository;
use crate::cli::connect_seal::seal_for_github;

#[test]
fn connect_coverage_escapes_control_characters_in_paths_and_rule_samples() {
    use crate::core::audit::{audit_project, coverage_notes, AuditOptions};
    use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
    use sitecmd_protocol::engine_abi::Refusal;

    let root = tempfile::tempdir().unwrap();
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

#[test]
fn connect_seal_opens_as_a_github_sealed_box() {
    // Bug: generic authenticated encryption is incompatible with GitHub's sealed box API.
    let key = crypto_box::SecretKey::from_bytes([41; 32]);
    let value = Zeroizing::new(String::from("in-memory test value"));
    let sealed = seal_for_github(
        &STANDARD.encode(key.public_key().as_bytes()),
        value.as_bytes(),
    )
    .unwrap();
    let opened = Zeroizing::new(key.unseal(&STANDARD.decode(sealed).unwrap()).unwrap());
    assert!(opened.as_slice() == value.as_bytes());
    assert!(seal_for_github("invalid", value.as_bytes()).is_err());
    assert!(seal_for_github(&STANDARD.encode([0; 31]), value.as_bytes()).is_err());
}

#[tokio::test]
async fn connect_writes_one_repository_secret() {
    // Bug: setup can write secrets before a baseline or write an export for a different key.
    let harness = Harness::new(success(1)).await;
    let (result, stderr) = harness.run().await;
    let output = result.unwrap();
    let routes = harness.routes();
    let writes: Vec<_> = routes
        .iter()
        .filter(|route| route.starts_with("PUT "))
        .collect();
    assert_eq!(
        writes,
        ["PUT /repos/example-org/example-site/actions/secrets/SITECMD_CONNECTION"]
    );

    assert_eq!(
        harness.routes(),
        [
            "POST /v1/cli/codes",
            "POST /v1/cli/token",
            "POST /v1/connect/baseline",
            "POST /v1/connect/secrets-token",
            "GET /repos/example-org/example-site/actions/secrets/public-key",
            "PUT /repos/example-org/example-site/actions/secrets/SITECMD_CONNECTION",
            "DELETE /installation/token",
            "POST /v1/connect/secrets-provisioned",
        ]
    );
    assert!(stderr.starts_with("Auditing this checkout.\n"));
    assert!(stderr.contains("To approve this connection between example-org/example-site and example.com, open https://app.sitecmd.com/device and enter this code:\nBCDF-GHJK\nThe code works for 15 minutes. Waiting for you to approve it."));
    assert!(stderr.contains("Sent this checkout's findings as example.com's first code baseline."));
    assert!(!stderr.contains("left out"));
    assert_eq!(output, "Wrote SITECMD_CONNECTION to example-org/example-site's Actions secrets.\nexample-org/example-site is connected. SiteCMD's workflow runs once you merge its setup pull request.");
    let export = harness.opened_secret("SITECMD_CONNECTION");
    let connection =
        crate::connected_export::decode_site_connection(std::str::from_utf8(&export).unwrap())
            .unwrap();
    assert_eq!(connection.site_id, "site-repo");
    assert_eq!(connection.fingerprint_key_version, 1);
    let requests = harness.requests.lock().unwrap();
    let code: Value = serde_json::from_str(&requests[0].body).unwrap();
    let baseline: Value = serde_json::from_str(&requests[2].body).unwrap();
    assert_eq!(code["url"], "https://example.com");
    assert_eq!(code["repository"], REPOSITORY);
    assert_eq!(code["rotate"], false);
    assert_eq!(baseline["schema_version"], 1);
    assert_eq!(baseline["site_id"], "site-repo");
    assert_eq!(
        baseline["snapshot"]["versions"]["fingerprint_key_version"],
        1
    );
    assert_eq!(baseline["snapshot"]["key_commitment"], code["commitment"]);
    assert!(
        code["commitment"]
            == sitecmd_protocol::sync::ProjectFingerprintKey::from_bytes(
                connection.fingerprint_key
            )
            .commitment()
    );
    assert!(requests[2..4].iter().all(|r| r.connection_bearer));
    assert!(requests[4..7].iter().all(|r| r.github_bearer));
    assert!(requests[7].connection_bearer);
    assert_eq!(
        serde_json::from_str::<Value>(&requests[7].body).unwrap(),
        json!({"token_revoked":true})
    );
    let basis = baseline["snapshot"]["code_basis"].to_string();
    assert!(basis.contains(&harness.head));
    for forbidden in [
        std::str::from_utf8(&export).unwrap(),
        "ghs_FIXTURE",
        "sitecmd_cnx_FIXTURE",
    ] {
        assert!(!output.contains(forbidden) && !stderr.contains(forbidden));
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
    for refusal in ["key-commitment-mismatch", "secrets-setup-unlinking"] {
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
async fn connect_admin_refusal_can_be_retried_without_rotate() {
    // Bug: a baseline accepted before an admin refusal can strand the site permanently.
    let mut replies = success(1);
    replies[3] = Reply::fixture("secrets-not-repository-admin");
    let harness = Harness::new(replies).await;
    let (result, stderr) = harness.run().await;
    assert!(stderr.contains("first code baseline"));
    assert_eq!(result.unwrap_err(), "Your GitHub account is not an admin of example-org/example-site now, so SiteCMD gave no token for its secrets. An admin of it can run the same command again.");
    assert_eq!(harness.routes().len(), 4);
    let retry = Harness::new(success(2)).await;
    let (result, stderr) = retry.run().await;
    let output = result.unwrap();
    assert!(output.contains("Wrote SITECMD_CONNECTION"));
    assert!(output.ends_with(
        "Replaced example.com's connection keys. The old SITECMD_CONNECTION value no longer works."
    ));
    assert!(stderr.contains("Sent this checkout's findings under the new key."));
    let export = retry.opened_secret("SITECMD_CONNECTION");
    let connection =
        crate::connected_export::decode_site_connection(std::str::from_utf8(&export).unwrap())
            .unwrap();
    assert_eq!(connection.fingerprint_key_version, 2);
    let requests = retry.requests.lock().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&requests[0].body).unwrap()["rotate"],
        false
    );
    assert_eq!(
        serde_json::from_str::<Value>(&requests[2].body).unwrap()["snapshot"]["versions"]
            ["fingerprint_key_version"],
        2
    );
}

#[tokio::test]
async fn transient_secret_provisioning_failures_retry_each_step() {
    let mut replies = success(1);
    for before in [5, 4, 3] {
        replies.insert(before, Reply::json(503, json!({})));
    }
    let harness = Harness::new(replies).await;
    let (result, _) = harness.run().await;
    result.unwrap();
    let routes = harness.routes();
    for (start, end) in [
        ("POST ", "/secrets-token"),
        ("GET ", "/public-key"),
        ("PUT ", "/SITECMD_CONNECTION"),
    ] {
        assert_eq!(
            routes
                .iter()
                .filter(|route| route.starts_with(start) && route.ends_with(end))
                .count(),
            2
        );
    }
    assert_eq!(
        *harness.waits.lock().unwrap(),
        [crate::constants::CONNECTED_RETRY_BASE_DELAY; 3]
    );
}

#[tokio::test]
async fn an_unflagged_approved_rotation_keeps_the_github_permissions_cause() {
    let mut replies = success(2);
    replies[5] = Reply::json(403, json!({}));
    replies[6] = Reply::json(204, json!(null));
    let harness = Harness::new(replies).await;
    let (result, _) = harness.run().await;
    let error = result.unwrap_err();
    assert_eq!(
        error,
        "SiteCMD couldn't save the new key to GitHub. \
         GitHub still has the old value and the old key is still active, so CI keeps working. \
         Run sitecmd connect <url> --rotate again after this attempt expires, which can take up to an hour. \
         GitHub refused to write the connection secret. Check that the SiteCMD app may manage this repository's secrets, then run the same command again."
    );
    assert_eq!(super::failure_exit_code(&error), 2);
    assert_eq!(
        harness.routes().last().unwrap(),
        "DELETE /installation/token"
    );
}

#[tokio::test]
async fn an_unflagged_approved_rotation_reports_an_unconfirmed_key() {
    let mut replies = success(2);
    replies[7] = Reply::json(401, json!({"code":"unauthorized"}));
    let harness = Harness::new(replies).await;
    let error = harness.run().await.0.unwrap_err();
    assert_eq!(
        error,
        "Saved SITECMD_CONNECTION to example-org/example-site's Actions secrets. \
         SiteCMD couldn't confirm the new key. \
         If the report didn't go through, SiteCMD still uses the old key and GitHub has the new value. \
         In that case, CI submissions will fail until you run sitecmd connect <url> --rotate again. \
         Wait for this attempt to expire before retrying. It expires within an hour."
    );
    assert_eq!(super::failure_exit_code(&error), 2);
    assert_eq!(
        harness.routes()[5],
        "PUT /repos/example-org/example-site/actions/secrets/SITECMD_CONNECTION"
    );
    assert_eq!(harness.routes()[7], "POST /v1/connect/secrets-provisioned");
}

#[tokio::test]
async fn a_flagged_but_unrotated_approval_reports_a_first_connection_failure() {
    let mut replies = success(1);
    replies[7] = Reply::json(401, json!({"code":"unauthorized"}));
    let mut harness = Harness::new(replies).await;
    harness.args.rotate = true;

    let error = harness.run().await.0.unwrap_err();
    assert_eq!(
        error,
        "SiteCMD couldn't finish connecting example-org/example-site. Run the same command again."
    );
    assert_eq!(harness.routes()[7], "POST /v1/connect/secrets-provisioned");
}

#[tokio::test]
async fn rotation_reports_suspension_or_github_disconnection_at_each_secret_door() {
    for (status, code, recovery) in [
        (409, "installation_suspended", "The SiteCMD app's access to example-org/example-site is suspended on GitHub. Unsuspend it there, then run the same command again."),
        (403, "github_not_connected", "Connect GitHub with your own account first."),
    ] {
        for step in [3, 7] {
            let mut replies = success(2);
            replies[step] = Reply::json(status, json!({"code": code, "detail": recovery}));
            let mut harness = Harness::new(replies).await;
            harness.args.rotate = true;
            let error = harness.run().await.0.unwrap_err();
            let expected = if step == 7 {
                format!("Saved SITECMD_CONNECTION to example-org/example-site's Actions secrets. {recovery}")
            } else {
                recovery.into()
            };
            assert_eq!(error, expected);
            assert_eq!(super::failure_exit_code(&error), 2);
            assert_eq!(harness.routes().len(), step + 1);
        }
    }
}

#[tokio::test]
async fn connect_secret_refusals_revoke_and_never_report_provisioned() {
    // Bug: a failed public-key read or a secret PUT can report success or leak the installation token.
    for step in [4, 5] {
        let mut replies = success(1);
        replies[step] = Reply::json(
            403,
            json!({"message":"ghs_FIXTURE must never be displayed"}),
        );
        replies[step + 1] = Reply {
            status: 204,
            body: Zeroizing::new(String::new()),
            retry_after: None,
        };
        let harness = Harness::new(replies).await;
        let (result, stderr) = harness.run().await;
        let error = result.unwrap_err();
        assert_eq!(error, "GitHub refused to write the connection secret. Check that the SiteCMD app may manage this repository's secrets, then run the same command again.");
        assert_eq!(super::failure_exit_code(&error), 2);
        assert!(!stderr.contains("ghs_FIXTURE"));
        let routes = harness.routes();
        assert_eq!(routes.last().unwrap(), "DELETE /installation/token");
        assert!(!routes.iter().any(|r| r.ends_with("secrets-provisioned")));
    }
}

#[tokio::test]
async fn connect_records_both_receipts_and_reports_the_actual_revoke_result() {
    for report in [true, false] {
        let mut replies = success(1);
        replies[6] = Reply::json(503, json!({}));
        replies[7] = Reply::json(
            200,
            json!({"provisioned":report,"workflow_state":"setup_pr_open"}),
        );
        let harness = Harness::new(replies).await;
        let (result, _) = harness.run().await;
        let output = result.unwrap();
        assert!(output.starts_with("Wrote SITECMD_CONNECTION"));
        let requests = harness.requests.lock().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&requests[7].body).unwrap(),
            json!({"token_revoked":false})
        );
    }
}

#[tokio::test]
async fn connect_rotate_names_the_replaced_connection_secret() {
    let mut harness = Harness::new(success(2)).await;
    harness.args.rotate = true;
    let (result, stderr) = harness.run().await;
    assert!(stderr.contains("To approve this connection between example-org/example-site and example.com, open https://app.sitecmd.com/device and enter this code:"));
    assert!(result.unwrap().ends_with(
        "Replaced example.com's connection keys. The old SITECMD_CONNECTION value no longer works."
    ));
    let requests = harness.requests.lock().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&requests[0].body).unwrap()["rotate"],
        true
    );
}

#[tokio::test]
async fn connect_maps_secrets_refusals_without_issuing_github_requests() {
    // Bug: suspended or unavailable installations can fall through to secret writes or expose raw errors.
    for (fixture, expected) in [
        ("secrets-installation-suspended", "The SiteCMD app's access to example-org/example-site is suspended on GitHub. Unsuspend it there, then run the same command again."),
        ("secrets-unavailable", "SiteCMD could not reach GitHub. Run the same command again later."),
    ] {
        let mut replies = success(1);
        replies[3] = Reply::fixture(fixture);
        let unavailable = fixture == "secrets-unavailable";
        if unavailable {
            replies.truncate(4);
            replies.extend((1..crate::constants::CONNECTED_RETRY_MAX_ATTEMPTS).map(|_| Reply::fixture(fixture)));
        }
        let harness = Harness::new(replies).await;
        assert_eq!(harness.run().await.0.unwrap_err(), expected);
        assert_eq!(harness.routes().len(), if unavailable { 7 } else { 4 });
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
async fn connect_token_repository_mismatch_and_bad_public_key_still_revoke() {
    // Bug: a mismatched repository or malformed sealing key can leak an already issued token.
    for step in [3, 4] {
        let mut replies = success(1);
        if step == 3 {
            let mut token: Value = serde_json::from_str(&replies[3].body).unwrap();
            token["repository"] = json!("other/repository");
            replies[3] = Reply::json(200, token);
        } else {
            replies[4] = Reply::json(200, json!({"key_id":"key-id", "key":"invalid"}));
        }
        replies[step + 1] = Reply {
            status: 204,
            body: Zeroizing::new(String::new()),
            retry_after: None,
        };
        let harness = Harness::new(replies).await;
        assert!(harness.run().await.0.is_err());
        assert_eq!(
            harness.routes().last().unwrap(),
            "DELETE /installation/token"
        );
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

#[tokio::test]
async fn rotation_admin_refusal_keeps_the_missing_admin_cause() {
    let mut replies = success(2);
    replies[3] = Reply::fixture("secrets-not-repository-admin");
    let mut harness = Harness::new(replies).await;
    harness.args.rotate = true;
    let error = harness.run().await.0.unwrap_err();
    assert!(error.starts_with(ROTATION_FAILED), "{error}");
    assert!(error.ends_with("Your GitHub account is not an admin of example-org/example-site now, so SiteCMD gave no token for its secrets. An admin of it can run the same command again."), "{error}");
}
