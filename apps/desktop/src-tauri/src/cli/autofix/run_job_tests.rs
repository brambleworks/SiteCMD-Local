//! The fix job's unit tests, plus the ones that drive the command
//! against a loopback double of the connected service.

use super::*;
use crate::cli::autofix::repo::init_test_repo;
use crate::connected_service::test_double::{
    request_line, respond_in_sequence, ACCOUNT_INACTIVE_PROBLEM, ENTITLEMENT_SUSPENDED_PROBLEM,
};
use crate::connected_service::{
    ClaimedFinding, ClaimedJob, ACCOUNT_INACTIVE_NOTICE, ACCOUNT_INACTIVE_RESULT_NOTICE,
};
use sitecmd_protocol::sync::ProjectFingerprintKey;

const CLAIM: &str = r#"{"job_id":"job_0123456789abcdef","attempt":1,"purpose":"execute","job_token":"sitecmd_job_execute_00000000000000000000000000000000","expires_at":"2026-09-20T10:30:00.000Z","base_sha":"0123456789abcdef0123456789abcdef01234567","site_url":"https://loop.example.com","repository":"example-org/example-site","default_branch":"main","agent":"claude","findings":[{"check_id":"security.headers.x_content_type_options","identity":"/","class":"template","category":"security","fallback_class":null}]}"#;

const RESULT_RECEIPT: &str = r#"{"job_id":"job_0123456789abcdef","state":"blocked"}"#;

fn claimed(base_sha: &str, findings: Vec<ClaimedFinding>) -> ClaimedJob {
    ClaimedJob {
        agent: "claude".into(),
        attempt: 1,
        base_sha: base_sha.into(),
        committer: None,
        default_branch: "main".into(),
        expires_at: "x".into(),
        findings,
        job_id: "job_0123456789abcdef".into(),
        job_token: "sitecmd_job_execute_00000000000000000000000000000000".into(),
        opt_in_fixers: vec![],

        purpose: "execute".into(),
        repository: "example-org/example-site".into(),
        site_url: "https://loop.example.com".into(),
    }
}

fn header_finding() -> ClaimedFinding {
    ClaimedFinding {
        category: "security".into(),
        check_id: "security.headers.x_content_type_options".into(),
        class: "template".into(),
        fallback_class: None,
        identity: "/".into(),
    }
}

fn fixture_finding() -> ClaimedFinding {
    ClaimedFinding {
        check_id: "standin.rule".into(),
        ..header_finding()
    }
}

#[cfg(unix)]
#[test]
fn a_failing_build_reports_build_failed_and_publishes_nothing() {
    // A failed build can leave the publish job a patch or a finding outcome.
    // Bug I1: build failures discard the customer-owned Actions log.
    let (repo, head) = init_test_repo(&[
        ("vercel.json", "{}\n"),
        (
            "package.json",
            "{\"scripts\":{\"build\":\"node -e \\\"console.error('refused'); process.exit(1)\\\"\"}}",
        ),
    ])
    .unwrap();
    let mut log = Vec::new();
    let execution = execute_fix_job(
        &claimed(&head, vec![fixture_finding()]),
        repo.path(),
        None,
        &mut log,
    )
    .unwrap();
    assert!(!execution.publish);
    let result = execution.result.expect("a result to report");
    assert_eq!(result.outcome_code, "build_failed");
    assert_eq!(
        execution.summary,
        "Build failed at build with exit status 1; see the Actions log"
    );
    assert!(!execution.summary.contains("refused"));
    assert!(result.findings.is_empty());
    assert!(String::from_utf8_lossy(&log).contains("refused"));
    assert_eq!(
        execution.manifest.outcome_code.as_deref(),
        Some("build_failed")
    );
    assert!(execution.patch.is_empty());
}

#[test]
fn a_checkout_not_at_the_base_sha_is_stale() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let execution = execute_fix_job(
        &claimed(&"1".repeat(40), vec![header_finding()]),
        repo.path(),
        None,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(execution.result.unwrap().outcome_code, "stale_base");
    assert!(!execution.publish);
}

#[test]
fn an_agent_finding_becomes_a_brief_with_its_location() {
    // An agent finding can lose its verified location when staged for publishing.
    let (repo, head) = init_test_repo(&[
        ("package.json", "{\"name\":\"loop\"}"),
        ("app/api/signin/fixture-findings.txt", "synthetic finding\n"),
    ])
    .unwrap();
    let key = ProjectFingerprintKey::from_bytes([7_u8; 32]);
    let identity = key.location_hash("standin.rule", "app/api/signin/fixture-findings.txt");
    let finding = ClaimedFinding {
        category: "security".into(),
        check_id: "code_scan.standin.rule".into(),
        class: "agent-easy".into(),
        fallback_class: None,
        identity,
    };
    let execution = execute_fix_job(
        &claimed(&head, vec![finding]),
        repo.path(),
        Some(&key),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(execution.publish);
    assert!(execution.patch.is_empty());
    let brief = execution.manifest.brief.expect("brief");
    assert_eq!(
        brief.findings[0].locations[0].path,
        "app/api/signin/fixture-findings.txt"
    );
    assert_eq!(
        execution.manifest.findings[0].outcome.as_deref(),
        Some("issue_opened")
    );
}

#[test]
fn a_finding_without_a_fixer_is_declined_with_a_result() {
    let (repo, head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let finding = ClaimedFinding {
        category: "security".into(),
        check_id: "security.headers.hsts".into(),
        class: "template".into(),
        fallback_class: None,
        identity: "/".into(),
    };
    let execution = execute_fix_job(
        &claimed(&head, vec![finding]),
        repo.path(),
        None,
        &mut Vec::new(),
    )
    .unwrap();
    assert!(!execution.publish);
    assert_eq!(execution.result.unwrap().outcome_code, "no_template");
}

#[tokio::test]
async fn the_command_claims_then_reports_missing_secrets() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let artifact_dir = workspace.path().join("artifact");
    let outputs = workspace.path().join("outputs.txt");
    let (origin, captured) = respond_in_sequence(vec![
        (CLAIM.to_string(), "200 OK"),
        (RESULT_RECEIPT.to_string(), "200 OK"),
    ])
    .await;
    let args = RunJobArgs {
        artifact_dir: artifact_dir.clone(),
        connect_origin: origin,
        export: ExportSource::Env("SITECMD_TEST_RUN_JOB_MISSING_EXPORT".into()),
        job_id: "job_0123456789abcdef".into(),
        outputs: Some(outputs.clone()),
        passphrase_env: "SITECMD_TEST_RUN_JOB_MISSING_PASSPHRASE".into(),
        path: repo.path().to_path_buf(),
    };

    let (code, summary) = run_with_witness(&args, "witness-token", true)
        .await
        .expect("the command to report rather than fail");

    assert_eq!(code, 1);
    // The printed summary carries the fixed sentence and the local reason,
    // which names the variable and no part of a value.
    assert_eq!(
        summary,
        format!(
            "{MISSING_SECRETS_SUMMARY}\nSITECMD_TEST_RUN_JOB_MISSING_EXPORT is missing or empty"
        )
    );
    assert_eq!(
        std::fs::read_to_string(&outputs).expect("outputs"),
        "publish=false\n"
    );
    assert!(!artifact_dir.join("manifest.json").exists());

    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 2);
    let claim = requests[0].to_ascii_lowercase();
    assert!(
        claim.starts_with("post /v1/fix-jobs/job_0123456789abcdef/claim http/1.1"),
        "{claim}"
    );
    assert!(
        claim.contains("x-github-oidc-token: witness-token\r\n"),
        "{claim}"
    );
    assert!(!claim.contains("authorization:"), "{claim}");
    assert!(claim.ends_with(r#"{"purpose":"execute"}"#), "{claim}");
    let report = requests[1].to_ascii_lowercase();
    assert!(
        report.starts_with("post /v1/fix-jobs/job_0123456789abcdef/result http/1.1"),
        "{report}"
    );
    assert!(
        report.contains(
            "authorization: bearer sitecmd_job_execute_00000000000000000000000000000000\r\n"
        ),
        "{report}"
    );
    assert!(
        requests[1].contains(r#""outcome_code":"secrets_missing""#),
        "{}",
        requests[1]
    );
    assert!(requests[1].contains(r#""findings":[]"#), "{}", requests[1]);
    assert!(!requests[1].contains("summary"), "{}", requests[1]);
    // The outcome carries no diagnostic text from the repository.
    assert!(
        !requests[1].contains("SITECMD_TEST_RUN_JOB_MISSING_EXPORT"),
        "{}",
        requests[1]
    );
    assert_eq!(
        MISSING_SECRETS_SUMMARY,
        "The connection export or passphrase is missing or could not be decrypted; rotate the connection export from the SiteCMD app and update the repository secrets"
    );
}

#[tokio::test]
async fn a_job_that_already_moved_on_does_nothing_and_succeeds() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let artifact_dir = workspace.path().join("artifact");
    let outputs = workspace.path().join("outputs.txt");
    let (origin, captured) = respond_in_sequence(vec![(
        r#"{"type":"about:blank","title":"Conflict","status":409,"detail":"the job is not waiting for an execute claim","code":"job_state_conflict","request_id":"req_0123456789abcdef"}"#
            .to_string(),
        "409 Conflict",
    )])
    .await;
    let args = RunJobArgs {
        artifact_dir: artifact_dir.clone(),
        connect_origin: origin,
        export: ExportSource::Env("SITECMD_TEST_RUN_JOB_MISSING_EXPORT".into()),
        job_id: "job_0123456789abcdef".into(),
        outputs: Some(outputs.clone()),
        passphrase_env: "SITECMD_TEST_RUN_JOB_MISSING_PASSPHRASE".into(),
        path: repo.path().to_path_buf(),
    };

    let (code, summary) = run_with_witness(&args, "witness-token", true)
        .await
        .expect("a job that moved on is not a failure");

    assert_eq!(code, 0);
    assert!(summary.contains("nothing to do"), "{summary}");
    assert_eq!(
        std::fs::read_to_string(&outputs).expect("outputs"),
        "publish=false\n"
    );
    assert!(!artifact_dir.join("manifest.json").exists());
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .starts_with("post /v1/fix-jobs/job_0123456789abcdef/claim http/1.1"),
        "{}",
        requests[0]
    );
}

fn job_args(origin: String, workspace: &std::path::Path, checkout: &std::path::Path) -> RunJobArgs {
    RunJobArgs {
        artifact_dir: workspace.join("artifact"),
        connect_origin: origin,
        export: ExportSource::Env("SITECMD_TEST_RUN_JOB_MISSING_EXPORT".into()),
        job_id: "job_0123456789abcdef".into(),
        outputs: Some(workspace.join("outputs.txt")),
        passphrase_env: "SITECMD_TEST_RUN_JOB_MISSING_PASSPHRASE".into(),
        path: checkout.to_path_buf(),
    }
}

#[tokio::test]
async fn an_inactive_account_claims_nothing_publishes_nothing_and_exits_zero() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (origin, captured) = respond_in_sequence(vec![(
        ACCOUNT_INACTIVE_PROBLEM.to_string(),
        "403 Forbidden",
    )])
    .await;
    let args = job_args(origin, workspace.path(), repo.path());

    let (code, summary) = run_with_witness(&args, "witness-token", true)
        .await
        .expect("an inactive account is not a failure");

    assert_eq!(code, 0);
    assert!(summary.contains(ACCOUNT_INACTIVE_NOTICE), "{summary}");
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("outputs.txt")).expect("outputs"),
        "publish=false\n"
    );
    assert!(!workspace.path().join("artifact/manifest.json").exists());
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 1, "{requests:?}");
}

#[tokio::test]
async fn a_suspended_subscription_still_fails_the_claim() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (origin, _captured) = respond_in_sequence(vec![(
        ENTITLEMENT_SUSPENDED_PROBLEM.to_string(),
        "403 Forbidden",
    )])
    .await;
    let args = job_args(origin, workspace.path(), repo.path());

    let error = run_with_witness(&args, "witness-token", true)
        .await
        .expect_err("a suspended subscription still fails the job");

    assert_eq!(
        error,
        "claim refused: entitlement_suspended (This subscription cannot watch its sites.)"
    );
    assert!(!workspace.path().join("outputs.txt").exists());
}

#[tokio::test]
async fn a_result_refused_as_inactive_keeps_the_missing_secret_reason() {
    let (repo, _head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (origin, captured) = respond_in_sequence(vec![
        (CLAIM.to_string(), "200 OK"),
        (ACCOUNT_INACTIVE_PROBLEM.to_string(), "403 Forbidden"),
    ])
    .await;
    let args = job_args(origin, workspace.path(), repo.path());

    let (code, summary) = run_with_witness(&args, "witness-token", true)
        .await
        .expect("an inactive account is not a failure");

    assert_eq!(code, 0);
    assert!(
        summary.starts_with(&format!(
            "{MISSING_SECRETS_SUMMARY}\nSITECMD_TEST_RUN_JOB_MISSING_EXPORT is missing or empty\n{ACCOUNT_INACTIVE_RESULT_NOTICE}"
        )),
        "{summary}"
    );
    assert!(!summary.contains(ACCOUNT_INACTIVE_NOTICE), "{summary}");
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("outputs.txt")).expect("outputs"),
        "publish=false\n"
    );
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        request_line(&requests[1]),
        "POST /v1/fix-jobs/job_0123456789abcdef/result HTTP/1.1"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_result_refused_as_inactive_keeps_the_build_failure() {
    // Bug: A slow build lets the test listener close before the result request.
    let (repo, head) = init_test_repo(&[
        ("vercel.json", "{}\n"),
        (
            "package.json",
            "{\"scripts\":{\"build\":\"node -e \\\"console.error('refused'); process.exit(1)\\\"\"}}",
        ),
    ])
    .unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let passphrase = "correct horse battery staple";
    let export = crate::connected_export::encrypt_site_connection(
        "site_run_job",
        "https://loop.example.com",
        1,
        [7_u8; 32],
        passphrase,
    )
    .unwrap();
    std::env::set_var("SITECMD_TEST_RUN_JOB_BUILD_EXPORT", export);
    std::env::set_var("SITECMD_TEST_RUN_JOB_BUILD_PASSPHRASE", passphrase);
    let claim = CLAIM.replace("0123456789abcdef0123456789abcdef01234567", &head);
    let claim = claim.replace("security.headers.x_content_type_options", "standin.rule");
    let responses = vec![
        (claim, "200 OK"),
        (ACCOUNT_INACTIVE_PROBLEM.to_string(), "403 Forbidden"),
    ];
    let (outcome, requests) =
        crate::connected_service::test_double::respond_during(responses, async |origin| {
            let args = RunJobArgs {
                export: ExportSource::Env("SITECMD_TEST_RUN_JOB_BUILD_EXPORT".into()),
                passphrase_env: "SITECMD_TEST_RUN_JOB_BUILD_PASSPHRASE".into(),
                ..job_args(origin, workspace.path(), repo.path())
            };
            run_with_witness(&args, "witness-token", true).await
        })
        .await;
    let (code, summary) = outcome.expect("an inactive account is not a failure");

    assert_eq!(code, 0);
    assert!(
        summary.starts_with(&format!(
            "Build failed at build with exit status 1; see the Actions log\n{ACCOUNT_INACTIVE_RESULT_NOTICE}"
        )),
        "{summary}"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("outputs.txt")).expect("outputs"),
        "publish=false\n"
    );
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[1].contains(r#""outcome_code":"build_failed""#),
        "{}",
        requests[1]
    );
}

#[test]
fn stages_a_module_template_patch_with_its_manifest() {
    // A successful template execution can omit the patch or its publication metadata.
    let (repo, head) = init_test_repo(&[
        ("vercel.json", "{\n  \"cleanUrls\": true\n}\n"),
        ("package.json", "{\"name\":\"loop\"}"),
    ])
    .unwrap();
    let execution = execute_fix_job(
        &claimed(&head, vec![fixture_finding()]),
        repo.path(),
        None,
        &mut Vec::new(),
    )
    .unwrap();
    assert!(execution.publish);
    assert!(execution.result.is_none());
    assert!(
        execution.patch.contains("+++ b/vercel.json"),
        "{}",
        execution.patch
    );
    assert!(execution.patch.contains("\"example\":true"));
    assert_eq!(
        execution.manifest.write_set,
        vec!["vercel.json".to_string()]
    );
    assert_eq!(
        execution.manifest.findings[0].outcome.as_deref(),
        Some("applied")
    );
    assert_eq!(execution.manifest.outcome_code, None);
    assert_eq!(execution.manifest.base_sha, head);
}

#[tokio::test]
async fn s2_prepare_stages_template_without_running_repository_code() {
    let (repo, head) = init_test_repo(&[
        ("vercel.json", "{}\n"),
        ("package.json", r#"{"scripts":{"build":"touch build-ran"}}"#),
    ])
    .unwrap();
    let workspace = tempfile::tempdir().unwrap();

    let args = prepare_fixture(repo.path(), &head, workspace.path()).await;
    assert!(!repo.path().join("build-ran").exists());
    assert!(repo::staged_patch(repo.path())
        .unwrap()
        .contains("\"example\":true"));
    let outputs = std::fs::read_to_string(args.outputs.unwrap()).unwrap();
    assert!(outputs.starts_with("publish=true\nbuild_sha256="));
    let descriptor = std::fs::read_to_string(args.artifact_dir.join("build/staged.json")).unwrap();
    assert!(!descriptor.contains("sitecmd_job_execute"));
    assert!(!descriptor.contains("fixture-seal"));
    assert!(!descriptor.contains("example\""));
    let (manifest, marker) =
        super::super::artifact::read_artifact(&args.artifact_dir.join("publish")).unwrap();
    assert_eq!(manifest.base_sha, head);
    assert_eq!(marker, super::super::artifact::STAGED_TEMPLATE_PLAN);
}

#[cfg(unix)]
#[tokio::test]
async fn s2_staged_jobs_match_run_job_fixtures() {
    use super::super::{artifact, publish_job, staged_build};
    use crate::connected_service::test_double::respond_during;

    for (script, wanted_result) in [("true", "passed\n"), ("exit 1", "failed\n")] {
        let package = serde_json::json!({"scripts":{"build":script}}).to_string();
        let (prep, head) =
            init_test_repo(&[("vercel.json", "{}\n"), ("package.json", &package)]).unwrap();
        let build = clone_fixture(prep.path());
        let legacy = clone_fixture(prep.path());
        let publish = clone_fixture(prep.path());
        let workspace = tempfile::tempdir().unwrap();

        let args = prepare_fixture(prep.path(), &head, workspace.path()).await;
        let outputs = std::fs::read_to_string(args.outputs.unwrap()).unwrap();
        let digest = outputs
            .lines()
            .find_map(|line| line.strip_prefix("build_sha256="))
            .unwrap();
        let results = workspace.path().join("result");
        let build_args = staged_build::parse(
            [
                "job_0123456789abcdef",
                "--artifact-dir",
                args.artifact_dir.join("build").to_str().unwrap(),
                "--path",
                build.path().to_str().unwrap(),
                "--staged-sha256",
                digest,
                "--result-dir",
                results.to_str().unwrap(),
            ]
            .map(String::from)
            .into_iter(),
        )
        .unwrap();
        staged_build::run(&build_args, &mut Vec::new()).unwrap();
        assert_eq!(
            std::fs::read_to_string(results.join("build-result")).unwrap(),
            wanted_result
        );
        assert_eq!(
            repo::staged_patch(build.path()).unwrap(),
            repo::staged_patch(prep.path()).unwrap()
        );

        let legacy = execute_fix_job(
            &claimed(&head, vec![fixture_finding()]),
            legacy.path(),
            None,
            &mut Vec::new(),
        )
        .unwrap();
        let publish_dir = args.artifact_dir.join("publish");
        if legacy.publish {
            assert_eq!(
                artifact::read_artifact(&publish_dir).unwrap(),
                (legacy.manifest, artifact::STAGED_TEMPLATE_PLAN.into()),
            );
            assert!(staged_build::build_passed(&results));
            continue;
        }

        let publish_claim = fixture_claim(&head)
            .replace("\"purpose\":\"execute\"", "\"purpose\":\"publish\"")
            .replace("sitecmd_job_execute_", "sitecmd_job_publish_");
        let (outcome, requests) = respond_during(
            vec![(publish_claim, "200 OK"), (RESULT_RECEIPT.into(), "200 OK")],
            async |origin| {
                let args = publish_job::parse(
                    [
                        "job_0123456789abcdef",
                        "--connect-origin",
                        &origin,
                        "--artifact-dir",
                        publish_dir.to_str().unwrap(),
                        "--build-result-dir",
                        results.to_str().unwrap(),
                        "--path",
                        publish.path().to_str().unwrap(),
                    ]
                    .map(String::from)
                    .into_iter(),
                )
                .unwrap();
                publish_job::run_with_witness(&args, "witness-token", true).await
            },
        )
        .await;
        assert_eq!(outcome.unwrap().0, 1);
        let legacy_result = legacy.result.unwrap();
        assert!(requests[1].contains(&format!(
            "\"outcome_code\":\"{}\"",
            legacy_result.outcome_code
        )));
        assert!(requests[1].contains(r#""findings":[]"#));
        assert!(requests[1].contains("authorization: Bearer sitecmd_job_publish_"));
        assert!(repo::staged_patch(publish.path()).unwrap().is_empty());
    }
}

fn fixture_claim(head: &str) -> String {
    CLAIM
        .replace("0123456789abcdef0123456789abcdef01234567", head)
        .replace("security.headers.x_content_type_options", "standin.rule")
}

async fn prepare_fixture(root: &Path, head: &str, workspace: &Path) -> RunJobArgs {
    use crate::connected_service::test_double::respond_during;
    let passphrase = "fixture-seal";
    let export = crate::connected_export::encrypt_site_connection(
        "site_run_job",
        "https://loop.example.com",
        1,
        [7_u8; 32],
        passphrase,
    )
    .unwrap();
    let export_path = workspace.join("export.json");
    std::fs::write(&export_path, export).unwrap();
    std::env::set_var("SITECMD_TEST_PREPARE_PASSPHRASE", passphrase);
    let ((outcome, args), requests) =
        respond_during(vec![(fixture_claim(head), "200 OK")], async |origin| {
            let args = RunJobArgs {
                export: ExportSource::File(export_path),
                passphrase_env: "SITECMD_TEST_PREPARE_PASSPHRASE".into(),
                ..job_args(origin, workspace, root)
            };
            (
                run_with_witness_for_stage(&args, "witness-token", true, true).await,
                args,
            )
        })
        .await;
    assert_eq!(outcome.unwrap().0, 0);
    assert_eq!(requests.len(), 1);
    assert!(requests[0].ends_with(r#"{"purpose":"execute"}"#));
    args
}

fn clone_fixture(source: &Path) -> tempfile::TempDir {
    let destination = tempfile::tempdir().unwrap();
    assert!(std::process::Command::new("git")
        .arg("clone")
        .arg("--quiet")
        .arg(source)
        .arg(destination.path())
        .status()
        .unwrap()
        .success());
    destination
}

#[tokio::test]
async fn s2_prepared_template_refuses_publication_without_a_build_result() {
    use super::super::publish_job;
    use crate::connected_service::test_double::respond_during;

    let (checkout, head) = init_test_repo(&[("vercel.json", "{}\n")]).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let publish_root = clone_fixture(checkout.path());
    let prepared = prepare_fixture(checkout.path(), &head, workspace.path()).await;
    let publish_artifact = prepared.artifact_dir.join("publish");
    let publish_claim = fixture_claim(&head)
        .replace("\"purpose\":\"execute\"", "\"purpose\":\"publish\"")
        .replace("sitecmd_job_execute_", "sitecmd_job_publish_");
    let (outcome, requests) = respond_during(
        vec![(publish_claim, "200 OK"), (RESULT_RECEIPT.into(), "200 OK")],
        async |origin| {
            let args = publish_job::parse(
                [
                    "job_0123456789abcdef",
                    "--connect-origin",
                    &origin,
                    "--artifact-dir",
                    publish_artifact.to_str().unwrap(),
                    "--path",
                    publish_root.path().to_str().unwrap(),
                ]
                .map(String::from)
                .into_iter(),
            )
            .unwrap();
            publish_job::run_with_witness(&args, "witness-token", true).await
        },
    )
    .await;
    assert_eq!(outcome.unwrap().0, 1);
    assert!(requests[1].contains(r#""outcome_code":"build_failed""#));
    assert_eq!(
        std::fs::read_to_string(publish_root.path().join("vercel.json")).unwrap(),
        "{}\n"
    );
}
