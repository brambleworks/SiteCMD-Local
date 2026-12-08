//! Connected CI wire-contract tests.

use super::*;
use crate::connected_service::test_double::{
    read_request, respond_during, respond_during_with_headers,
};
use crate::connected_service::{GatePolicy, GateRequest};
use crate::constants::HTTP_CLIENT_TIMEOUT;
use crate::deployment_input::{DeploymentInput, PublishOrderingInput};
use serde_json::Value;

use sitecmd_protocol::coverage::ScanCoverageKind;
use sitecmd_protocol::sync::{
    CodeBasis, CodeBasisKind, CodeOccurrence, CodeProvenance, CodeVersions, DesktopProvenanceKind,
    WireCoverage,
};
use sitecmd_protocol::vocab::{IssueConfidence, Severity};
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SITE_ID: &str = "site_ci_door";
const LOCATION_HASH: &str = "8c1f00000000000000000000000000000000000000000000000000000000abcd";

fn snapshot() -> CodeSnapshot {
    CodeSnapshot {
        observed_at: 1_754_784_000_000,
        based_on_event_sequence: 0,
        versions: CodeVersions {
            fingerprint_schema: 1,
            fingerprint_key_version: 1,
            canonicalizer: 1,
        },
        manifest_digest: "9e4b0000".repeat(2).parse().expect("fixture identifier"),
        key_commitment: "0f".repeat(32).parse().expect("fixture identifier"),
        code_basis: CodeBasis {
            commit_sha: Some("c0ffee1".parse().expect("fixture identifier")),
            kind: CodeBasisKind::ExactCheckout,
            unvouched: Vec::new(),
        },
        coverage: WireCoverage {
            kind: ScanCoverageKind::Project,
            complete: true,
            routes: Vec::new(),
            checks: vec!["code_scan.security".parse().expect("fixture identifier")],
            exceptions: Vec::new(),
        },
        occurrences: vec![CodeOccurrence {
            check: "code_scan.security".parse().expect("fixture identifier"),
            location_hash: LOCATION_HASH.parse().expect("fixture identifier"),
            instance_count: 1,
            severity: Severity::High,
            confidence: Some(IssueConfidence::NeedsReview),
            provenance: CodeProvenance {
                commit_sha: Some("c0ffee1".parse().expect("fixture identifier")),
                kind: DesktopProvenanceKind::Unknown,
            },
        }],
    }
}

fn facts() -> DeploymentFacts {
    DeploymentFacts {
        provider_deployment_id: "run-42".parse().expect("fixture identifier"),
        commit_sha: "c0ffee1".parse().expect("fixture identifier"),
        target: None,
        previous_sha: None,
        provider_created_at: None,
        published: false,
        ordering: None,
    }
}

const CI_ACCEPTED: &str = r#"{"event_sequence":1,"status":"applied"}"#;
const GATE_PASSED: &str =
    r#"{"verdict":"pass","threshold":"high","counts":{"new":0,"failing":0,"warned":0}}"#;

fn test_client(origin: &str) -> ConnectedServiceClient {
    ConnectedServiceClient::for_test_endpoint(origin, "sitecmd_ci_do_not_log").unwrap()
}

fn skip_retry_delay(_: Duration) -> BoxFuture<'static, ()> {
    Box::pin(async {})
}

fn gate_request() -> GateRequest {
    GateRequest {
        schema_version: SCHEMA_VERSION,
        site_id: SITE_ID.parse().unwrap(),
        snapshot: snapshot(),
        policy: GatePolicy {
            severity_threshold: "high".parse().unwrap(),
            strict_detector_changes: false,
        },
    }
}

#[tokio::test]
async fn dry_run_prints_the_bytes_submit_sends() {
    let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
    let preview = body.as_str().to_owned();
    let (receipt, requests) =
        respond_during(vec![(CI_ACCEPTED.into(), "200 OK")], async |origin| {
            test_client(&origin)
                .submit_ci_evidence(SITE_ID, body, None, skip_retry_delay)
                .await
        })
        .await;
    receipt.unwrap();
    let (_, sent) = requests[0].split_once("\r\n\r\n").unwrap();
    assert_eq!(preview.as_bytes(), sent.as_bytes());
}

#[tokio::test]
async fn transient_failures_are_retried_with_the_same_idempotency_key() {
    let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
    let expected_body = body.as_str().to_owned();
    let responses = vec![
        ("{}".into(), "503 Service Unavailable"),
        ("{}".into(), "503 Service Unavailable"),
        (CI_ACCEPTED.into(), "200 OK"),
    ];
    let delays = RefCell::new(Vec::new());
    let (result, requests) = respond_during(responses, async |origin| {
        test_client(&origin)
            .submit_ci_evidence(SITE_ID, body, None, |delay| {
                delays.borrow_mut().push(delay.as_secs());
                Box::pin(async {})
            })
            .await
    })
    .await;

    assert_eq!(result.unwrap().event_sequence, Some(1));
    assert_eq!(*delays.borrow(), [2, 4]);
    assert_eq!(requests.len(), 3);
    let expected_header = format!("idempotency-key: {}", ci_idempotency_key(&expected_body));
    for request in requests {
        let (headers, sent) = request.split_once("\r\n\r\n").unwrap();
        assert!(headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&expected_header)));
        assert_eq!(sent.as_bytes(), expected_body.as_bytes());
    }
}

#[tokio::test]
async fn a_submission_retry_waits_out_request_in_progress() {
    let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
    let in_progress = r#"{"code":"request_in_progress"}"#;
    let responses = vec![
        (String::new(), "bad", &[][..]),
        (in_progress.into(), "409 Conflict", &["Retry-After: 5"][..]),
        (
            in_progress.into(),
            "409 Conflict",
            &["Retry-After: 600"][..],
        ),
        (CI_ACCEPTED.into(), "200 OK", &[][..]),
    ];
    let delays = RefCell::new(Vec::new());
    let (result, requests) = respond_during_with_headers(responses, async |origin| {
        test_client(&origin)
            .submit_ci_evidence(SITE_ID, body, None, |delay| {
                delays.borrow_mut().push(delay.as_secs());
                Box::pin(async {})
            })
            .await
    })
    .await;

    assert_eq!(result.unwrap().event_sequence, Some(1));
    assert_eq!(*delays.borrow(), [2, 5, 30]);
    assert_eq!(requests.len(), 4);
}

#[tokio::test]
async fn refusals_are_not_retried() {
    for (code, status) in [
        (401, "401 Unauthorized"),
        (403, "403 Forbidden"),
        (409, "409 Conflict"),
        (422, "422 Unprocessable Content"),
    ] {
        for transient_first in [false, true] {
            let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
            let mut responses = vec![("{}".into(), status), (CI_ACCEPTED.into(), "200 OK")];
            if transient_first {
                responses.insert(0, ("{}".into(), "503 Service Unavailable"));
            }
            let (result, requests) = respond_during(responses, async |origin| {
                test_client(&origin)
                    .submit_ci_evidence(SITE_ID, body, None, skip_retry_delay)
                    .await
            })
            .await;
            assert_eq!(result.unwrap_err().status, code);
            assert_eq!(requests.len(), 1 + usize::from(transient_first));
        }
    }
}

#[tokio::test]
async fn gate_does_not_fail_on_the_first_rate_limit() {
    let responses = vec![
        ("{}".into(), "429 Too Many Requests"),
        (GATE_PASSED.into(), "200 OK"),
    ];
    let (result, requests) = respond_during(responses, async |origin| {
        test_client(&origin)
            .gate(SITE_ID, &gate_request(), skip_retry_delay)
            .await
    })
    .await;
    assert!(!result.unwrap().failed());
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn deployment_does_not_fail_on_the_first_bad_gateway() {
    let responses = vec![
        ("{}".into(), "502 Bad Gateway"),
        (
            r#"{"created":true,"deployment":{"provider_deployment_id":"run-42","commit_sha":"c0ffee1","ordering":"creation_sequence"}}"#.into(),
            "200 OK",
        ),
    ];
    let (result, requests) = respond_during(responses, async |origin| {
        test_client(&origin)
            .record_ci_deployment(SITE_ID, &facts(), skip_retry_delay)
            .await
    })
    .await;
    assert!(result.unwrap().created);
    assert_eq!(requests.len(), 2);
}

async fn slow_response(
    body: &str,
    run: impl AsyncFnOnce(ConnectedServiceClient) -> Result<(), ConnectedServiceError>,
) -> Result<(), ConnectedServiceError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let serve = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        tokio::time::pause();
        let delay = HTTP_CLIENT_TIMEOUT.max(API_TIMEOUT_SHORT) + Duration::from_secs(1);
        tokio::time::sleep(delay).await;
        tokio::time::resume();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        drop(listener);
    };
    let (result, ()) = tokio::join!(run(test_client(&origin)), serve);
    result
}

#[tokio::test]
async fn gate_does_not_time_out_at_the_short_request_limit() {
    slow_response(GATE_PASSED, async |client| {
        client
            .gate(SITE_ID, &gate_request(), skip_retry_delay)
            .await
            .map(|_| ())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn submission_does_not_time_out_at_the_short_request_limit() {
    let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
    slow_response(CI_ACCEPTED, async |client| {
        client
            .submit_ci_evidence(SITE_ID, body, None, skip_retry_delay)
            .await
            .map(|_| ())
    })
    .await
    .unwrap();
}

#[test]
fn the_submission_is_the_ci_shape_and_carries_no_producer_sequence() {
    // CI orders by deployment and retries by idempotency key, not sequence.
    let rendered = ci_submission_body(SITE_ID, snapshot(), facts()).expect("render");
    let body: Value = serde_json::from_str(rendered.as_str()).expect("body JSON");

    let mut members: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["deployment", "schema_version", "site_id", "snapshot"]
    );
    assert_eq!(body["site_id"], SITE_ID);
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["deployment"]["provider_deployment_id"], "run-42");
    assert_eq!(body["deployment"]["commit_sha"], "c0ffee1");
    // The snapshot is the single `snapshot` member, not the desktop's
    // `snapshots.web`/`snapshots.code` envelope.
    assert!(body.get("snapshots").is_none());
    assert_eq!(body["snapshot"]["code_basis"]["kind"], "exact_checkout");
    assert_eq!(
        body["snapshot"]["occurrences"][0]["location_hash"],
        LOCATION_HASH
    );
}

#[test]
fn the_client_never_states_a_provenance_the_server_assigns() {
    let rendered = ci_submission_body(SITE_ID, snapshot(), facts()).expect("render");
    let body: Value = serde_json::from_str(rendered.as_str()).expect("body JSON");

    let occurrence = &body["snapshot"]["occurrences"][0];
    assert!(occurrence.get("provenance").is_none(), "{occurrence}");
    assert!(!rendered.as_str().contains("provenance"));

    // The snapshot-level basis is a different fact and does travel: it
    // describes the checkout, and the attested door reads it.
    assert!(body["snapshot"].get("code_basis").is_some());
}

#[test]
fn the_snapshot_carries_no_desktop_event_watermark() {
    let rendered = ci_submission_body(SITE_ID, snapshot(), facts()).expect("render");
    let body: Value = serde_json::from_str(rendered.as_str()).expect("body JSON");
    assert!(body["snapshot"].get("based_on_event_sequence").is_none());
    assert!(body["snapshot"].get("observed_at").is_some());
}

#[test]
fn a_resent_submission_replays_and_a_new_one_does_not_collide() {
    let first = ci_submission_body(SITE_ID, snapshot(), facts()).expect("render");
    let resent = ci_submission_body(SITE_ID, snapshot(), facts()).expect("render");
    assert_eq!(
        ci_idempotency_key(first.as_str()),
        ci_idempotency_key(resent.as_str())
    );

    let later = ci_submission_body(
        SITE_ID,
        CodeSnapshot {
            observed_at: 1_754_784_999_000,
            ..snapshot()
        },
        facts(),
    )
    .expect("render");
    assert_ne!(
        ci_idempotency_key(first.as_str()),
        ci_idempotency_key(later.as_str())
    );

    // Within the header bound the openapi document states (128), even though
    // the handler's own identifier check would admit four times that.
    let key = ci_idempotency_key(first.as_str());
    assert_eq!(key.len(), 64);
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn each_door_is_addressed_under_the_site_the_token_is_bound_to() {
    let client = ConnectedServiceClient::for_test_endpoint(
        "https://connect.sitecmd.com",
        "sitecmd_ci_do_not_log",
    )
    .expect("test client");

    assert_eq!(
        client
            .url(&ci_sync_path(SITE_ID))
            .expect("sync url")
            .as_str(),
        "https://connect.sitecmd.com/v1/sites/site_ci_door/sync/ci"
    );
    assert_eq!(
        client
            .url(&ci_deployments_path(SITE_ID))
            .expect("deployments url")
            .as_str(),
        "https://connect.sitecmd.com/v1/sites/site_ci_door/deployments"
    );
}

#[test]
fn github_actions_requires_the_oidc_permission_and_requests_the_connect_audience() {
    let values = HashMap::from([
        ("GITHUB_ACTIONS", "true"),
        (
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://pipelines.actions.githubusercontent.com/token?api-version=2.0&audience=wrong",
        ),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-bearer"),
    ]);
    let request = github_actions_oidc_request(
        CiSubmissionAttestation::GithubOidc,
        |name| values.get(name).map(|value| (*value).to_string()),
        "https://connect.sitecmd.com",
    )
    .expect("complete GitHub Actions environment")
    .expect("GitHub Actions requests a witness");

    assert_eq!(request.bearer.as_str(), "runner-bearer");
    assert_eq!(
        request.url.as_str(),
        "https://pipelines.actions.githubusercontent.com/token?api-version=2.0&audience=https%3A%2F%2Fconnect.sitecmd.com"
    );

    let missing_permission = HashMap::from([("GITHUB_ACTIONS", "true")]);
    let missing = github_actions_oidc_request(
        CiSubmissionAttestation::GithubOidc,
        |name| {
            missing_permission
                .get(name)
                .map(|value| (*value).to_string())
        },
        "https://connect.sitecmd.com",
    );
    let Err(error) = missing else {
        panic!("Actions without id-token: write must fail visibly");
    };
    assert!(error.contains("id-token: write"));
}

#[test]
fn a_workflow_pinned_credential_on_another_runner_mints_no_witness() {
    let elsewhere = HashMap::from([("CI", "true")]);
    let witness = github_actions_oidc_request(
        CiSubmissionAttestation::GithubOidc,
        |name| elsewhere.get(name).map(|value| (*value).to_string()),
        "https://connect.sitecmd.com",
    )
    .expect("a non-GitHub runner is not an error here");
    assert!(witness.is_none());
}

#[test]
fn generic_ci_skips_github_oidc_with_or_without_the_id_token_permission() {
    let missing_permission = HashMap::from([("GITHUB_ACTIONS", "true")]);
    let without_permission = github_actions_oidc_request(
        CiSubmissionAttestation::Unattested,
        |name| {
            missing_permission
                .get(name)
                .map(|value| (*value).to_string())
        },
        "https://connect.sitecmd.com",
    )
    .expect("generic CI does not require an OIDC permission");
    assert!(without_permission.is_none());

    let complete_environment = HashMap::from([
        ("GITHUB_ACTIONS", "true"),
        (
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://pipelines.actions.githubusercontent.com/token",
        ),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-bearer"),
    ]);
    let with_permission = github_actions_oidc_request(
        CiSubmissionAttestation::Unattested,
        |name| {
            complete_environment
                .get(name)
                .map(|value| (*value).to_string())
        },
        "https://connect.sitecmd.com",
    )
    .expect("generic CI ignores an unrelated OIDC permission");
    assert!(with_permission.is_none());
}

#[tokio::test]
async fn submission_sends_the_github_oidc_witness_in_its_own_sensitive_header() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let captured = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut bytes = vec![0_u8; 32 * 1024];
        let read = stream.read(&mut bytes).await.expect("read request");
        let request = String::from_utf8_lossy(&bytes[..read]).to_string();
        let body = r#"{"event_sequence":1,"status":"applied"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("respond");
        request
    });
    let client = ConnectedServiceClient::for_test_endpoint(
        &format!("http://{address}"),
        "sitecmd_ci_do_not_log",
    )
    .expect("test client");

    let body = ci_submission_body(SITE_ID, snapshot(), facts()).unwrap();
    client
        .submit_ci_evidence(SITE_ID, body, Some("signed.github.oidc"), skip_retry_delay)
        .await
        .expect("submission accepted");
    let request = captured.await.expect("capture task").to_ascii_lowercase();
    assert!(request.contains("x-github-oidc-token: signed.github.oidc\r\n"));
    assert!(!request.contains("customer_machine_text"));
    assert!(!request.contains("summary"));
    assert!(!request.contains("tool_output"));
}

#[test]
fn deployment_facts_omit_what_the_caller_did_not_state() {
    let body = serde_json::to_value(facts()).expect("encode");
    let mut members: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(members, ["commit_sha", "provider_deployment_id"]);

    let full = serde_json::to_value(DeploymentFacts {
        target: Some("production".parse().expect("fixture identifier")),
        previous_sha: Some("beef123".parse().expect("fixture identifier")),
        provider_created_at: Some(
            "2026-08-09T00:00:00.000Z"
                .parse()
                .expect("fixture identifier"),
        ),
        ..facts()
    })
    .expect("encode");
    assert_eq!(full["target"], "production");
    assert_eq!(full["provider_created_at"], "2026-08-09T00:00:00.000Z");
}

#[test]
fn deployment_facts_never_serialize_a_ref() {
    let facts: DeploymentFacts = serde_json::from_value(serde_json::json!({
        "provider_deployment_id": "run-42",
        "commit_sha": "c0ffee1",
        "ref": "refs/heads/support/customer@example.com"
    }))
    .unwrap();
    let body = serde_json::to_value(facts).unwrap();
    assert!(body.get("ref").is_none(), "{body}");
}

fn deployment_input() -> DeploymentInput {
    DeploymentInput {
        provider_deployment_id: "run-42".into(),
        commit_sha: "c0ffee1".into(),
        ..Default::default()
    }
}

#[test]
fn target_accepts_only_the_four_environments() {
    let parse_target = |target: &str| {
        DeploymentInput {
            target: Some(target.into()),
            ..deployment_input()
        }
        .finish()
    };
    for target in ["production", "preview", "staging", "development"] {
        assert_eq!(
            parse_target(target).unwrap().target.as_deref(),
            Some(target)
        );
    }
    for target in [
        "Production",
        "deploy-preview",
        "branch-deploy",
        "qa@example.com",
        "",
    ] {
        assert_eq!(
            parse_target(target).unwrap_err(),
            "--target must be one of production, preview, staging, or development"
        );
    }
}

#[test]
fn deployment_id_refuses_an_at_sign() {
    let parse_ids = |id: &str, predecessor: &str| {
        DeploymentInput {
            provider_deployment_id: id.into(),
            published: true,
            ordering: Some(PublishOrderingInput {
                authority_id: format!("github:123:{}", "a".repeat(64)),
                epoch: 1,
                predecessor_deployment_id: Some(predecessor.into()),
                ..Default::default()
            }),
            ..deployment_input()
        }
        .finish()
    };
    let facts = parse_ids("12345", "dpl_9xYz").unwrap();
    assert_eq!(facts.provider_deployment_id.as_str(), "12345");
    assert_eq!(
        facts.ordering.unwrap().predecessor_deployment_id.as_deref(),
        Some("dpl_9xYz")
    );
    let errors = [
        parse_ids("run@example.com", "dpl_9xYz").err(),
        parse_ids("12345", "run@example.com").err(),
    ];
    assert_eq!(
        errors.each_ref().map(|error| error.as_deref()),
        [
            Some("--deployment-id must be 1 to 128 ASCII characters starting with a letter, digit, or underscore, using only letters, digits, and _ . : / + -"),
            Some("--predecessor-deployment-id must be 1 to 128 ASCII characters starting with a letter, digit, or underscore, using only letters, digits, and _ . : / + -"),
        ]
    );
}

#[test]
fn ordering_authority_must_be_a_github_authority() {
    let parse_authority = |authority_id: &str| {
        DeploymentInput {
            published: true,
            ordering: Some(PublishOrderingInput {
                authority_id: authority_id.into(),
                epoch: 1,
                publish_sequence: Some(1),
                ..Default::default()
            }),
            ..deployment_input()
        }
        .finish()
    };
    let authority = format!("github:123:{}", "a".repeat(64));
    assert_eq!(
        parse_authority(&authority)
            .unwrap()
            .ordering
            .unwrap()
            .authority_id
            .as_str(),
        authority
    );
    for value in ["jane@example.com", "github:test:deploy"] {
        assert_eq!(
            parse_authority(value).unwrap_err(),
            "--ordering-authority must be the github:<repository id>:<hash> authority SiteCMD named for this site"
        );
    }
}

#[test]
fn deployment_facts_are_refused_here_with_the_flag_that_names_them() {
    // I4: invalid input was silently erased, producing the wrong flag error.
    assert!(facts().validate().is_ok());

    use crate::deployment_input::parse_flag;
    assert_eq!(
        parse_flag::<CommitSha>("--commit", "nothex!").unwrap_err(),
        "--commit must be a commit SHA of 7 to 64 lowercase hex digits"
    );
    assert_eq!(
        parse_flag::<CommitSha>("--commit", "C0FFEE1").unwrap_err(),
        "--commit must be lowercase; the service matches deployment SHAs exactly"
    );
    let error = DeploymentFacts {
        published: true,
        ..facts()
    }
    .validate()
    .expect_err("published without ordering");
    assert!(error.contains("--ordering-authority"), "{error}");

    let ordered = DeploymentFacts {
        published: true,
        ordering: Some(PublishOrdering {
            kind: "publish_sequence".parse().expect("fixture identifier"),
            authority_id:
                "github:123:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .expect("fixture identifier"),
            epoch: 2,
            publish_sequence: Some(17),
            predecessor_deployment_id: None,
        }),
        ..facts()
    };
    ordered.validate().expect("ordered publication");
    let value = serde_json::to_value(ordered).expect("wire JSON");
    assert_eq!(value["published"], true);
    assert_eq!(value["ordering"]["kind"], "publish_sequence");
    assert_eq!(value["ordering"]["publish_sequence"], 17);
}

#[test]
fn both_doors_report_creation_though_they_place_it_differently() {
    let deployment: DeploymentReceipt = serde_json::from_str(
        r#"{"created": true, "deployment": {"provider": "ci",
            "provider_deployment_id": "run-42", "commit_sha": "c0ffee1",
            "previous_sha": null, "target": null,
            "ordering": "unknown", "provider_created_at": null,
            "received_at": "2026-08-10T00:00:00.000Z"}}"#,
    )
    .expect("deployments answer");
    assert!(deployment.created);
    assert_eq!(deployment.deployment.ordering, "unknown");
    assert_eq!(deployment.deployment.created, None);

    let submission: CiSubmissionReceipt = serde_json::from_str(
        r#"{"status": "applied", "event_sequence": 14,
            "deployment": {"provider": "ci", "provider_deployment_id": "run-42",
            "commit_sha": "c0ffee1", "ordering": "creation_sequence",
            "received_at": "2026-08-10T00:00:00.000Z", "created": false}}"#,
    )
    .expect("submission answer");
    assert_eq!(submission.status.as_deref(), Some("applied"));
    assert_eq!(submission.event_sequence, Some(14));
    assert!(!submission.created_deployment());
}

#[test]
fn a_published_record_is_read_as_the_integer_column_the_service_answers_with() {
    let receipt: CiSubmissionReceipt = serde_json::from_str(
        r#"{"status": "applied", "event_sequence": 21, "provenance": "exact",
            "state_revision": 8, "canonical_snapshot_id": "snap_7",
            "deployment": {"provider": "ci", "provider_deployment_id": "run-42",
            "commit_sha": "c0ffee1", "ref": "refs/heads/main", "previous_sha": null,
            "target": "production", "ordering": "publish_sequence",
            "provider_created_at": null, "received_at": "2026-08-10T00:00:00.000Z",
            "published": 1, "authority_kind": "publish_attestation",
            "authority_id": "github:1296269:authority", "authority_epoch": 3,
            "publish_sequence": 8, "predecessor_deployment_id": null,
            "became_current_at": "2026-08-10T00:00:00.000Z", "superseded_at": null,
            "immutable_facts_hash": "9e4b", "created": true}}"#,
    )
    .expect("a governing submission answer");

    let deployment = receipt.deployment.expect("deployment record");
    assert_eq!(deployment.published, 1);
    assert_eq!(deployment.ordering, "publish_sequence");
    assert_eq!(deployment.authority_epoch, Some(3));
    assert_eq!(deployment.publish_sequence, Some(8));
    assert_eq!(deployment.immutable_facts_hash.as_deref(), Some("9e4b"));
    // Members this build has never heard of do not refuse a receipt: the door
    // is free to say more than the client reads.
    assert_eq!(deployment.created, Some(true));
}

#[test]
fn an_answer_that_states_no_sequence_is_not_read_as_the_genesis_one() {
    let receipt: CiSubmissionReceipt = serde_json::from_str(
        r#"{"status": "noncanonical_snapshot", "canonical_snapshot_id": "snap_7"}"#,
    )
    .expect("noncanonical answer");
    assert_eq!(receipt.status.as_deref(), Some("noncanonical_snapshot"));
    assert_eq!(receipt.event_sequence, None);
    assert!(receipt.deployment.is_none());
    assert!(!receipt.created_deployment());
}

#[test]
fn m2_ci_submission_omits_ignored_snapshot_fields() {
    // M2: ignored local runtime facts could refuse otherwise valid evidence.
    let body: Value = serde_json::from_str(
        ci_submission_body(SITE_ID, snapshot(), facts())
            .expect("typed body")
            .as_str(),
    )
    .expect("JSON");
    for field in ["execution_profile", "stack_facts", "evaluation_time"] {
        assert!(body["snapshot"].get(field).is_none());
    }
    assert!(body["snapshot"]["versions"].get("engine_release").is_none());
}
