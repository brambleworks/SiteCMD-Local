//! Tests for what a pipeline reads when a write is refused, and for the
//! preview that sends nothing.

#[path = "connected_submit_snapshot_tests.rs"]
mod snapshot_tests;

use super::*;
use crate::connected_export::ImportedSiteConnection;

use crate::cli::test_support::{clean_checkout, exported_site, through, CI_TOKEN};
use crate::connected_service::deployment_ordering::CiSubmissionAttestation;
use crate::connected_service::deployment_ordering::ConnectedOrderingAuthority;
use crate::connected_service::test_double::{
    request_line, respond_during, respond_in_sequence, ACCOUNT_INACTIVE_PROBLEM,
    ENTITLEMENT_SUSPENDED_PROBLEM,
};
use crate::connected_service::{ACCOUNT_INACTIVE_NOTICE, ACCOUNT_INACTIVE_RESULT_NOTICE};
use sitecmd_protocol::sync::ProjectFingerprintKey;

const SITE_ID: &str = "site_cli_submit";

// A variable this suite never sets, so "the send stopped at the missing
// credential" is a fact about the code path rather than about the machine.
const UNSET_TOKEN_ENV: &str = "SITECMD_CI_TOKEN_FOR_TEST";
const MISSING_EXPORT: &str = "/nonexistent/connection.json";

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn error(code: &str, message: &str) -> ConnectedServiceError {
    ConnectedServiceError {
        status: 409,
        code: code.into(),
        message: message.into(),
        request_id: Some("req_9f2".parse().expect("fixture identifier")),
        details: None,
        retry_after: None,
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

const ORDERING_AUTHORITY_ID: &str =
    "github:1296269:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn deployment_head(current: Option<&str>) -> CiDeploymentHead {
    CiDeploymentHead {
        current_deployment_id: current.map(str::to_string),
        submission_attestation: CiSubmissionAttestation::GithubOidc,
        ordering_authority: Some(ConnectedOrderingAuthority {
            authority_id: ORDERING_AUTHORITY_ID.into(),
            current_deployment_id: current.map(str::to_string),
            epoch: 3,
            kind: "publish_attestation".parse().expect("fixture identifier"),
            publish_sequence: Some(7),
        }),
    }
}

fn submit_args() -> SubmitArgs {
    SubmitArgs {
        connection_export: ExportSource::File(PathBuf::from(MISSING_EXPORT)),
        token_env: UNSET_TOKEN_ENV.parse().expect("fixture identifier"),
        project_path: None,
        deployment: facts(),
        dry_run: true,
    }
}

#[test]
fn a_missing_baseline_refusal_points_to_connect_in_the_checkout() {
    let rendered = refusal(
        &error(
            "bootstrap_required",
            "This site has no baseline yet; CI evidence has nothing to inform.",
        ),
        "submission",
        "SITECMD_CI_TOKEN",
    );

    assert!(rendered.contains("bootstrap_required"), "{rendered}");
    assert!(rendered.contains("no baseline yet"), "{rendered}");
    assert!(rendered.contains("From the repository checkout, run `sitecmd connect <url>` with the site's URL to send its first code baseline."), "{rendered}");
    assert!(rendered.contains("req_9f2"), "{rendered}");
}

#[test]
fn a_refusal_carries_neither_the_token_nor_the_tenant_content_it_was_handed() {
    let leaky = ConnectedServiceError {
        status: 409,
        code: "deployment_conflict".parse().expect("fixture identifier"),
        message: "This provider deployment identity already exists with different immutable facts."
            .into(),
        request_id: Some("req_9f2".parse().expect("fixture identifier")),
        details: Some(Box::new(serde_json::json!({
            "existing": {
                "commit_sha": "deadbeefcafe",
                "ref": "refs/heads/customer-secret-branch",
                "target": "customer-production"
            }
        }))),
        retry_after: None,
    };

    let rendered = refusal(&leaky, "submission", "SITECMD_CI_TOKEN");

    assert!(!rendered.as_str().contains(CI_TOKEN), "{rendered}");
    assert!(!rendered.as_str().contains("sitecmd_ci_"), "{rendered}");
    assert!(
        !rendered.as_str().contains("customer-secret-branch"),
        "{rendered}"
    );
    assert!(
        !rendered.as_str().contains("customer-production"),
        "{rendered}"
    );
    assert!(!rendered.as_str().contains("deadbeefcafe"), "{rendered}");
    // Still actionable despite carrying none of it.
    assert!(rendered.contains("one id per deploy"), "{rendered}");
}

#[test]
fn an_unknown_refusal_still_prints_the_services_own_words() {
    let rendered = refusal(
        &error("some_future_code", "Something this build has not learned."),
        "deployment",
        "SITECMD_CI_TOKEN",
    );
    assert!(rendered.contains("some_future_code"), "{rendered}");
    assert!(rendered.contains("has not learned"), "{rendered}");
}

#[test]
fn in_progress_issued_secret_and_media_type_refusals_name_a_next_action() {
    for code in [
        "request_in_progress",
        "secret_already_issued",
        "unsupported_media_type",
    ] {
        let action = next_action(&error(code, "refused"), "SITECMD_CI_TOKEN");
        assert!(
            action
                .as_deref()
                .is_some_and(|sentence| !sentence.is_empty()),
            "{code} has no next action"
        );
    }
}

#[test]
fn an_authority_mismatch_names_the_workflow_selected_for_the_site() {
    let rendered = refusal(
        &error(
            "deployment_authority_mismatch",
            "This authority isn't selected.",
        ),
        "submission",
        "SITECMD_CI_TOKEN",
    );
    assert!(
        rendered.contains(
            "This CI token's workflow doesn't govern this site's deploy ordering. \
             Ordering follows the workflow you chose during sitecmd connect."
        ),
        "{rendered}"
    );
}

#[test]
fn fingerprint_key_refusals_point_to_sitecmd_connect() {
    // Fingerprint-key recovery needs the site URL and writes the connection secret.
    for code in [
        "stale_key_version",
        "key_commitment_mismatch",
        "unclaimed_key_version",
        "rotation_incomplete",
    ] {
        let action = next_action(&error(code, "refused"), UNSET_TOKEN_ENV);
        assert_eq!(
            action.as_deref(),
            Some(
                "The connection export in this pipeline was made under a different project fingerprint key. From the repository checkout, run `sitecmd connect <url>` with the site's URL. To replace the keys for an existing connection, run `sitecmd connect <url> --rotate` and add both replacement secrets."
            ),
            "{code}"
        );
    }
}

#[test]
fn an_in_progress_refusal_names_the_wait_its_retry_after_gave() {
    let mut in_progress = error("request_in_progress", "refused");
    in_progress.retry_after = Some(42);
    let action = next_action(&in_progress, "SITECMD_CI_TOKEN").expect("a next action");
    assert!(
        action.contains("re-run this step after 42 seconds."),
        "{action}"
    );
    assert!(!action.contains("few minutes"), "{action}");

    in_progress.retry_after = Some(1);
    let action = next_action(&in_progress, "SITECMD_CI_TOKEN").expect("a next action");
    assert!(action.contains("after 1 second."), "{action}");

    // No header: the order of a lease, which is what the service holds.
    let bare = next_action(&error("request_in_progress", "refused"), "SITECMD_CI_TOKEN")
        .expect("a next action");
    assert!(
        bare.contains("re-run this step in a few minutes."),
        "{bare}"
    );
}

#[test]
fn a_throttled_refusal_names_the_wait_its_retry_after_gave() {
    let mut throttled = error("rate_limited", "refused");
    throttled.retry_after = Some(30);
    let action = next_action(&throttled, "SITECMD_CI_TOKEN").expect("a next action");
    assert!(action.contains("Retry after 30 seconds."), "{action}");
}

#[test]
fn an_already_issued_secret_says_where_to_revoke_it_and_names_it() {
    let mut issued = error("secret_already_issued", "refused");
    issued.details = Some(Box::new(serde_json::json!({
        "code": "secret_already_issued",
        "issued": { "kind": "ci_token", "id": "cit_0123456789abcdef" }
    })));
    let action = next_action(&issued, "SITECMD_CI_TOKEN").expect("a next action");
    assert!(action.contains("SiteCMD dashboard"), "{action}");
    assert!(action.contains("cit_0123456789abcdef"), "{action}");

    let unnamed = next_action(
        &error("secret_already_issued", "refused"),
        "SITECMD_CI_TOKEN",
    )
    .expect("a next action");
    assert!(unnamed.contains("SiteCMD dashboard"), "{unnamed}");
}

#[test]
fn a_rejected_credential_names_the_flag_without_echoing_its_value() {
    let rendered = refusal(
        &error("unauthorized", "This request carried no credential."),
        "submission",
        "ACME_SITECMD_TOKEN",
    );
    assert!(rendered.contains("--token-env"), "{rendered}");
    assert!(!rendered.contains("ACME_SITECMD_TOKEN"), "{rendered}");
}

#[test]
fn an_oidc_pin_refusal_tells_the_operator_what_to_check() {
    let rendered = refusal(
        &error(
            "provenance_rejected",
            "The presented OIDC token does not establish the pinned provenance.",
        ),
        "submission",
        "SITECMD_CI_TOKEN",
    );
    assert!(
        rendered.contains("This job couldn't be verified for this workflow."),
        "{rendered}"
    );
    assert!(rendered.contains("Create CI Token"), "{rendered}");

    let mut ref_mismatch = error(
        "provenance_rejected",
        "The presented OIDC token does not establish the pinned provenance.",
    );
    ref_mismatch.details = Some(Box::new(serde_json::json!({ "reason": "ref_mismatch" })));
    let rendered = refusal(&ref_mismatch, "submission", "SITECMD_CI_TOKEN");
    assert!(rendered.contains("trusted ref"), "{rendered}");
}

#[test]
fn deployment_facts_are_checked_before_anything_is_opened() {
    // I4: malformed flags must fail before any connection file is opened.
    let error = crate::deployment_input::DeploymentInput {
        provider_deployment_id: "run-42".into(),
        commit_sha: "not-a-sha".into(),
        ..Default::default()
    }
    .finish()
    .expect_err("invalid SHA is rejected at flag entry");
    assert_eq!(
        error,
        "--commit must be a commit SHA of 7 to 64 lowercase hex digits"
    );
}

#[test]
fn a_deploy_without_a_site_says_which_flags_name_one() {
    let error = block_on(run_deploy(DeployArgs {
        site_id: None,
        connection_export: ExportSource::default(),
        token_env: UNSET_TOKEN_ENV.parse().expect("fixture identifier"),
        deployment: facts(),
    }))
    .expect_err("no site");
    assert!(error.contains("--site"), "{error}");
    assert!(error.contains("--connection-export"), "{error}");
}

#[test]
fn the_first_ci_publish_advances_the_authoritys_seeded_sequence() {
    let mut deployment = facts();

    apply_publish_ordering_from_head(&deployment_head(None), &mut deployment)
        .expect("publish ordering");

    assert!(deployment.published);
    assert_eq!(
        deployment.ordering,
        Some(PublishOrdering {
            authority_id: ORDERING_AUTHORITY_ID.parse().expect("fixture identifier"),
            epoch: 3,
            kind: "publish_sequence".parse().expect("fixture identifier"),
            predecessor_deployment_id: None,
            publish_sequence: Some(8),
        })
    );
}

#[test]
fn a_later_ci_publish_names_the_exact_current_deployment_as_predecessor() {
    let mut deployment = facts();

    apply_publish_ordering_from_head(&deployment_head(Some("run-41")), &mut deployment)
        .expect("publish ordering");

    let ordering = deployment.ordering.expect("ordering");
    assert_eq!(
        ordering.predecessor_deployment_id.as_deref(),
        Some("run-41")
    );
    assert_eq!(ordering.publish_sequence, None);
}

#[test]
fn deployment_ordering_refuses_free_text_from_the_head() {
    let mut head = deployment_head(None);
    head.ordering_authority.as_mut().unwrap().authority_id = "jane@example.com".into();
    let invalid_authority = apply_publish_ordering_from_head(&head, &mut facts());

    let head = deployment_head(Some("run@example.com"));
    let invalid_predecessor = apply_publish_ordering_from_head(&head, &mut facts());

    assert_eq!(
        [invalid_authority.is_err(), invalid_predecessor.is_err()],
        [true, true]
    );
}

#[test]
fn retrying_the_current_deployment_does_not_invent_a_second_publish_fact() {
    let mut deployment = facts();

    apply_publish_ordering_from_head(&deployment_head(Some("run-42")), &mut deployment)
        .expect("idempotent retry");

    assert!(!deployment.published);
    assert!(deployment.ordering.is_none());
}

#[test]
fn a_credential_without_the_selected_authority_records_history_without_failing() {
    let mut deployment = facts();
    let no_authority = CiDeploymentHead {
        current_deployment_id: Some("provider-run-41".parse().expect("fixture identifier")),
        submission_attestation: CiSubmissionAttestation::Unattested,
        ordering_authority: None,
    };

    apply_publish_ordering_from_head(&no_authority, &mut deployment)
        .expect("generic CI remains history-grade");

    assert!(!deployment.published);
    assert!(deployment.ordering.is_none());
}

#[test]
fn a_governing_submission_outside_github_actions_is_refused_rather_than_downgraded() {
    let mut deployment = facts();

    let error = apply_submission_publish_ordering(&deployment_head(None), false, &mut deployment)
        .expect_err("a governing submission needs the witness");

    assert!(error.contains("GitHub Actions"), "{error}");
    assert!(error.contains("id-token: write"), "{error}");
    assert!(
        error.contains("claim a deployment's publish order"),
        "{error}"
    );
}

#[test]
fn a_governing_submission_inside_github_actions_claims_its_ordering() {
    let mut deployment = facts();

    apply_submission_publish_ordering(&deployment_head(None), true, &mut deployment)
        .expect("an attested governing submission");

    assert!(deployment.published);
    assert_eq!(
        deployment.ordering.expect("ordering").publish_sequence,
        Some(8)
    );
}

#[test]
fn a_generic_credential_off_github_still_submits_unattested_evidence() {
    // Nothing to claim, so nothing to refuse. Generic CI is permanently
    // non-governing, and presence evidence from it is the lane it belongs in.
    let mut deployment = facts();
    let no_authority = CiDeploymentHead {
        current_deployment_id: Some("provider-run-41".parse().expect("fixture identifier")),
        submission_attestation: CiSubmissionAttestation::Unattested,
        ordering_authority: None,
    };

    apply_submission_publish_ordering(&no_authority, false, &mut deployment)
        .expect("generic CI remains history-grade without failing");

    assert!(!deployment.published);
    assert!(deployment.ordering.is_none());
}

#[test]
fn submitting_evidence_for_the_current_head_needs_no_witness() {
    let mut deployment = facts();

    apply_submission_publish_ordering(&deployment_head(Some("run-42")), false, &mut deployment)
        .expect("evidence for the deployment already current");

    assert!(!deployment.published);
    assert!(deployment.ordering.is_none());
}

#[test]
fn the_preview_names_the_ordering_members_a_live_governing_run_would_add() {
    let notice = publish_ordering_preview_notice(&facts()).expect("a preview without ordering");

    assert!(notice.contains("published"), "{notice}");
    assert!(notice.contains("ordering"), "{notice}");
    assert!(notice.contains("authority_id"), "{notice}");
    assert!(notice.contains("epoch"), "{notice}");
    assert!(notice.contains("publish_sequence"), "{notice}");
    assert!(notice.contains("predecessor_deployment_id"), "{notice}");
}

#[test]
fn a_preview_that_states_its_own_ordering_has_nothing_left_to_disclose() {
    let mut stated = facts();
    apply_publish_ordering_from_head(&deployment_head(None), &mut stated).expect("ordering");

    assert!(publish_ordering_preview_notice(&stated).is_none());
}

#[test]
fn a_missing_initial_publish_sequence_reports_a_service_contradiction() {
    let mut unseeded = deployment_head(None);
    unseeded
        .ordering_authority
        .as_mut()
        .expect("authority")
        .publish_sequence = None;
    let error = apply_publish_ordering_from_head(&unseeded, &mut facts())
        .expect_err("missing publish sequence");
    assert_eq!(error, "the connected service returned no publish sequence for an ordering authority with no current deployment");
}

#[test]
fn a_contradictory_deployment_id_cannot_invent_publish_order() {
    let mut contradictory = deployment_head(Some("run-41"));
    contradictory
        .ordering_authority
        .as_mut()
        .expect("authority")
        .current_deployment_id = Some("run-40".parse().expect("fixture identifier"));
    let error = apply_publish_ordering_from_head(&contradictory, &mut facts())
        .expect_err("contradictory cursor");
    assert!(error.contains("contradictory"), "{error}");
}

#[cfg(unix)]
#[test]
fn connected_checkout_accepts_a_ci_workspace_outside_home() {
    let repo = tempfile::tempdir_in("/tmp").expect("CI workspace");
    let root = repo.path().canonicalize().expect("canonical workspace");
    let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"))
        .canonicalize()
        .expect("canonical HOME");
    assert!(!root.starts_with(home), "fixture must live outside HOME");
    std::fs::write(
        root.join("package.json"),
        "{\"name\": \"outside-home-ci-fixture\", \"version\": \"1.0.0\"}\n",
    )
    .expect("project marker");

    let git =
        crate::core::git::run_git_command(&root, &["init", "-q"], crate::constants::GIT_TIMEOUT)
            .unwrap();
    assert!(git.ok(), "{}", git.stderr);
    let checkout = checkout_root(Some(&root)).expect("CI repository root outside HOME");
    assert_eq!(checkout, root);
    audit_checkout(&checkout).expect("connected audit outside HOME");
}

#[test]
fn an_audited_checkout_renders_as_the_ci_submission_the_service_reads() {
    let (_repo, root, head) = clean_checkout();
    let connection = ImportedSiteConnection {
        site_id: SITE_ID.parse().expect("fixture identifier"),
        fingerprint_key_version: 1,
        fingerprint_key: [7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN],
    };

    let audit = audit_checkout(&root).expect("audit");
    let snapshot = build_candidate_snapshot(&connection, &audit, Some(&head.parse().unwrap()))
        .expect("snapshot");
    assert_eq!(
        snapshot.code_basis.kind,
        sitecmd_protocol::sync::CodeBasisKind::ExactCheckout
    );
    assert_eq!(snapshot.code_basis.commit_sha, Some(head.parse().unwrap()));

    let deployment = DeploymentFacts {
        commit_sha: head.parse().unwrap(),
        ..facts()
    };
    let rendered =
        crate::connected_ci::ci_submission_body(SITE_ID, snapshot, deployment).expect("render");
    let body: serde_json::Value = serde_json::from_str(rendered.as_str()).expect("body JSON");
    assert_eq!(body["site_id"], SITE_ID);
    assert_eq!(body["deployment"]["commit_sha"], head.as_str());
    assert_eq!(body["snapshot"]["code_basis"]["kind"], "exact_checkout");
    assert!(body.get("submission_sequence").is_none());

    assert!(
        !rendered.as_str().contains("app.js"),
        "{}",
        rendered.as_str()
    );
    assert!(!rendered
        .as_str()
        .contains(&root.to_string_lossy().to_string()));
}

#[test]
fn a_gate_candidate_claims_no_relationship_to_a_deployment() {
    // The same checkout without a deployment to compare against: a branch is
    // not a deployment, so the basis is unknown and resolves nothing.
    let (_repo, root, _head) = clean_checkout();
    let connection = ImportedSiteConnection {
        site_id: SITE_ID.parse().expect("fixture identifier"),
        fingerprint_key_version: 1,
        fingerprint_key: [7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN],
    };

    let audit = audit_checkout(&root).expect("audit");
    let snapshot = build_candidate_snapshot(&connection, &audit, None).expect("snapshot");
    assert_eq!(
        snapshot.code_basis.kind,
        sitecmd_protocol::sync::CodeBasisKind::Unknown
    );
}

#[test]
fn standin_connected_snapshots_exclude_findings_acknowledged_by_project_policy() {
    // A finding acknowledged by local project policy can still reach Connect.
    let (_repo, root, _head) = clean_checkout();
    let route = root.join("app/api/evaluate/fixture-findings.txt");
    std::fs::create_dir_all(route.parent().expect("route parent")).expect("route directory");
    std::fs::write(
        &route,
        "Synthetic finding covered by the checked-in policy.\n",
    )
    .expect("vulnerable route fixture");
    let sitecmd_dir = root.join(".sitecmd");
    std::fs::create_dir_all(&sitecmd_dir).expect("sitecmd directory");
    std::fs::write(
        sitecmd_dir.join("config.json"),
        r#"{
  "version": 1,
  "url": "https://example.com",
  "name": "connected suppression fixture",
  "code_scan": {
    "suppressions": [
      {
        "match": {
          "path": "app/api/evaluate/fixture-findings.txt",
          "rule": "code_scan.standin.rule"
        },
        "reason": "The intentionally vulnerable file is a connected snapshot fixture."
      }
    ]
  }
}"#,
    )
    .expect("suppression config");
    let connection = ImportedSiteConnection {
        site_id: SITE_ID.parse().expect("fixture identifier"),
        fingerprint_key_version: 1,
        fingerprint_key: [7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN],
    };

    let summary = audit_checkout(&root).expect("audit");
    let snapshot = build_candidate_snapshot(&connection, &summary, None).expect("snapshot");

    assert_eq!(summary.suppressions.ignored_findings, 1);
    assert_eq!(summary.suppressions.stale_suppressions, 0);
    assert_eq!(summary.suppressions.configured_suppressions, 1);
    let suppressed_location = ProjectFingerprintKey::from_bytes([7; 32])
        .location_hash("standin.rule", "app/api/evaluate/fixture-findings.txt");
    assert!(snapshot
        .occurrences
        .iter()
        .all(|finding| finding.location_hash.as_str() != suppressed_location));
}

#[test]
fn the_preview_never_asks_for_the_credential_that_could_send() {
    let error = block_on(run_submit(SubmitArgs {
        dry_run: true,
        ..submit_args()
    }))
    .expect_err("missing export");
    assert!(
        error.contains("failed to open the connection export"),
        "{error}"
    );
    assert!(!error.contains(UNSET_TOKEN_ENV), "{error}");
}

#[test]
fn the_send_demands_the_credential_before_it_audits_anything() {
    let error = block_on(run_submit(SubmitArgs {
        dry_run: false,
        ..submit_args()
    }))
    .expect_err("missing token");
    assert!(
        error.contains("Set the variable named by --token-env"),
        "{error}"
    );
    assert!(!error.contains(UNSET_TOKEN_ENV), "{error}");
    assert!(
        !error.contains("failed to open the connection export"),
        "{error}"
    );
}

// A head that names no ordering authority, so a send claims no publish order
// and asks GitHub for no witness.
const UNATTESTED_HEAD: &str = r#"{"current_deployment_id":null,"submission_attestation":"unattested","ordering_authority":null}"#;

fn live_submit_args(
    workspace: &std::path::Path,
    variable_prefix: &str,
    project_path: Option<PathBuf>,
    commit_sha: &str,
) -> SubmitArgs {
    let (connection_export, token_env) = exported_site(workspace, SITE_ID, variable_prefix);
    SubmitArgs {
        connection_export,
        token_env,
        project_path,
        deployment: DeploymentFacts {
            commit_sha: commit_sha.parse().unwrap(),
            ..facts()
        },
        dry_run: false,
    }
}

const FULL_ACTIONS_SHA: &str = "c0ffee1234567890abcdef1234567890abcdef12";

fn deploy_args(variable_prefix: &str) -> DeployArgs {
    let token_env = format!("{variable_prefix}_TOKEN");
    std::env::set_var(&token_env, CI_TOKEN);
    DeployArgs {
        site_id: Some(SITE_ID.parse().expect("fixture identifier")),
        connection_export: ExportSource::default(),
        token_env,
        deployment: DeploymentFacts {
            commit_sha: FULL_ACTIONS_SHA.parse().unwrap(),
            ..facts()
        },
    }
}

fn github_head(predecessor: &str) -> String {
    serde_json::json!({
        "current_deployment_id": predecessor,
        "submission_attestation": "github_oidc",
        "ordering_authority": {
            "authority_id": ORDERING_AUTHORITY_ID,
            "kind": "publish_attestation",
            "epoch": 3,
            "current_deployment_id": predecessor,
            "publish_sequence": 7
        }
    })
    .to_string()
}

fn github_oidc_env(name: &str) -> Option<String> {
    match name {
        "GITHUB_ACTIONS" => Some("true".into()),
        "ACTIONS_ID_TOKEN_REQUEST_URL" => {
            Some("https://pipelines.actions.githubusercontent.com/token".into())
        }
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => Some("runner-bearer".into()),
        _ => None,
    }
}

#[tokio::test]
async fn unbound_tokens_send_a_signed_upload_without_inventing_ordering() {
    for (label, previous_head, key_version) in [
        ("FIRST_CONNECT", None, 1),
        ("AFTER_ROTATION", Some("run-41"), 2),
    ] {
        let (_checkout, root, sha) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = live_submit_args(
            workspace.path(),
            &format!("SITECMD_TEST_UNBOUND_{label}"),
            Some(root),
            &sha[..7],
        );
        let ExportSource::File(export_file) = &args.connection_export else {
            unreachable!("the test creates a file export");
        };
        let export = crate::connected_export::encode_site_connection(&ImportedSiteConnection {
            site_id: SITE_ID.into(),
            fingerprint_key_version: key_version,
            fingerprint_key: [7; 32],
        })
        .unwrap();
        std::fs::write(export_file, export.as_slice()).unwrap();
        let head = serde_json::json!({
            "current_deployment_id": previous_head,
            "submission_attestation": "github_oidc",
            "ordering_authority": null,
        })
        .to_string();
        let (result, requests) = respond_during(
            vec![
                (head.clone(), "200 OK"),
                (head, "200 OK"),
                ("{}".into(), "200 OK"),
            ],
            async |origin| {
                submit(
                    args,
                    through(&origin),
                    &mut std::io::sink(),
                    audit_checkout,
                    github_oidc_env,
                    async |_| Ok(Zeroizing::new("oidc-witness".into())),
                )
                .await
            },
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(requests.len(), 3);
        let upload = &requests[2];
        assert!(request_line(upload).contains("/sync/ci"));
        assert!(upload.contains("x-github-oidc-token: oidc-witness\r\n"));
        let payload: serde_json::Value =
            serde_json::from_str(upload.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(payload["deployment"]["commit_sha"], sha);
        assert_eq!(payload["snapshot"]["code_basis"]["commit_sha"], sha);
        assert!(payload["deployment"].get("ordering").is_none());
        assert!(payload["deployment"].get("published").is_none());
        assert_eq!(
            payload["snapshot"]["versions"]["fingerprint_key_version"],
            key_version
        );
    }
}

#[tokio::test]
async fn service_receipts_cannot_inject_workflow_commands_or_terminal_controls() {
    // Bug: Receipt fields reach the CI log raw, where `##[` starts a runner command anywhere.
    const SPOOF: &str = "x\u{1b}[2J\n::error::y ##[error]z";
    let (_checkout, root, sha) = clean_checkout();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(workspace.path(), "SITECMD_TEST_SPOOF", Some(root), &sha);
    let head = UNATTESTED_HEAD.to_string();
    let receipt = serde_json::json!({ "status": SPOOF }).to_string();
    let (submitted, _) = respond_during(
        vec![
            (head.clone(), "200 OK"),
            (head.clone(), "200 OK"),
            (receipt, "200 OK"),
        ],
        async |origin| {
            submit(
                args,
                through(&origin),
                &mut std::io::sink(),
                audit_checkout,
                |_| None,
                async |_| unreachable!("an unattested head asks for no witness"),
            )
            .await
        },
    )
    .await;

    let record = serde_json::json!({ "deployment": {
        "provider_deployment_id": SPOOF, "commit_sha": SPOOF, "ordering": SPOOF
    } })
    .to_string();
    let (origin, _captured) = respond_in_sequence(vec![(head, "200 OK"), (record, "200 OK")]).await;
    let deployed =
        run_deploy_with(deploy_args("SITECMD_TEST_SPOOF_DEPLOY"), through(&origin)).await;

    let mut issued = error("secret_already_issued", "refused");
    issued.details = Some(Box::new(serde_json::json!({ "issued": { "id": SPOOF } })));
    let action = next_action(&issued, "SITECMD_CI_TOKEN").unwrap();

    for text in [submitted.unwrap(), deployed.unwrap(), action] {
        assert!(text.contains("error]z"), "{text}");
        assert!(!text.contains("##[") && !text.contains("::"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }
}

#[tokio::test]
async fn ordered_deployment_from_github_actions_carries_the_oidc_witness() {
    let (_repo, checkout, full_sha) = clean_checkout();
    let mut args = deploy_args("SITECMD_TEST_DEPLOY_WITNESS");
    args.deployment.commit_sha = full_sha[..7].parse().unwrap();
    let (_, requests) = respond_during(
        vec![
            (github_head("run-41"), "200 OK"),
            (ENTITLEMENT_SUSPENDED_PROBLEM.into(), "403 Forbidden"),
        ],
        async |origin| {
            deploy(
                args,
                &checkout,
                through(&origin),
                github_oidc_env,
                async |_| Ok(Zeroizing::new("oidc-witness".into())),
            )
            .await
        },
    )
    .await;
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains("x-github-oidc-token: oidc-witness\r\n"));
    let payload: serde_json::Value =
        serde_json::from_str(requests[1].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(payload["commit_sha"], full_sha);
}

#[tokio::test]
async fn github_actions_deploy_with_an_unattested_token_preserves_the_short_commit() {
    let (_repo, checkout, _) = clean_checkout();
    for explicit_ordering in [false, true] {
        let mut args = deploy_args("SITECMD_TEST_UNATTESTED_DEPLOY");
        args.deployment.commit_sha = "0000000".parse().unwrap();
        if explicit_ordering {
            apply_publish_ordering_from_head(&deployment_head(None), &mut args.deployment).unwrap();
        }
        let (_, requests) = respond_during(
            vec![
                (UNATTESTED_HEAD.into(), "200 OK"),
                (ENTITLEMENT_SUSPENDED_PROBLEM.into(), "403 Forbidden"),
            ],
            async |origin| {
                deploy(
                    args,
                    &checkout,
                    through(&origin),
                    github_oidc_env,
                    async |_| panic!("an unattested deploy must not request a witness"),
                )
                .await
            },
        )
        .await;
        assert_eq!(requests.len(), 2, "unattested deploy never sent its commit");
        let record = &requests[1];
        assert!(request_line(record).starts_with("POST "));
        assert!(!record.contains("x-github-oidc-token:"));
        let payload: serde_json::Value =
            serde_json::from_str(record.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(payload["commit_sha"], "0000000");
    }
}

#[tokio::test]
async fn github_actions_upload_with_an_unattested_token_preserves_the_short_commit() {
    let (_repo, checkout, _) = clean_checkout();
    let storage = tempfile::tempdir().unwrap();
    for first_attestation in ["unattested", "github_oidc"] {
        let args = live_submit_args(
            storage.path(),
            "SITECMD_TEST_UNATTESTED_UPLOAD",
            Some(checkout.clone()),
            "0000000",
        );
        let first_head = serde_json::json!({
            "submission_attestation": first_attestation,
            "ordering_authority": null
        });
        let (result, requests) = respond_during(
            vec![
                (first_head.to_string(), "200 OK"),
                (UNATTESTED_HEAD.into(), "200 OK"),
                ("{}".into(), "200 OK"),
            ],
            async |origin| {
                submit(
                    args,
                    through(&origin),
                    &mut std::io::sink(),
                    audit_checkout,
                    github_oidc_env,
                    async |_| panic!("an unattested upload must not request a witness"),
                )
                .await
            },
        )
        .await;
        assert!(
            result.is_ok(),
            "unattested upload rejected the short commit"
        );
        assert_eq!(requests.len(), 3);
        let upload = &requests[2];
        assert!(request_line(upload).contains("/sync/ci"));
        assert!(!upload.contains("x-github-oidc-token:"));
        let payload: serde_json::Value =
            serde_json::from_str(upload.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(payload["deployment"]["commit_sha"], "0000000");
    }
}

#[tokio::test]
async fn unresolved_short_witnessed_deployment_commit_stops_before_oidc_and_post() {
    let (_repo, checkout, _) = clean_checkout();
    let mut args = deploy_args("SITECMD_TEST_DEPLOY_UNRESOLVED");
    args.deployment.commit_sha = "0000000".parse().unwrap();
    let (result, requests) =
        respond_during(vec![(github_head("run-41"), "200 OK")], async |origin| {
            let result = deploy(
                args,
                &checkout,
                through(&origin),
                github_oidc_env,
                async |_| panic!("an unresolved commit must not request a witness"),
            )
            .await;
            settle(result, |notice| notice)
        })
        .await;
    assert_eq!(
        requests.len(),
        1,
        "the CLI sent the deployment before resolving the commit"
    );
    assert!(request_line(&requests[0]).starts_with("GET "));
    assert!(result.unwrap_err().contains("full 40-character commit SHA"));
}

#[tokio::test]
async fn unresolved_short_witnessed_upload_commit_stops_before_oidc_and_post() {
    let (_repo, checkout, _) = clean_checkout();
    let storage = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        storage.path(),
        "SITECMD_TEST_UNRESOLVED_UPLOAD_SHA",
        Some(checkout),
        "0000000",
    );
    let (result, requests) = respond_during(
        vec![
            (UNATTESTED_HEAD.into(), "200 OK"),
            (github_head("run-41"), "200 OK"),
        ],
        async |origin| {
            submit(
                args,
                through(&origin),
                &mut std::io::sink(),
                audit_checkout,
                github_oidc_env,
                async |_| panic!("an unresolved commit must not request a witness"),
            )
            .await
        },
    )
    .await;
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| request_line(request).starts_with("GET ")));
    assert!(settle(result, |notice| notice)
        .unwrap_err()
        .contains("full 40-character commit SHA"));
}

#[tokio::test]
async fn ordered_deployment_with_missing_github_permissions_never_posts() {
    let (result, requests) = respond_during(
        vec![
            (github_head("run-41"), "200 OK"),
            (ENTITLEMENT_SUSPENDED_PROBLEM.into(), "403 Forbidden"),
        ],
        async |origin| {
            deploy(
                deploy_args("SITECMD_TEST_DEPLOY_NO_WITNESS"),
                Path::new("."),
                through(&origin),
                |name| (name == "GITHUB_ACTIONS").then(|| "true".into()),
                async |_| panic!("missing permission must prevent a token request"),
            )
            .await
        },
    )
    .await;
    assert_eq!(
        requests.len(),
        1,
        "an ordered deployment was sent without a witness"
    );
    assert!(settle(result, |notice| notice)
        .unwrap_err()
        .contains("id-token: write"));
}

#[tokio::test]
async fn ordered_deployment_does_not_post_after_the_oidc_provider_fails() {
    let (result, requests) =
        respond_during(vec![(github_head("run-41"), "200 OK")], async |origin| {
            let result = deploy(
                deploy_args("SITECMD_TEST_DEPLOY_OIDC_ERROR"),
                Path::new("."),
                through(&origin),
                github_oidc_env,
                async |_| Err("GitHub's OIDC provider could not be reached".into()),
            )
            .await;
            settle(result, |notice| notice)
        })
        .await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        result.unwrap_err(),
        "GitHub OIDC attestation failed: GitHub's OIDC provider could not be reached"
    );
}

#[test]
fn runtime_attestation_refusal_explains_how_to_finish_the_fix() {
    let mut error = crate::connected_service::local_error("runtime_attestation_required", "");
    error.status = 403;
    let action = next_action(&error, "SITECMD_CI_TOKEN").expect("attestation guidance");
    assert_eq!(
        action,
        "Finish this fix from the workflow you chose during sitecmd connect, with `permissions: id-token: write`."
    );
}

#[tokio::test]
async fn dry_run_prints_the_bytes_submit_sends() {
    let (_repo, root, head) = clean_checkout();
    let workspace = tempfile::tempdir().unwrap();
    let live = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_SUBMIT_PARITY",
        Some(root),
        &head,
    );
    let dry = SubmitArgs {
        dry_run: true,
        token_env: UNSET_TOKEN_ENV.into(),
        ..live.clone()
    };
    let audit = |root: &std::path::Path| {
        let mut audit = audit_checkout(root)?;
        audit.observed_at = jiff::Timestamp::from_millisecond(0).unwrap();
        Ok(audit)
    };
    let preview = submit(
        dry,
        |_| panic!("dry run must not open a connection"),
        &mut std::io::sink(),
        audit,
        |_| None,
        async |_| panic!("dry run must not ask for an OIDC token"),
    )
    .await
    .unwrap();

    let (result, requests) = respond_during(
        vec![
            (UNATTESTED_HEAD.into(), "200 OK"),
            (UNATTESTED_HEAD.into(), "200 OK"),
            ("{}".into(), "200 OK"),
        ],
        async |origin| {
            submit(
                live,
                through(&origin),
                &mut std::io::sink(),
                audit,
                |_| None,
                async |_| panic!("unattested send must not ask for an OIDC token"),
            )
            .await
        },
    )
    .await;
    result.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        request_line(&requests[2]),
        "POST /v1/sites/site_cli_submit/sync/ci HTTP/1.1"
    );
    let (_, sent) = requests[2].split_once("\r\n\r\n").unwrap();
    assert_eq!(preview.as_bytes(), sent.as_bytes());
}

#[tokio::test]
async fn live_submit_refuses_a_subfolder_before_calling_connect() {
    let (_repo, root, head) = clean_checkout();
    let subfolder = root.join("subfolder");
    std::fs::create_dir(&subfolder).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_LIVE_SUBMIT_SUBFOLDER",
        Some(subfolder),
        &head,
    );
    let (result, requests) =
        respond_during(vec![(UNATTESTED_HEAD.into(), "200 OK")], async |origin| {
            run_submit_with(args, through(&origin), &mut std::io::sink()).await
        })
        .await;
    assert_eq!(
        result.unwrap_err(),
        "Run this from the repository root. The site's baseline covers the whole repository."
    );
    assert!(
        requests.is_empty(),
        "an invalid checkout must make no Connect request"
    );
}

#[tokio::test]
async fn a_failed_audit_requests_no_oidc_token() {
    let (_repo, root, head) = clean_checkout();
    std::fs::create_dir(root.join(".sitecmd")).unwrap();
    std::fs::write(root.join(".sitecmd/config.json"), "{").unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_FAILED_AUDIT_OIDC",
        Some(root),
        &head,
    );
    let ((result, connect_requests), oidc_requests) =
        respond_during(vec![("{}".into(), "200 OK")], async |oidc_origin| {
            respond_during(vec![(github_head("run-41"), "200 OK")], async |origin| {
                submit(
                    args,
                    through(&origin),
                    &mut std::io::sink(),
                    audit_checkout,
                    github_oidc_env,
                    async |_| {
                        crate::http_client::credentialed_loopback_client()
                            .get(format!("{oidc_origin}/token"))
                            .send()
                            .await
                            .unwrap();
                        Ok(Zeroizing::new("oidc-witness".into()))
                    },
                )
                .await
            })
            .await
        })
        .await;
    assert!(
        matches!(result, Err(ConnectStop::Failed(error)) if error.contains("failed to parse") && error.contains("config.json"))
    );
    assert_eq!(connect_requests.len(), 1);
    assert_eq!(
        oidc_requests.len(),
        0,
        "audit failure must precede the token request"
    );
}

#[tokio::test]
async fn the_submission_uses_the_head_read_after_the_audit() {
    let (_repo, root, head) = clean_checkout();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_FRESH_HEAD",
        Some(root),
        &head,
    );
    let oidc_calls = std::cell::Cell::new(0);
    let (result, requests) = respond_during(
        vec![
            (github_head("run-40"), "200 OK"),
            (github_head("run-41"), "200 OK"),
            ("{}".into(), "503 Service Unavailable"),
            ("{}".into(), "200 OK"),
        ],
        async |origin| {
            submit(
                args,
                through(&origin),
                &mut std::io::sink(),
                audit_checkout,
                github_oidc_env,
                async |_| {
                    oidc_calls.set(oidc_calls.get() + 1);
                    Ok(Zeroizing::new("oidc-witness".into()))
                },
            )
            .await
        },
    )
    .await;
    result.unwrap();
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request_line(request).starts_with("POST "))
        .collect();
    let payload: serde_json::Value =
        serde_json::from_str(posts[0].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        payload["deployment"]["ordering"]["predecessor_deployment_id"],
        "run-41"
    );
    assert_eq!(requests.len(), 4);
    assert!(requests[..2]
        .iter()
        .all(|request| request_line(request).contains("/deployment-head")));
    assert_eq!(oidc_calls.get(), 1);
    assert_eq!(posts[0], posts[1]);
    assert!(posts[0].contains("x-github-oidc-token: oidc-witness\r\n"));
}

#[tokio::test]
async fn a_head_that_now_requires_oidc_fails_with_the_same_permission_error() {
    let (_repo, root, head) = clean_checkout();
    for (early, expected_reads) in [(github_head("run-40"), 1), (UNATTESTED_HEAD.into(), 2)] {
        let workspace = tempfile::tempdir().unwrap();
        let args = live_submit_args(
            workspace.path(),
            "SITECMD_TEST_OIDC_PERMISSION_CHANGE",
            Some(root.clone()),
            &head,
        );
        let (result, requests) = respond_during(
            vec![(early, "200 OK"), (github_head("run-41"), "200 OK")],
            async |origin| {
                submit(
                    args,
                    through(&origin),
                    &mut std::io::sink(),
                    audit_checkout,
                    |name| (name == "GITHUB_ACTIONS").then(|| "true".into()),
                    async |_| panic!("no OIDC permission"),
                )
                .await
            },
        )
        .await;
        assert_eq!(
            result,
            Err(ConnectStop::Failed("GitHub OIDC attestation failed: GitHub Actions cannot attest this submission. Grant the job `permissions: id-token: write`.".into())),
        );
        assert_eq!(requests.len(), expected_reads);
        assert!(requests
            .iter()
            .all(|request| request_line(request).contains("/deployment-head")));
    }
}

#[tokio::test]
async fn a_submission_for_an_inactive_account_exits_zero_with_the_notice() {
    let workspace = tempfile::tempdir().expect("workspace");
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_SUBMIT_INACTIVE",
        None,
        "c0ffee1",
    );
    let (origin, captured) = respond_in_sequence(vec![(
        ACCOUNT_INACTIVE_PROBLEM
            .parse()
            .expect("fixture identifier"),
        "403 Forbidden",
    )])
    .await;

    let output = run_submit_with(args, through(&origin), &mut std::io::sink())
        .await
        .expect("an inactive account is not a failure");

    assert!(output.contains(ACCOUNT_INACTIVE_NOTICE), "{output}");
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        request_line(&requests[0]),
        "GET /v1/sites/site_cli_submit/deployment-head HTTP/1.1"
    );
}

#[tokio::test]
async fn evidence_refused_as_inactive_says_the_result_was_not_recorded() {
    let (_repo, root, head) = clean_checkout();
    let workspace = tempfile::tempdir().expect("workspace");
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_EVIDENCE_INACTIVE",
        Some(root),
        &head,
    );
    let (origin, captured) = respond_in_sequence(vec![
        (UNATTESTED_HEAD.into(), "200 OK"),
        (UNATTESTED_HEAD.into(), "200 OK"),
        (
            ACCOUNT_INACTIVE_PROBLEM
                .parse()
                .expect("fixture identifier"),
            "403 Forbidden",
        ),
    ])
    .await;

    let output = run_submit_with(args, through(&origin), &mut std::io::sink())
        .await
        .expect("an inactive account is not a failure");

    // The refused request carried the evidence, so "nothing was sent" would
    // be untrue.
    assert!(
        output.starts_with(ACCOUNT_INACTIVE_RESULT_NOTICE),
        "{output}"
    );
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert_eq!(
        request_line(&requests[2]),
        "POST /v1/sites/site_cli_submit/sync/ci HTTP/1.1"
    );
}

#[tokio::test]
async fn a_suspended_subscription_still_fails_the_submission() {
    let workspace = tempfile::tempdir().expect("workspace");
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_SUBMIT_SUSPENDED",
        None,
        "c0ffee1",
    );
    let (origin, _captured) = respond_in_sequence(vec![(
        ENTITLEMENT_SUSPENDED_PROBLEM
            .parse()
            .expect("fixture identifier"),
        "403 Forbidden",
    )])
    .await;

    let error = run_submit_with(args, through(&origin), &mut std::io::sink())
        .await
        .expect_err("a suspended subscription still fails the step");

    assert!(error.contains("(entitlement_suspended)"), "{error}");
    assert!(error.contains("This subscription is suspended"), "{error}");
    assert!(!error.contains(ACCOUNT_INACTIVE_NOTICE), "{error}");
}

#[tokio::test]
async fn a_deployment_for_an_inactive_account_exits_zero_with_the_notice() {
    let (origin, captured) = respond_in_sequence(vec![(
        ACCOUNT_INACTIVE_PROBLEM
            .parse()
            .expect("fixture identifier"),
        "403 Forbidden",
    )])
    .await;

    let output = run_deploy_with(
        deploy_args("SITECMD_TEST_DEPLOY_INACTIVE"),
        through(&origin),
    )
    .await
    .expect("an inactive account is not a failure");

    assert!(output.contains(ACCOUNT_INACTIVE_NOTICE), "{output}");
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        request_line(&requests[0]),
        "GET /v1/sites/site_cli_submit/deployment-head HTTP/1.1"
    );
}

#[tokio::test]
async fn a_deployment_record_refused_as_inactive_says_it_was_not_recorded() {
    let (origin, captured) = respond_in_sequence(vec![
        (
            UNATTESTED_HEAD.parse().expect("fixture identifier"),
            "200 OK",
        ),
        (
            ACCOUNT_INACTIVE_PROBLEM
                .parse()
                .expect("fixture identifier"),
            "403 Forbidden",
        ),
    ])
    .await;

    let output = run_deploy_with(
        deploy_args("SITECMD_TEST_RECORD_INACTIVE"),
        through(&origin),
    )
    .await
    .expect("an inactive account is not a failure");

    assert!(
        output.starts_with(ACCOUNT_INACTIVE_RESULT_NOTICE),
        "{output}"
    );
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        request_line(&requests[1]),
        "POST /v1/sites/site_cli_submit/deployments HTTP/1.1"
    );
}

#[tokio::test]
async fn an_explicit_ordered_deployment_refused_at_the_record_says_it_was_not_recorded() {
    let mut args = deploy_args("SITECMD_TEST_PUBLISHED_INACTIVE");
    apply_publish_ordering_from_head(&deployment_head(None), &mut args.deployment)
        .expect("publish ordering");
    let (origin, captured) = respond_in_sequence(vec![
        (github_head("run-41"), "200 OK"),
        (ACCOUNT_INACTIVE_PROBLEM.into(), "403 Forbidden"),
    ])
    .await;

    let output = settle(
        deploy(
            args,
            Path::new("."),
            through(&origin),
            github_oidc_env,
            async |_| Ok(Zeroizing::new("oidc-witness".into())),
        )
        .await,
        |notice| notice,
    )
    .expect("an inactive account is not a failure");

    assert!(
        output.starts_with(ACCOUNT_INACTIVE_RESULT_NOTICE),
        "{output}"
    );
    let requests = captured.await.expect("capture");
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[1].contains("x-github-oidc-token: oidc-witness\r\n"));
    assert_eq!(
        request_line(&requests[1]),
        "POST /v1/sites/site_cli_submit/deployments HTTP/1.1"
    );
}

#[tokio::test]
async fn a_suspended_subscription_still_fails_the_deployment() {
    let (origin, _captured) = respond_in_sequence(vec![(
        ENTITLEMENT_SUSPENDED_PROBLEM
            .parse()
            .expect("fixture identifier"),
        "403 Forbidden",
    )])
    .await;

    let error = run_deploy_with(
        deploy_args("SITECMD_TEST_DEPLOY_SUSPENDED"),
        through(&origin),
    )
    .await
    .expect_err("a suspended subscription still fails the step");

    assert!(error.contains("(entitlement_suspended)"), "{error}");
    assert!(error.contains("This subscription is suspended"), "{error}");
}

fn module_observations(
    rule: &str,
    lines: &[u32],
    claimed_count: usize,
) -> Result<Vec<ObservedOccurrence>, String> {
    let (wire, audit) = module_audit(rule, lines, claimed_count);
    submission_observations(&wire, &audit, sitecmd_engine_host::load().unwrap().info())
}

fn module_audit(rule: &str, lines: &[u32], claimed_count: usize) -> (AuditReport, SuppressedAudit) {
    use crate::core::audit::{CodeIssue, CodeScanReport};
    use sitecmd_protocol::engine_abi::AuditIssue;
    use sitecmd_protocol::vocab::{IssueConfidence, Severity};

    let engine = sitecmd_engine_host::load().unwrap();
    let check_id = &engine.info().code_rule(rule).unwrap().check_id;
    let report = CodeScanReport {
        checked_at: "2025-01-01T00:00:00Z".into(),
        framework: None,
        issue_count: claimed_count,
        critical_count: 0,
        high_count: claimed_count,
        medium_count: 0,
        low_count: 0,
        issues: lines
            .iter()
            .map(|line| CodeIssue {
                id: format!("{rule}:src/app.js:{line}"),
                check_id: check_id.clone(),
                category: "security".into(),
                severity: Severity::High,
                title: "Finding title".into(),
                description: "Finding description".into(),
                relative_path: "src/app.js".into(),
                absolute_path: "/checkout/src/app.js".into(),
                line: Some(*line),
                evidence: None,
                why_now: None,
                likely_fix: None,
                confidence: IssueConfidence::Confirmed,
                confidence_reason: None,
                verify_hint: None,
            })
            .collect(),
        coverage: Vec::new(),
        skipped_scopes: Default::default(),
    };
    let wire = AuditReport {
        checked_at: report.checked_at.clone(),
        framework: None,
        issue_count: claimed_count,
        critical_count: 0,
        high_count: claimed_count,
        medium_count: 0,
        low_count: 0,
        issues: report
            .issues
            .iter()
            .cloned()
            .map(AuditIssue::try_from)
            .collect::<Result<_, _>>()
            .unwrap(),
        skipped_scopes: Default::default(),
        coverage: Vec::new(),
    };
    let directory = tempfile::tempdir().unwrap();
    let audit =
        crate::cli::audit_suppressions::apply_project_suppressions_at(directory.path(), report, 0)
            .unwrap();
    (wire, audit)
}

#[test]
fn standin_postgres_remote_finding_keeps_only_host_class() {
    use crate::core::audit::{audit_project, published_issue, AuditOptions};
    use sitecmd_protocol::engine_abi::AuditIssue;

    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("app.js"), "export {};\n").unwrap();
    std::fs::write(directory.path().join(".env.local"),
        "DATABASE_URL=postgresql://example_user:example_pass@private-db.example:5432/example_database?sslmode=require\n",
    ).unwrap();
    let mut report = audit_project(
        directory.path(),
        AuditOptions {
            inspect_local_databases: true,
        },
    )
    .unwrap();
    report.issues.retain(|issue| issue.id.ends_with(":remote"));
    let [issue] = report.issues.as_slice() else {
        panic!("expected one remote database finding")
    };
    let summary = ".env.local defines DATABASE_URL -> postgres remote host";
    assert_eq!(issue.evidence.as_deref(), Some(summary));
    let local = serde_json::to_string(issue).unwrap();
    let engine = sitecmd_engine_host::load().unwrap();
    let info = engine.info();
    let published = serde_json::to_string(&published_issue(issue, info).unwrap()).unwrap();
    assert!(!published.contains(summary));

    let (mut wire, _) = module_audit("standin.rule", &[], 1);
    wire.issues = vec![AuditIssue::try_from(issue.clone()).unwrap()];
    let audit =
        crate::cli::audit_suppressions::apply_project_suppressions_at(directory.path(), report, 0)
            .unwrap();
    let observations = submission_observations(&wire, &audit, info).unwrap();
    let [observation] = observations.as_slice() else {
        panic!("expected one hosted occurrence")
    };
    let key = ProjectFingerprintKey::from_bytes([7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN]);
    let basis = crate::connected_snapshot::ConnectedCodeBasis {
        commit_sha: None,
        kind: sitecmd_protocol::sync::CodeBasisKind::Unknown,
    };
    let occurrence = crate::connected_snapshot::code_occurrence(observation, &key, &basis).unwrap();
    let body = serde_json::to_string(&occurrence).unwrap();
    assert!(!body.contains(summary));
    for detail in [
        "private-db.example",
        "example_user",
        "example_pass",
        "example_database",
        "sslmode",
    ] {
        assert!(!local.contains(detail));
        assert!(!published.contains(detail));
        assert!(!body.contains(detail));
    }
}

#[test]
fn standin_submission_ignores_a_module_count() {
    // A covert channel from module to network
    let observations = module_observations("standin.rule", &[2, 8], 999).unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].identity.instance_count, 2);
    assert_eq!(
        observations[0].severity,
        sitecmd_protocol::vocab::Severity::High
    );
    assert_eq!(
        observations[0].confidence,
        sitecmd_protocol::vocab::IssueConfidence::Confirmed
    );
}

#[test]
fn submission_refuses_an_unknown_rule_id() {
    // A covert channel from module to network
    let engine = sitecmd_engine_host::load().unwrap();
    let (mut wire, audit) = module_audit(&engine.info().code_rules[0].id, &[1], 1);
    wire.issues[0].rule_id = "unregistered-fixture-rule".into();
    assert_eq!(
        submission_observations(&wire, &audit, engine.info()).unwrap_err(),
        "The engine reported an unknown Code Scan rule."
    );
}

#[test]
fn standin_location_hash_never_depends_on_line() {
    // A covert channel from module to network
    let key = ProjectFingerprintKey::from_bytes([7; sitecmd_protocol::sync::FINGERPRINT_KEY_LEN]);
    let basis = crate::connected_snapshot::ConnectedCodeBasis {
        commit_sha: None,
        kind: sitecmd_protocol::sync::CodeBasisKind::Unknown,
    };
    let location_hash = |line| {
        let observations = module_observations("standin.rule", &[line], 1).unwrap();
        crate::connected_snapshot::code_occurrence(&observations[0], &key, &basis)
            .unwrap()
            .location_hash
    };
    let original = location_hash(1);
    assert_eq!(original, location_hash(71));
    assert_eq!(
        original.as_str(),
        key.location_hash("standin.rule", "src/app.js")
    );
}

#[test]
fn standin_submission_uses_the_canonical_check_for_the_rule() {
    // A covert channel from module to network
    let (mut wire, audit) = module_audit("standin.rule", &[1], 1);
    wire.issues[0].check_id = "code_scan.untrusted-check".into();
    let observations =
        submission_observations(&wire, &audit, sitecmd_engine_host::load().unwrap().info())
            .unwrap();
    assert_eq!(observations[0].identity.check_id, "code_scan.standin.rule");
}

#[test]
fn standin_submission_counts_a_repeated_finding_once() {
    // A covert channel from module to network
    let observations = module_observations("standin.rule", &[2, 2, 2], 3).unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].identity.instance_count, 1);
}

#[test]
fn standin_submission_counts_distinct_same_line_findings() {
    // Merging distinct same-line findings undercounts what the service grades.
    let (mut wire, mut audit) = module_audit("standin.rule", &[1, 1, 1], 3);
    for ((wire, native), dependency) in wire
        .issues
        .iter_mut()
        .zip(&mut audit.report.issues)
        .zip(["one", "two", "three"])
    {
        native.id = format!("standin.rule:{dependency}:src/app.js:1");
        wire.id.clone_from(&native.id);
    }
    let observations =
        submission_observations(&wire, &audit, sitecmd_engine_host::load().unwrap().info())
            .unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].identity.instance_count, 3);
}

#[test]
fn submission_refuses_an_inconsistent_retained_index() {
    // A covert channel from module to network
    let engine = sitecmd_engine_host::load().unwrap();
    let mut rules = engine.info().clone();
    let original_rule = rules.code_rules[0].id.clone();
    let (mut wire, mut audit) = module_audit(&original_rule, &[1, 2], 2);
    let mut other_rule = rules.code_rules[0].clone();
    other_rule.id = "another-fixture-rule".into();
    other_rule.check_id = "code_scan.another-fixture-rule".into();
    rules.code_rules.push(other_rule);

    let assert_inconsistent = |wire: &AuditReport, audit: &SuppressedAudit| {
        assert_eq!(
            submission_observations(wire, audit, &rules).unwrap_err(),
            INCONSISTENT_CODE_RULE
        );
    };
    audit.retained_indices.swap(0, 1);
    assert_inconsistent(&wire, &audit);
    audit.retained_indices.swap(0, 1);
    wire.issues[0].rule_id = "another-fixture-rule".into();
    assert_inconsistent(&wire, &audit);
    wire.issues[0].rule_id = original_rule;
    audit.retained_indices[0] = wire.issues.len();
    assert_inconsistent(&wire, &audit);
    audit.retained_indices.pop();
    assert_inconsistent(&wire, &audit);
}

#[test]
fn ci_refusals_name_available_workflow_and_token_setup() {
    let workflow = "Use SITECMD_CI_TOKEN in the workflow you chose during sitecmd connect, running on the default branch.";
    let pipeline = "For another pipeline, open the site's Tokens settings page and choose Create CI Token. That token sends evidence without OIDC and can't govern deploy ordering.";
    let unauthorized = next_action(&error("unauthorized", "refused"), "SITECMD_CI_TOKEN");
    assert_eq!(
        unauthorized.unwrap(),
        format!("The CI token in SITECMD_CI_TOKEN is unknown or revoked. {workflow} Run `sitecmd connect <url> --rotate` to replace both repository secrets. {pipeline}")
    );

    for (reason, cause) in [
        (
            "repository_mismatch",
            "This job doesn't match the trusted repository. Run `sitecmd connect <url> --rotate` from the repository checkout to replace the connection.",
        ),
        (
            "repository_id_mismatch",
            "This job doesn't match the trusted repository. Run `sitecmd connect <url> --rotate` from the repository checkout to replace the connection.",
        ),
        (
            "workflow_mismatch",
            "This job doesn't match the trusted workflow.",
        ),
        ("ref_mismatch", "This job doesn't match the trusted ref."),
        (
            "token_pins_no_workflow",
            "This CI token has no trusted workflow.",
        ),
        (
            "unknown",
            "This job couldn't be verified for this workflow.",
        ),
    ] {
        let mut refusal = error("provenance_rejected", "refused");
        refusal.details = Some(Box::new(serde_json::json!({"reason": reason})));
        assert_eq!(
            next_action(&refusal, "SITECMD_CI_TOKEN").unwrap(),
            format!("{cause} {workflow} {pipeline}"),
            "{reason}"
        );
    }
    let mut refusal = error("provenance_rejected", "refused");
    refusal.details = Some(Box::new(serde_json::json!({"reason": "sha_mismatch"})));
    assert_eq!(
        next_action(&refusal, "SITECMD_CI_TOKEN").as_deref(),
        Some("The supplied commit doesn't match the commit GitHub signed. Pass the full SHA with `--commit \"$GITHUB_SHA\"`.")
    );
}

#[tokio::test]
async fn governing_submission_without_oidc_refuses_before_auditing() {
    let (_repo, root, head) = clean_checkout();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_NO_WITNESS",
        Some(root),
        &head,
    );
    let (result, requests) =
        respond_during(vec![(github_head("run-40"), "200 OK")], async |origin| {
            submit(
                args,
                through(&origin),
                &mut std::io::sink(),
                |_| panic!("an OIDC refusal must precede the audit"),
                |_| None,
                async |_| panic!("the runner has no OIDC witness"),
            )
            .await
        })
        .await;
    assert_eq!(
        result,
        Err(ConnectStop::Failed(GOVERNING_SUBMISSION_NEEDS_OIDC.into()))
    );
    assert_eq!(requests.len(), 1);
}
