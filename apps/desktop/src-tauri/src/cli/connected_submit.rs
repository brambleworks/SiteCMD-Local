//! Connected-service CI submission and deployment publication.

use std::io::Write;
use std::path::{Path, PathBuf};

use sitecmd_protocol::engine_abi::{AuditReport, EngineInfo};
use zeroize::Zeroizing;

use crate::connected_ci::{
    ci_submission_body, github_actions_oidc_request, DeploymentFacts, GitHubActionsOidcRequest,
    PublishOrdering,
};
use crate::connected_export::ExportSource;
use crate::connected_service::deployment_ordering::CiSubmissionAttestation;
use crate::connected_service::{CiDeploymentHead, ConnectedServiceClient, ConnectedServiceError};
use crate::connected_snapshot::{collapse_code_observations, ObservedOccurrence};
use crate::core::audit::{
    code_producer_rule_id, resolved_issue_id, INCONSISTENT_CODE_RULE, UNKNOWN_CODE_RULE,
};

use super::audit_suppressions::SuppressedAudit;

use super::connected::{
    audit_checkout, build_candidate_snapshot, checkout_root, read_ci_token, CheckoutAudit,
};
use super::{settle, ConnectStop};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitArgs {
    pub connection_export: ExportSource,
    pub token_env: String,
    pub project_path: Option<PathBuf>,
    pub deployment: DeploymentFacts,
    /// Render the exact submission and send nothing.
    pub dry_run: bool,
}

/// Deployment-only arguments avoid exposing the project fingerprint key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployArgs {
    pub site_id: Option<String>,
    pub connection_export: ExportSource,
    pub token_env: String,
    pub deployment: DeploymentFacts,
}

/// Governing writes use the witness from the workflow selected for the site.
const GOVERNING_SUBMISSION_NEEDS_OIDC: &str = "\
Run this step in the GitHub Actions workflow you chose during `sitecmd connect`, with `permissions: id-token: write`. \
SiteCMD requires GitHub OIDC for writes that claim a deployment's publish order.";

const SITE_WORKFLOW: &str =
    "Use SITECMD_CI_TOKEN in the workflow you chose during sitecmd connect, running on the default branch.";
const OTHER_PIPELINE: &str = "For another pipeline, open the site's Tokens settings page and choose Create CI Token. That token sends evidence without OIDC and can't govern deploy ordering.";

/// Audit and submit this checkout's findings for a deployment.
/// Dry runs omit credential-derived publish ordering and print only local data.
pub async fn run_submit(args: SubmitArgs) -> Result<String, String> {
    run_submit_with(
        args,
        ConnectedServiceClient::configured,
        &mut std::io::stderr(),
    )
    .await
}

/// `run_submit` through the client `connect` builds from the CI token, which
/// is what lets the wire tests point it at a local double.
async fn run_submit_with(
    args: SubmitArgs,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
    stderr: &mut impl Write,
) -> Result<String, String> {
    settle(
        submit(
            args,
            connect,
            stderr,
            audit_checkout,
            |name| std::env::var(name).ok(),
            GitHubActionsOidcRequest::send,
        )
        .await,
        |notice| notice,
    )
}

async fn submit(
    mut args: SubmitArgs,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
    stderr: &mut impl Write,
    audit: impl FnOnce(&Path) -> Result<CheckoutAudit, String>,
    get_env: impl Fn(&str) -> Option<String>,
    send_oidc: impl AsyncFnOnce(GitHubActionsOidcRequest) -> Result<Zeroizing<String>, String>,
) -> Result<String, ConnectStop> {
    args.deployment.validate()?;
    // Fail on a missing send credential before running the project audit.
    let token = if args.dry_run {
        None
    } else {
        Some(read_ci_token(&args.token_env)?)
    };
    let connection = args.connection_export.open()?;
    let root = checkout_root(args.project_path.as_deref())?;
    if !args.dry_run {
        prepare_actions_commit(&mut args.deployment, &root, &get_env)?;
    }
    let client = token
        .as_ref()
        .map(|token| connect(token.trim()))
        .transpose()?;
    let oidc_failed = |error| format!("GitHub OIDC attestation failed: {error}");
    let oidc_request = |client: &ConnectedServiceClient, head: &CiDeploymentHead| {
        github_actions_oidc_request(head.submission_attestation, &get_env, &client.origin())
            .map_err(oidc_failed)
    };
    if let Some(client) = &client {
        // Compile the engine before opening the submission's request sequence.
        sitecmd_engine_host::load().map_err(|error| error.to_string())?;
        let head = read_submission_head(client, &connection.site_id, &args.token_env).await?;
        let attested = oidc_request(client, &head)?.is_some();
        apply_submission_publish_ordering(&head, attested, &mut args.deployment.clone())?;
    }

    let audit_summary = audit(&root)?;
    if let Some(notice) = audit_summary.notice() {
        eprintln!("{notice}");
    }
    let snapshot = build_candidate_snapshot(
        &connection,
        &audit_summary,
        Some(&args.deployment.commit_sha),
    )?;
    let findings = snapshot.occurrences.len();
    let basis = snapshot.code_basis.kind;
    let request = if let Some(client) = &client {
        audit_summary.write_coverage_notice(&snapshot.coverage, stderr)?;
        let head = read_submission_head(client, &connection.site_id, &args.token_env).await?;
        let request = oidc_request(client, &head)?;
        apply_submission_publish_ordering(&head, request.is_some(), &mut args.deployment)?;
        args.deployment.validate()?;
        request
    } else {
        if let Some(notice) = publish_ordering_preview_notice(&args.deployment) {
            eprintln!("{notice}");
        }
        None
    };
    let body = ci_submission_body(&connection.site_id, snapshot, args.deployment.clone())?;
    let Some(client) = client else {
        return Ok(body.into_string());
    };
    let oidc_token = match request {
        Some(request) => Some(send_oidc(request).await.map_err(oidc_failed)?),
        None => None,
    };
    let receipt = client
        .submit_ci_evidence(
            &connection.site_id,
            body,
            oidc_token.as_ref().map(|token| token.as_str()),
            |delay| Box::pin(tokio::time::sleep(delay)),
        )
        .await
        .map_err(|error| stop(&error, "submission", &args.token_env).unrecorded(""))?;

    let deployment = if receipt.created_deployment() {
        "recorded"
    } else {
        "already known"
    };
    // Preserve only service-stated fields; invented defaults would assert
    // statuses or sequence positions the response never provided.
    let mut lines = vec![
        format!(
            "Submitted {findings} code finding(s) for deployment {} ({}).",
            args.deployment.provider_deployment_id, args.deployment.commit_sha,
        ),
        format!("  basis: {}", basis_label(basis)),
        format!("  deployment: {deployment}"),
        format!(
            "  service status: {}",
            receipt.status.as_deref().unwrap_or("not stated")
        ),
    ];
    if let Some(event_sequence) = receipt.event_sequence {
        lines.push(format!("  site event sequence: {event_sequence}"));
    }
    Ok(lines.join("\n"))
}

/// Project the current module report onto the closed connected evidence fields.
pub(super) fn submission_observations(
    report: &AuditReport,
    audit: &SuppressedAudit,
    info: &EngineInfo,
) -> Result<Vec<ObservedOccurrence>, String> {
    let issues_with_rules = report
        .issues
        .iter()
        .map(|issue| {
            let rule = info.code_rule(&issue.rule_id).ok_or(UNKNOWN_CODE_RULE)?;
            Ok((issue, rule))
        })
        .collect::<Result<Vec<_>, &str>>()?;
    let inconsistent = || INCONSISTENT_CODE_RULE.to_string();
    if audit.retained_indices.len() != audit.report.issues.len() {
        return Err(inconsistent());
    }

    let rows = audit
        .retained_indices
        .iter()
        .zip(&audit.report.issues)
        .map(|(&index, native)| {
            let (issue, metadata) = issues_with_rules.get(index).ok_or_else(inconsistent)?;
            let rule = issue.rule_id.as_str();
            if code_producer_rule_id(&native.id) != rule
                || resolved_issue_id(issue, &native.relative_path).as_deref()
                    != Ok(native.id.as_str())
            {
                return Err(inconsistent());
            }
            Ok((
                metadata.check_id.clone(),
                rule,
                native.relative_path.as_str(),
                native.line,
                native.id.as_str(),
                issue.severity,
                issue.confidence,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(collapse_code_observations(rows.into_iter()))
}

/// Explain credential-derived ordering omitted from an otherwise exact preview.
/// Explicit ordering flags make the notice unnecessary.
fn publish_ordering_preview_notice(deployment: &DeploymentFacts) -> Option<&'static str> {
    if deployment.published || deployment.ordering.is_some() {
        return None;
    }
    Some(
        "Note: these are the bytes before server-derived ordering. A preview holds no credential, \
         so it cannot read this site's deployment head. A live run by a credential that governs \
         the site's publishing workflow reads that head and adds `published: true` plus an \
         `ordering` block (`kind`, `authority_id`, `epoch`, and exactly one of `publish_sequence` \
         or `predecessor_deployment_id`). Supply the explicit ordering flags to preview those \
         members exactly.",
    )
}

/// Tell the service a deployment happened, with no scan attached.
pub async fn run_deploy(args: DeployArgs) -> Result<String, String> {
    run_deploy_with(args, ConnectedServiceClient::configured).await
}

/// `run_deploy` through the client `connect` builds from the CI token, which
/// is what lets the wire tests point it at a local double.
async fn run_deploy_with(
    args: DeployArgs,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
) -> Result<String, String> {
    settle(
        deploy(
            args,
            Path::new("."),
            connect,
            |name| std::env::var(name).ok(),
            GitHubActionsOidcRequest::send,
        )
        .await,
        |notice| notice,
    )
}

async fn deploy(
    mut args: DeployArgs,
    checkout: &Path,
    connect: impl Fn(&str) -> Result<ConnectedServiceClient, String>,
    get_env: impl Fn(&str) -> Option<String>,
    send_oidc: impl AsyncFnOnce(GitHubActionsOidcRequest) -> Result<Zeroizing<String>, String>,
) -> Result<String, ConnectStop> {
    args.deployment.validate()?;
    let site_id = match &args.site_id {
        Some(site_id) => site_id.clone(),
        None => args
            .connection_export
            .open()
            .map_err(|error| {
                format!("name the site with --site or provide a connection export through --connection-env or --connection-export: {error}")
            })?
            .site_id
            .clone(),
    };
    let token = read_ci_token(&args.token_env)?;

    prepare_actions_commit(&mut args.deployment, checkout, &get_env)?;
    let client = connect(token.trim())?;
    apply_current_publish_ordering(&client, &site_id, &mut args.deployment, &args.token_env)
        .await?;
    args.deployment.validate()?;
    let oidc_token = if args.deployment.ordering.is_some() {
        let failed = |error| format!("GitHub OIDC attestation failed: {error}");
        let request = github_actions_oidc_request(
            CiSubmissionAttestation::GithubOidc,
            get_env,
            &client.origin(),
        )
        .map_err(failed)?
        .ok_or(GOVERNING_SUBMISSION_NEEDS_OIDC)?;
        Some(send_oidc(request).await.map_err(failed)?)
    } else {
        None
    };
    let receipt = client
        .record_ci_deployment(
            &site_id,
            &args.deployment,
            oidc_token.as_deref().map(String::as_str),
            |delay| Box::pin(tokio::time::sleep(delay)),
        )
        .await
        .map_err(|error| stop(&error, "deployment", &args.token_env).unrecorded(""))?;

    let outcome = if receipt.created {
        "Recorded"
    } else {
        "Already recorded"
    };
    let currency = if receipt.current {
        "advanced the current head"
    } else {
        "retained as history"
    };
    Ok(format!(
        "{outcome} deployment {} ({}); ordering {}, {currency}.",
        receipt.deployment.provider_deployment_id,
        receipt.deployment.commit_sha,
        receipt.deployment.ordering,
    ))
}

fn prepare_actions_commit(
    deployment: &mut DeploymentFacts,
    checkout: &Path,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<(), String> {
    const UNRESOLVED: &str = "SiteCMD couldn't resolve --commit to one full 40-character commit SHA. Use the full SHA, such as `--commit \"$GITHUB_SHA\"`, or run from the checkout containing that commit.";
    if get_env("GITHUB_ACTIONS").as_deref() != Some("true") {
        return Ok(());
    }
    match deployment
        .commit_sha
        .len()
        .cmp(&crate::constants::GITHUB_COMMIT_SHA_LENGTH)
    {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Less => {
            deployment.commit_sha =
                crate::core::git::resolve_commit_prefix(checkout, &deployment.commit_sha)
                    .and_then(|sha| sha.parse().ok())
                    .ok_or(UNRESOLVED)?;
            Ok(())
        }
        std::cmp::Ordering::Greater => Err(UNRESOLVED.into()),
    }
}

async fn read_submission_head(
    client: &ConnectedServiceClient,
    site_id: &str,
    token_env: &str,
) -> Result<CiDeploymentHead, ConnectStop> {
    client
        .ci_deployment_head(site_id)
        .await
        .map_err(|error| stop(&error, "submission capability read", token_env))
}

/// Apply publish ordering and reject unattested governing submissions together.
fn apply_submission_publish_ordering(
    head: &CiDeploymentHead,
    attested: bool,
    deployment: &mut DeploymentFacts,
) -> Result<(), String> {
    apply_publish_ordering_from_head(head, deployment)?;
    if deployment.ordering.is_some() && !attested {
        return Err(GOVERNING_SUBMISSION_NEEDS_OIDC.into());
    }
    Ok(())
}

async fn apply_current_publish_ordering(
    client: &ConnectedServiceClient,
    site_id: &str,
    deployment: &mut DeploymentFacts,
    token_env: &str,
) -> Result<(), ConnectStop> {
    if deployment.published || deployment.ordering.is_some() {
        return Ok(());
    }
    let head = client
        .ci_deployment_head(site_id)
        .await
        .map_err(|error| stop(&error, "deployment ordering read", token_env))?;
    Ok(apply_publish_ordering_from_head(&head, deployment)?)
}

fn apply_publish_ordering_from_head(
    head: &CiDeploymentHead,
    deployment: &mut DeploymentFacts,
) -> Result<(), String> {
    if deployment.published || deployment.ordering.is_some() {
        return Ok(());
    }
    let Some(authority) = head.ordering_authority.as_ref() else {
        // An unbound workflow token can submit signed evidence without claiming publish order.
        return Ok(());
    };
    if authority.kind != "publish_attestation" {
        return Ok(());
    }
    if authority.current_deployment_id != head.current_deployment_id {
        return Err(
            "the connected service returned contradictory deployment-ordering cursors".into(),
        );
    }
    if head.current_deployment_id.as_deref() == Some(deployment.provider_deployment_id.as_str()) {
        // An idempotent retry needs no new ordering claim. The existing record
        // already carries the accepted promotion fact and remains current.
        return Ok(());
    }
    let epoch = u64::try_from(authority.epoch)
        .map_err(|_| "the connected service returned an invalid ordering epoch".to_string())?;
    if epoch == 0 {
        return Err("the connected service returned an invalid ordering epoch".into());
    }
    let (publish_sequence, predecessor_deployment_id) = match &head.current_deployment_id {
        Some(predecessor) => (None, Some(predecessor.clone())),
        None => {
            let watermark = authority.publish_sequence.ok_or_else(|| {
                "the connected service returned no publish sequence for an ordering authority with no current deployment"
                    .to_string()
            })?;
            let watermark = u64::try_from(watermark).map_err(|_| {
                "the connected service returned an invalid publish sequence".to_string()
            })?;
            let next = watermark.checked_add(1).ok_or_else(|| {
                "the connected service's publish sequence is exhausted".to_string()
            })?;
            (Some(next), None)
        }
    };
    deployment.published = true;
    deployment.ordering = Some(PublishOrdering {
        authority_id: authority.authority_id.as_str().try_into()?,
        epoch,
        kind: "publish_sequence".parse().expect("fixed ordering code"),
        predecessor_deployment_id: predecessor_deployment_id
            .map(TryInto::try_into)
            .transpose()?,
        publish_sequence,
    });
    Ok(())
}

fn basis_label(kind: sitecmd_protocol::sync::CodeBasisKind) -> &'static str {
    use sitecmd_protocol::sync::CodeBasisKind;
    match kind {
        // Named as the desktop's own claim rather than the CI door's attested
        // `exact`: the service assigns provenance on this door, and a clean
        // checkout at the deployed commit is still only a self-report.
        CodeBasisKind::ExactCheckout => "clean checkout of the deployed commit",
        CodeBasisKind::Compatible => "a compatible ancestor of the deployed commit",
        CodeBasisKind::Stale => "older than the deployed commit",
        CodeBasisKind::Unknown => "no known relationship to the deployed commit",
    }
}

/// A refusal as the command's stop. An inactive account is read before the
/// refusal is described, so it never reaches `next_action`.
fn stop(error: &ConnectedServiceError, door: &str, token_env: &str) -> ConnectStop {
    ConnectStop::refused(error, |error| refusal(error, door, token_env))
}

/// Format a refusal without exposing tenant-bearing `details`.
/// Adds CLI-specific recovery guidance to the service message.
fn refusal(error: &ConnectedServiceError, door: &str, token_env: &str) -> String {
    let mut lines = vec![format!(
        "The connected service refused this {door} ({}).",
        error.code
    )];
    if !error.message.is_empty() {
        lines.push(format!("  {}", error.message));
    }
    if let Some(action) = next_action(error, token_env) {
        lines.push(format!("  {action}"));
    }
    if let Some(request_id) = &error.request_id {
        // The one identifier worth carrying into a support conversation, and
        // the service's own handle rather than anything of the tenant's.
        lines.push(format!("  request: {request_id}"));
    }
    lines.join("\n")
}

fn next_action(error: &ConnectedServiceError, token_env: &str) -> Option<String> {
    // The refusals whose next step names a variable or the service's own id
    // are answered before the table of fixed sentences.
    if error.code == "unauthorized" {
        let token_label = if token_env == "SITECMD_CI_TOKEN" {
            "SITECMD_CI_TOKEN"
        } else {
            "the variable named by --token-env"
        };
        return Some(format!(
            "The CI token in {token_label} is unknown or revoked. {SITE_WORKFLOW} Run `sitecmd connect <url> --rotate` to replace both repository secrets. {OTHER_PIPELINE}"
        ));
    }
    // The two refusals that say when to come back name the wait the service's
    // Retry-After gave.
    if error.code == "request_in_progress" {
        let wait = retry_wait(error.retry_after, "in a few minutes");
        return Some(format!(
            "An earlier run of this step with the same payload is still being applied. Nothing new was applied; re-run this step {wait}."
        ));
    }
    if error.code == "rate_limited" {
        let wait = retry_wait(error.retry_after, "after the interval the service named");
        return Some(format!("This site is sending too fast. Retry {wait}."));
    }
    if error.code == "secret_already_issued" {
        let issued = error
            .details
            .as_ref()
            .and_then(|details| details.pointer("/issued/id"))
            .and_then(serde_json::Value::as_str)
            .map(|id| format!(" ({id})"))
            .unwrap_or_default();
        return Some(format!(
            "This request already created a secret{issued}, which is shown only once. Revoke it in the SiteCMD dashboard and create a new one."
        ));
    }
    let action = match error.code.as_str() {
        "entitlement_suspended" => {
            "This subscription is suspended, so the service has stopped watching its sites. Restore it and re-run this step."
        }
        "not_found" => {
            "This token is bound to one site, and it is not the site this command named. Check that the CI token and the connection came from the same site."
        }
        "bootstrap_required" => {
            "From the repository checkout, run `sitecmd connect <url>` with the site's URL to send its first code baseline."
        }
        "deployment_conflict" => {
            "A deployment identity or causal publish position already carries different facts. Keep one id per deploy and do not reuse a publish sequence or predecessor edge for two deployments."
        }
        "deployment_authority_mismatch" => {
            "This CI token's workflow doesn't govern this site's deploy ordering. \
             Ordering follows the workflow you chose during sitecmd connect."
        }
        "provenance_rejected" => {
            let cause = match error
                .details
                .as_ref()
                .and_then(|details| details.get("reason"))
                .and_then(serde_json::Value::as_str)
            {
                Some("repository_mismatch" | "repository_id_mismatch") => {
                    "This job doesn't match the trusted repository. Run `sitecmd connect <url> --rotate` from the repository checkout to replace the connection."
                }
                Some("workflow_mismatch") => "This job doesn't match the trusted workflow.",
                Some("ref_mismatch") => "This job doesn't match the trusted ref.",
                Some("sha_mismatch") => {
                    return Some("The supplied commit doesn't match the commit GitHub signed. Pass the full SHA with `--commit \"$GITHUB_SHA\"`.".into());
                }
                Some("token_pins_no_workflow") => "This CI token has no trusted workflow.",
                _ => "This job couldn't be verified for this workflow.",
            };
            return Some(format!("{cause} {SITE_WORKFLOW} {OTHER_PIPELINE}"));
        }
        "idempotency_conflict" => {
            "This submission's key was already used for a different request. Nothing was applied. Re-run the step; the key is derived from the payload, so a genuine retry cannot land here."
        }
        "unsupported_media_type" => {
            "The service could not read this request's body type. Install the current CLI release."
        }
        "concurrent_write" => "Another write landed first and nothing was applied. Re-run this step.",
        "runtime_attestation_required" => {
            "Finish this fix from the workflow you chose during sitecmd connect, with `permissions: id-token: write`."
        }
        "stale_key_version" | "key_commitment_mismatch" | "unclaimed_key_version"
        | "rotation_incomplete" => {
            "The connection export in this pipeline was made under a different project fingerprint key. From the repository checkout, run `sitecmd connect <url>` with the site's URL. To replace the keys for an existing connection, run `sitecmd connect <url> --rotate` and add both replacement secrets."
        }
        "malformed_request" => {
            "The service couldn't read this payload. Check the command's inputs before retrying."
        }
        "transport_failed" | "response_failed" | "unsafe_endpoint" => {
            "The service was not reached, so nothing was applied. Re-run this step."
        }
        _ => return None,
    };
    Some(action.to_string())
}

/// When to retry: after the whole seconds a Retry-After named, or `fallback`
/// where it named none.
fn retry_wait(seconds: Option<u64>, fallback: &str) -> String {
    match seconds {
        Some(1) => "after 1 second".into(),
        Some(seconds) => format!("after {seconds} seconds"),
        None => fallback.into(),
    }
}

#[cfg(test)]
#[path = "connected_submit_tests.rs"]
mod tests;

#[cfg(feature = "test-support")]
pub fn submission_observations_for_test(
    report: &AuditReport,
    audit: &SuppressedAudit,
    info: &EngineInfo,
) -> Result<Vec<ObservedOccurrence>, String> {
    submission_observations(report, audit, info)
}
