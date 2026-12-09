//! Provision a repository's connection secret after a dashboard approval.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::future::BoxFuture;
use sitecmd_protocol::sync::ProjectFingerprintKey;
use zeroize::Zeroizing;

use super::autofix::github_api::GitHubApi;
use super::connect_repo;
use super::connect_seal::seal_for_github;
use super::connected::{audit_checkout, build_candidate_snapshot, CheckoutAudit};
use crate::connected_codes::{
    printable, wait_for_approval, BaselineRequest, BaselineStatus, CodeRefusal, CodeRequest,
    PollAnswer, ProvisionedReceipt, SecretsToken,
};
use crate::connected_export::{encode_site_connection, ImportedSiteConnection, CONNECTION_SECRET};
use crate::connected_service::{retry_transient, ConnectedServiceClient, ConnectedServiceError};
use crate::core::audit::{escape_terminal_text, CoverageNotes};

const ADDRESS: &str = "The address must be the site's https address, such as https://example.com.";
const WRITE_REFUSED: &str = "GitHub refused to write the connection secret. Check that the SiteCMD app may manage this repository's secrets, then run the same command again.";
const ROTATION_FAILED: &str = "SiteCMD couldn't save the new key to GitHub. \
    GitHub still has the old value and the old key is still active, so CI keeps working. \
    Run sitecmd connect --rotate again after this attempt expires, which can take up to an hour.";
const ROTATION_UNCONFIRMED: &str = "SiteCMD couldn't confirm the new key. \
    If the report didn't go through, SiteCMD still uses the old key and GitHub has the new value. \
    In that case, CI submissions will fail until you run sitecmd connect --rotate again. \
    Wait for this attempt to expire before retrying. It expires within an hour.";
const DENIED: &str = "The request was denied in SiteCMD. Nothing was saved.";
const EXPIRED: &str =
    "The code expired before it was approved. Run the command again for a new code.";

/// Setup attaches to a dashboard-created, verified site without persisting secrets locally.
pub struct ConnectArgs {
    pub url: String,
    pub repository: Option<String>,
    pub rotate: bool,
    pub connect_origin: Option<String>,
    pub path: Option<PathBuf>,
}

/// Validate the site address and return its HTTPS origin.
pub fn normalized_origin(url: &str) -> Result<String, String> {
    let url = url::Url::parse(url).map_err(|_| ADDRESS)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return Err(ADDRESS.into());
    }
    let host = url.host_str().ok_or(ADDRESS)?;
    Ok(format!("https://{}", host.to_lowercase()))
}

// Command text controls are rejected independently of parsed URL components.
fn validated_site_origin(value: &str) -> Result<String, String> {
    if value.chars().any(char::is_control) {
        return Err(ADDRESS.into());
    }
    normalized_origin(value)
}

/// Denial and expiry are terminal answers; setup and transport failures exit 2.
pub fn failure_exit_code(error: &str) -> u8 {
    if matches!(error, DENIED | EXPIRED) {
        1
    } else {
        2
    }
}

/// Audit, obtain approval, record the baseline and provision the approved repository.
pub async fn run_connect(args: ConnectArgs) -> Result<String, String> {
    // Local input refusals precede even endpoint selection.
    validated_site_origin(&args.url)?;
    let (root, _) = connect_repo::checkout(args.path.as_deref())?;
    connect_repo::repository(&root, args.repository.as_deref())?;
    let (origin, _) = super::login::connect_origin(args.connect_origin.as_deref())?;
    // Both code doors are public; personal credentials never enter this setup flow.
    let client = ConnectedServiceClient::for_endpoint(&origin, None, cfg!(test))
        .map_err(|_| "could not prepare SiteCMD connection setup")?;
    let result = connect_with(
        &args,
        &client,
        &GitHubApi::new(),
        &mut std::io::stderr(),
        |delay| Box::pin(tokio::time::sleep(delay)),
    )
    .await;
    crate::audit_log::record(
        "cli_connect",
        serde_json::json!({}),
        if result.is_ok() { "ok" } else { "error" },
    );
    result
}

async fn connect_with(
    args: &ConnectArgs,
    client: &ConnectedServiceClient,
    github: &GitHubApi,
    stderr: &mut impl Write,
    sleep: impl Fn(Duration) -> BoxFuture<'static, ()>,
) -> Result<String, String> {
    let origin = validated_site_origin(&args.url)?;
    let host = origin.trim_start_matches("https://");
    let (root, head) = connect_repo::checkout(args.path.as_deref())?;
    let repository = connect_repo::repository(&root, args.repository.as_deref())?;
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| "could not generate connection keys")?;
    let commitment = ProjectFingerprintKey::from_bytes(*key).commitment();
    let mut connection = Zeroizing::new(ImportedSiteConnection {
        site_id: String::new(),
        fingerprint_key_version: 1,
        fingerprint_key: *key,
    });
    notice(stderr, "Auditing this checkout.")?;
    let audit = audit_checkout(&root)?;
    let mut snapshot = build_candidate_snapshot(&connection, &audit, Some(&head.parse()?))?;
    if !snapshot.coverage.complete || !snapshot.coverage.exceptions.is_empty() {
        warn_incomplete_coverage(stderr, &audit, args.rotate)?;
    }
    let request = match (
        origin.as_str().try_into(),
        repository.as_str().try_into(),
        commitment.as_str().try_into(),
    ) {
        (Ok(url), Ok(repository), Ok(commitment)) => CodeRequest::Connect {
            url,
            repository,
            commitment,
            rotate: args.rotate,
        },
        _ => return Err("could not request a SiteCMD connection code".into()),
    };
    let authorization = client
        .request_code(&request)
        .await
        .map_err(|_| "could not request a SiteCMD connection code")?;
    let heading = if args.rotate {
        format!(
            "To replace {host}'s connection keys, open {} and enter this code:",
            authorization.verification_uri
        )
    } else {
        format!(
            "To connect {repository} to {host}, open {} and enter this code:",
            authorization.verification_uri
        )
    };
    notice(
        stderr,
        &format!(
            "{heading}\n{}\nThe code works for 15 minutes. Waiting for you to approve it.",
            authorization.user_code
        ),
    )?;
    let answer = wait_for_approval(client, &authorization, |delay| {
        Box::pin(tokio::time::sleep(delay))
    })
    .await
    .map_err(|_| "could not wait for SiteCMD connection approval")?;
    let (connection_token, approved_repository) = match answer {
        PollAnswer::Connect {
            connection_token,
            site_id,
            site_url,
            key_version,
            repository: approved,
        } => {
            connection.fingerprint_key_version = u16::try_from(key_version)
                .ok()
                .filter(|v| *v > 0)
                .ok_or("SiteCMD returned an invalid connection key version")?;
            validated_site_origin(&site_url)
                .map_err(|_| "SiteCMD returned an invalid site address")?;
            if connect_repo::repository_name(&approved).is_none()
                || !approved.eq_ignore_ascii_case(&repository)
                || site_id.is_empty()
            {
                return Err("SiteCMD returned an unexpected connection approval".into());
            }
            connection.site_id = site_id;
            (connection_token, approved)
        }
        PollAnswer::AccessDenied => return Err(DENIED.into()),
        PollAnswer::ExpiredToken => return Err(EXPIRED.into()),
        _ => return Err("SiteCMD returned an unexpected connection approval".into()),
    };
    let display_repository = printable(&approved_repository, 200);
    snapshot.versions.fingerprint_key_version = connection.fingerprint_key_version;
    let body = BaselineRequest {
        schema_version: sitecmd_protocol::sync::SCHEMA_VERSION,
        site_id: connection
            .site_id
            .as_str()
            .try_into()
            .map_err(|_| "SiteCMD returned an unexpected connection approval")?,
        snapshot,
    };
    let receipt = match client.connect_baseline(&connection_token, &body).await {
        Ok(receipt) => receipt,
        Err(error) => return Err(baseline_refusal(&error, &display_repository)),
    };
    let before_save = |error: String| {
        if args.rotate {
            format!("{ROTATION_FAILED} {error}")
        } else {
            error
        }
    };
    if receipt.key_version != i64::from(connection.fingerprint_key_version) {
        return Err(before_save(
            "SiteCMD returned an unexpected baseline key version".into(),
        ));
    }
    let baseline_notice = match receipt.status {
        BaselineStatus::Bootstrapped => {
            format!("Sent this checkout's findings as {host}'s first code baseline.")
        }
        BaselineStatus::Applied => "Sent this checkout's findings under the new key.".into(),
    };
    notice(stderr, &baseline_notice).map_err(before_save)?;
    if receipt.withheld_routes > 0 {
        let left_out = if receipt.withheld_routes == 1 {
            "SiteCMD left out 1 page whose address looks like it holds a secret.".to_string()
        } else {
            format!(
                "SiteCMD left out {} pages whose addresses look like they hold secrets.",
                receipt.withheld_routes
            )
        };
        notice(stderr, &left_out).map_err(before_save)?;
    }

    let token = retry_transient(&sleep, || client.connect_secrets_token(&connection_token))
        .await
        .map_err(|error| {
            let message = secrets_refusal(&error, &display_repository);
            match error.code_refusal() {
                Some(CodeRefusal::InstallationSuspended | CodeRefusal::GithubNotConnected) => {
                    message
                }
                _ => before_save(message),
            }
        })?;
    let written = write_secret(github, &token, &approved_repository, &connection, &sleep).await;
    let revoked = github.revoke_installation_token(&token.token).await;
    written.map_err(before_save)?;
    let receipt = record_provisioned(client, &connection_token, revoked, sleep)
        .await
        .map_err(|error| {
            if args.rotate {
                let recovery = setup_recovery(&error, &display_repository)
                    .unwrap_or_else(|| ROTATION_UNCONFIRMED.into());
                format!("Saved {CONNECTION_SECRET} to {display_repository}'s Actions secrets. {recovery}")
            } else {
                setup_refusal(&error, &display_repository)
            }
        })?;
    let final_line = if args.rotate {
        format!(
            "Replaced {host}'s connection keys. The old {CONNECTION_SECRET} value no longer works."
        )
    } else {
        match receipt.workflow_state.as_str() {
            "installed" => format!("{display_repository} is connected, and SiteCMD's workflow is in place."),
            "setup_pr_closed" => "The setup pull request was closed without merging. SiteCMD cannot run fixes until its workflow is in place.".into(),
            _ => format!("{display_repository} is connected. SiteCMD's workflow runs once you merge its setup pull request."),
        }
    };
    let pending = if receipt.provisioned {
        ""
    } else {
        "\nSiteCMD will write SITECMD_CI_TOKEN automatically."
    };
    Ok(format!("Wrote {CONNECTION_SECRET} to {display_repository}'s Actions secrets.{pending}\n{final_line}"))
}

fn notice(output: &mut impl Write, line: &str) -> Result<(), String> {
    writeln!(output, "{line}")
        .and_then(|_| output.flush())
        .map_err(|_| "could not display SiteCMD connection progress".into())
}

fn warn_incomplete_coverage(
    stderr: &mut impl Write,
    audit: &CheckoutAudit,
    rotate: bool,
) -> Result<(), String> {
    notice(
        stderr,
        "Warning: Code Scan couldn't cover the whole project. Connection setup will continue.",
    )?;
    if let Some(note) = audit.coverage_notes.file_note() {
        notice(stderr, &note)?;
        for entry in &audit.refused_files {
            notice(
                stderr,
                &format!(
                    "  {}: {}",
                    escape_terminal_text(&entry.relative_path),
                    CoverageNotes::file_reason(entry.reason)
                ),
            )?;
        }
        let remaining = audit.coverage_notes.file_count - audit.refused_files.len();
        if remaining > 0 {
            notice(stderr, &format!("and {remaining} more"))?;
        }
        notice(
            stderr,
            "Run sitecmd audit --format json to list every skipped file.",
        )?;
        notice(stderr, "To scan a skipped file, address the reason listed for it, then run sitecmd audit from the checkout.")?;
        notice(
            stderr,
            "Put files that should be outside the audit in a directory listed in .gitignore.",
        )?;
    }
    if let Some(note) = &audit.coverage_notes.rule_note {
        notice(stderr, note)?;
    }
    let outcome = if rotate {
        "When the new key takes effect, issues found only in files this scan couldn't read will close as \"no longer tracked\". They'll reopen if a later connected scan finds them again."
    } else {
        "On a first connection, Connect records files Code Scan couldn't read as not scanned. Only scanned files can count as clean."
    };
    notice(stderr, outcome)
}

fn baseline_refusal(error: &ConnectedServiceError, repository: &str) -> String {
    let reason = if matches!(
        error.code_refusal(),
        Some(
            CodeRefusal::CodeNotFound
                | CodeRefusal::AuthorizationPending
                | CodeRefusal::SlowDown
                | CodeRefusal::AccessDenied
                | CodeRefusal::ExpiredToken
                | CodeRefusal::BaselineRecorded
                | CodeRefusal::BaselineRequired
                | CodeRefusal::ConnectionSpent
                | CodeRefusal::GithubNotConnected
                | CodeRefusal::StaleKeyVersion
                | CodeRefusal::KeyCommitmentMismatch
                | CodeRefusal::UnclaimedKeyVersion
                | CodeRefusal::RotationIncomplete
        )
    ) {
        printable(&error.message, 500)
    } else {
        String::new()
    };
    if reason.is_empty() {
        return format!("SiteCMD couldn't save this repository's first scan. Nothing was written to {repository}. Try the same command again.");
    }
    format!("SiteCMD couldn't save this repository's first scan: {reason} Nothing was written to {repository}. Run the same command again once that's fixed.")
}

fn secrets_refusal(error: &ConnectedServiceError, repository: &str) -> String {
    match error.code_refusal() {
        Some(CodeRefusal::NotRepositoryAdmin) => format!("Your GitHub account is not an admin of {repository} now, so SiteCMD gave no token for its secrets. An admin of it can run the same command again."),
        Some(CodeRefusal::Unavailable) => "SiteCMD could not reach GitHub. Run the same command again later.".into(),
        _ => setup_refusal(error, repository),
    }
}

fn setup_refusal(error: &ConnectedServiceError, repository: &str) -> String {
    setup_recovery(error, repository).unwrap_or_else(|| {
        format!("SiteCMD couldn't finish connecting {repository}. Run the same command again.")
    })
}

fn setup_recovery(error: &ConnectedServiceError, repository: &str) -> Option<String> {
    let detail = match error.code_refusal() {
        Some(CodeRefusal::InstallationSuspended) => return Some(format!("The SiteCMD app's access to {repository} is suspended on GitHub. Unsuspend it there, then run the same command again.")),
        Some(
            CodeRefusal::CiTokenRefused
                | CodeRefusal::SetupPullRequestRefused
                | CodeRefusal::RepositoryUnlinking
                | CodeRefusal::BaselineRequired
                | CodeRefusal::ConnectionSpent
                | CodeRefusal::GithubNotConnected
        ) => printable(&error.message, 500),
        _ => return None,
    };
    (!detail.is_empty()).then_some(detail)
}

async fn record_provisioned(
    client: &ConnectedServiceClient,
    token: &str,
    revoked: bool,
    sleep: impl Fn(Duration) -> BoxFuture<'static, ()>,
) -> Result<ProvisionedReceipt, ConnectedServiceError> {
    retry_transient(sleep, || client.connect_secrets_provisioned(token, revoked)).await
}

async fn write_secret(
    github: &GitHubApi,
    token: &SecretsToken,
    repository: &str,
    connection: &ImportedSiteConnection,
    sleep: impl Fn(Duration) -> BoxFuture<'static, ()>,
) -> Result<(), String> {
    if !token.repository.eq_ignore_ascii_case(repository) {
        return Err(WRITE_REFUSED.into());
    }
    let export = encode_site_connection(connection)?;
    let (key_id, public_key) = retry_transient(&sleep, || {
        github.repository_public_key(&token.token, repository)
    })
    .await
    .map_err(|_| WRITE_REFUSED)?;
    let sealed = seal_for_github(&public_key, export.as_slice()).map_err(|_| WRITE_REFUSED)?;
    retry_transient(sleep, || {
        github.put_repository_secret(
            &token.token,
            repository,
            CONNECTION_SECRET,
            &sealed,
            &key_id,
        )
    })
    .await
    .map_err(|_| WRITE_REFUSED.into())
}

#[cfg(test)]
#[path = "connect_test_support.rs"]
pub(super) mod test_support;
#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "connect_fix_tests.rs"]
mod fix_tests;

#[cfg(test)]
#[path = "connect_fix2_tests.rs"]
mod fix2_tests;

#[cfg(test)]
#[path = "connect_fix3_tests.rs"]
mod fix3_tests;

#[cfg(test)]
#[path = "connect_workflow_tests.rs"]
mod workflow_tests;
