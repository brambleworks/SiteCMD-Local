//! Provision a repository's CI secrets after dashboard approval.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use futures_util::future::BoxFuture;
use sitecmd_protocol::sync::ProjectFingerprintKey;
use zeroize::Zeroizing;

use super::connect_repo;
use super::connected::{audit_checkout, build_candidate_snapshot, CheckoutAudit};
use super::{connect_secrets, connect_secrets::GitHubCli, connect_workflow};
use crate::connected_codes::{
    printable, wait_for_approval, BaselineRequest, CodeRefusal, CodeRequest, PollAnswer,
};
use crate::connected_export::{encode_site_connection, ImportedSiteConnection};
use crate::connected_service::{retry_transient, ConnectedServiceClient, ConnectedServiceError};
use crate::core::audit::{escape_terminal_text, CoverageNotes};

const ADDRESS: &str = "The address must be the site's https address, such as https://example.com.";
const CONNECTION_EXPIRED: &str = "This connection expired. Run sitecmd connect again.";
const DENIED: &str = "The request was denied in SiteCMD. Nothing was saved.";
const EXPIRED: &str =
    "The code expired before it was approved. Run the command again for a new code.";

/// Setup attaches to a dashboard-created, verified site without persisting secrets locally.
pub struct ConnectArgs {
    pub url: String,
    pub repository: Option<String>,
    pub branch: Option<String>,
    pub workflow: Option<String>,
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
    if matches!(error, DENIED | EXPIRED | CONNECTION_EXPIRED) {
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
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("Run sitecmd connect in a terminal to approve the connection and add the repository secrets.".into());
    }
    let (origin, _) = super::login::connect_origin(args.connect_origin.as_deref())?;
    // Both code doors are public; personal credentials never enter this setup flow.
    let client = ConnectedServiceClient::for_endpoint(&origin, None, cfg!(test))
        .map_err(|_| "could not prepare SiteCMD connection setup")?;
    let result = connect_with(
        &args,
        &client,
        GitHubCli::new(None),
        &mut std::io::stdin().lock(),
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
    gh: GitHubCli<'_>,
    input: &mut impl BufRead,
    stderr: &mut impl Write,
    sleep: impl Fn(Duration) -> BoxFuture<'static, ()>,
) -> Result<String, String> {
    let origin = validated_site_origin(&args.url)?;
    let host = origin.trim_start_matches("https://");
    let (root, head) = connect_repo::checkout(args.path.as_deref())?;
    let repository = connect_repo::repository(&root, args.repository.as_deref())?;
    let pins = connect_workflow::choose(
        &root,
        args.branch.as_deref(),
        args.workflow.as_deref(),
        input,
        stderr,
    )?;
    notice(
        stderr,
        &format!(
            "Using workflow {} on default branch {}. SiteCMD receives both, and the repository's name.",
            pins.workflow,
            escape_terminal_text(pins.default_branch.as_str()),
        ),
    )?;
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
    let incomplete_coverage =
        !snapshot.coverage.complete || !snapshot.coverage.exceptions.is_empty();
    if incomplete_coverage {
        warn_incomplete_coverage(stderr, &audit)?;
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
    notice(
        stderr,
        &format!(
            "To approve this connection between {repository} and {host}, open {} and enter this code:\n{}\nThe code works for 15 minutes. Waiting for you to approve it.",
            authorization.verification_uri, authorization.user_code
        ),
    )?;
    let answer = wait_for_approval(client, &authorization, &sleep)
        .await
        .map_err(|_| "could not wait for SiteCMD connection approval")?;
    let (connection_token, approved_repository, rotation) = match answer {
        PollAnswer::Connect {
            connection_token,
            site_id,
            site_url,
            key_version,
            rotation,
            repository: approved,
        } => {
            connection.fingerprint_key_version = u16::try_from(key_version)
                .ok()
                .filter(|v| *v > 0)
                .ok_or("SiteCMD returned an invalid connection key version")?;
            let approved_origin = validated_site_origin(&site_url)
                .map_err(|_| "SiteCMD returned an invalid site address")?;
            if approved_origin != origin
                || connect_repo::repository_name(&approved).is_none()
                || !approved.eq_ignore_ascii_case(&repository)
                || site_id.is_empty()
            {
                return Err("SiteCMD returned an unexpected connection approval".into());
            }
            connection.site_id = site_id;
            (connection_token, approved, rotation)
        }
        PollAnswer::AccessDenied => return Err(DENIED.into()),
        PollAnswer::ExpiredToken => return Err(EXPIRED.into()),
        _ => return Err("SiteCMD returned an unexpected connection approval".into()),
    };
    if incomplete_coverage {
        let outcome = if rotation {
            "After the new key takes effect, issues found only in files this scan couldn't read stop showing as open issues until a later connected scan finds them again."
        } else {
            "Nothing in files Code Scan couldn't read counts as fixed or clean."
        };
        notice(stderr, outcome)?;
    }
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
    if receipt.key_version != i64::from(connection.fingerprint_key_version) {
        return Err("SiteCMD returned an unexpected baseline key version".into());
    }
    let baseline_notice = if rotation {
        "Sent this checkout's findings under the new key.".into()
    } else {
        format!("Sent this checkout's findings as {host}'s first code baseline.")
    };
    notice(stderr, &baseline_notice)?;
    if receipt.withheld_routes > 0 {
        let left_out = if receipt.withheld_routes == 1 {
            "SiteCMD left out 1 page whose address looks like it holds a secret.".to_string()
        } else {
            format!(
                "SiteCMD left out {} pages whose addresses look like they hold secrets.",
                receipt.withheld_routes
            )
        };
        notice(stderr, &left_out)?;
    }

    let rotate_flag = if args.rotate { " --rotate" } else { "" };
    let retry = format!("Run sitecmd connect {origin}{rotate_flag} again.");
    let token = retry_transient(&sleep, || client.connect_ci_token(&connection_token, &pins))
        .await
        .map_err(|error| setup_refusal(&error, &display_repository, &retry))?;
    if !token.repository.eq_ignore_ascii_case(&approved_repository)
        || token.token.is_empty()
        || token
            .token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "SiteCMD returned an unexpected CI token response. {retry}"
        ));
    }
    let export = encode_site_connection(&connection)?;
    connect_secrets::provision(
        gh,
        &approved_repository,
        token.token.as_bytes(),
        &export,
        input,
        stderr,
    )
    .map_err(|error| format!("{error} {retry}"))?;
    retry_transient(sleep, || {
        client.connect_secrets_provisioned(&connection_token)
    })
    .await
    .map_err(|error| setup_refusal(&error, &display_repository, &retry))?;
    if rotation {
        Ok(format!("Added both repository secrets for {host}. The new keys take effect the first time CI uses the replacement token."))
    } else {
        Ok(format!("{display_repository} is connected to {host}."))
    }
}

pub(super) fn read_answer(input: &mut impl BufRead) -> Option<String> {
    const MAX_ANSWER_BYTES: u64 = 4096;
    let mut answer = String::new();
    let length = std::io::Read::take(&mut *input, MAX_ANSWER_BYTES)
        .read_line(&mut answer)
        .ok()?;
    if answer.ends_with('\n') {
        answer.pop();
        if answer.ends_with('\r') {
            answer.pop();
        }
        Some(answer)
    } else if length as u64 == MAX_ANSWER_BYTES {
        (input.skip_until(b'\n').ok()? > 0).then(|| "\0".to_owned())
    } else {
        None
    }
}

pub(super) fn notice(output: &mut impl Write, line: &str) -> Result<(), String> {
    writeln!(output, "{line}")
        .and_then(|_| output.flush())
        .map_err(|_| "could not display SiteCMD connection progress".into())
}

fn warn_incomplete_coverage(stderr: &mut impl Write, audit: &CheckoutAudit) -> Result<(), String> {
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
    Ok(())
}

fn baseline_refusal(error: &ConnectedServiceError, repository: &str) -> String {
    if expired(error) {
        return CONNECTION_EXPIRED.into();
    }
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

fn expired(error: &ConnectedServiceError) -> bool {
    error.status == 401 && error.code_refusal() == Some(CodeRefusal::Unauthorized)
}

fn setup_refusal(error: &ConnectedServiceError, repository: &str, retry: &str) -> String {
    if expired(error) {
        return CONNECTION_EXPIRED.into();
    }
    if matches!(
        error.code_refusal(),
        Some(CodeRefusal::BaselineRequired | CodeRefusal::ConnectionSpent)
    ) && !error.message.is_empty()
    {
        return format!("{} {retry}", error.message);
    }
    format!("SiteCMD couldn't finish connecting {repository}. {retry}")
}

#[cfg(test)]
#[path = "connect_provision_tests.rs"]
mod provision_tests;
#[cfg(test)]
#[path = "connect_test_support.rs"]
pub(super) mod test_support;
#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
