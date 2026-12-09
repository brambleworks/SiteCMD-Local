//! Bounded GitHub REST operations using Connect's per-operation tokens.

use crate::connected_service::{local_error, retry_after, ConnectedServiceError};
use std::path::Path;

use super::exit_check::CheckedBrief;
use super::repo;
use crate::core::git::HttpsTransport;
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use zeroize::Zeroizing;

const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
/// How much of GitHub's own explanation a refusal carries back.
const MAX_REFUSAL_MESSAGE_CHARS: usize = 200;

/// GitHub's own reason for a refusal, bounded, so a maintainer can act on it.
/// Anything else the body carries is dropped, and the summary that quotes this
/// is redacted before it leaves the runner.
fn refusal_message(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|parsed| {
            parsed["message"]
                .as_str()
                .map(|message| message.chars().take(MAX_REFUSAL_MESSAGE_CHARS).collect())
        })
        .map_or_else(String::new, |message: String| format!(": {message}"))
}

pub struct GitHubApi {
    base: url::Url,
    #[cfg(test)]
    allow_http_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedPullRequest {
    pub number: u64,
    pub head_sha: String,
}

impl GitHubApi {
    pub fn new() -> Self {
        Self {
            base: url::Url::parse("https://api.github.com/").expect("allow-expect: a literal URL"),
            #[cfg(test)]
            allow_http_loopback: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(origin: &str) -> Result<Self, String> {
        Ok(Self {
            allow_http_loopback: true,
            base: url::Url::parse(origin).map_err(|error| error.to_string())?,
        })
    }

    /// One credentialed call. The token is the only credential, it is marked
    /// sensitive so it never reaches a log, and the response is bounded.
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: Option<String>,
    ) -> Result<(reqwest::StatusCode, Option<u64>, Zeroizing<Vec<u8>>), ConnectedServiceError> {
        let url = self
            .base
            .join(path)
            .map_err(|error| local_error("invalid_endpoint", &format!("GitHub URL: {error}")))?;
        // Only a test points this at a loopback double; the command always
        // holds api.github.com to the external-callback policy.
        #[cfg(test)]
        let policy = if self.allow_http_loopback {
            crate::network_policy::UrlPolicy::Scan
        } else {
            crate::network_policy::UrlPolicy::ExternalCallback
        };
        #[cfg(not(test))]
        let policy = crate::network_policy::UrlPolicy::ExternalCallback;
        let transport =
            crate::http_client::credentialed_transport_for_url(&url).map_err(|error| {
                local_error(
                    "invalid_endpoint",
                    &error.message("GitHub's HTTP client could not be initialized"),
                )
            })?;
        transport.validate_url(&url, policy).await.map_err(|_| {
            local_error(
                "unsafe_endpoint",
                "GitHub endpoint refused by network policy",
            )
        })?;
        let bearer = Zeroizing::new(format!("Bearer {token}"));
        let mut authorization = HeaderValue::from_str(&bearer).map_err(|_| {
            local_error(
                "invalid_credential",
                "installation token is not a valid header value",
            )
        })?;
        authorization.set_sensitive(true);
        let mut request = transport
            .client
            .request(method, url)
            .header(AUTHORIZATION, authorization)
            .header(ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .timeout(crate::constants::API_TIMEOUT);
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        let response = request.send().await.map_err(|error| {
            local_error(
                "transport_failed",
                &crate::http_client::fetch_failure("api.github.com", &error),
            )
        })?;
        let status = response.status();
        let wait = retry_after(response.headers(), Some(jiff::Timestamp::now()));
        let bytes = Zeroizing::new(
            crate::http_client::read_body_limited(
                response,
                MAX_RESPONSE_BYTES,
                crate::constants::API_TIMEOUT_SHORT,
            )
            .await
            .map_err(|_| local_error("response_failed", "GitHub response could not be read"))?,
        );
        Ok((status, wait, bytes))
    }

    pub(super) fn push_branch(
        &self,
        root: &Path,
        token: &str,
        repository: &str,
        branch: &str,
    ) -> Result<(), String> {
        let transport = HttpsTransport::for_token(token);
        let remote = format!("https://github.com/{repository}.git");
        repo::push_branch(root, &remote, branch, &transport)
    }

    pub(super) async fn create_pull_request(
        &self,
        token: &str,
        repository: &str,
        head: &str,
        base: &str,
        brief: &CheckedBrief,
    ) -> Result<CreatedPullRequest, String> {
        let sitecmd_protocol::engine_abi::Brief { title, body } = brief.as_brief();
        let payload =
            serde_json::json!({ "base": base, "body": body, "head": head, "title": title })
                .to_string();
        let (status, _, bytes) = self
            .send(
                reqwest::Method::POST,
                &format!("repos/{repository}/pulls"),
                token,
                Some(payload),
            )
            .await
            .map_err(|error| error.message)?;
        if status != reqwest::StatusCode::CREATED {
            return Err(format!(
                "GitHub refused the pull request ({status}){}",
                refusal_message(&bytes)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| "GitHub pull request response is not JSON".to_string())?;
        let number = parsed["number"]
            .as_u64()
            .ok_or("GitHub pull request response has no number")?;
        let head_sha = parsed["head"]["sha"]
            .as_str()
            .filter(|sha| sha.len() == 40)
            .ok_or("GitHub pull request response has no head sha")?
            .to_string();
        Ok(CreatedPullRequest { head_sha, number })
    }

    pub(super) async fn create_issue(
        &self,
        token: &str,
        repository: &str,
        brief: &CheckedBrief,
    ) -> Result<u64, String> {
        let sitecmd_protocol::engine_abi::Brief { title, body } = brief.as_brief();
        let payload = serde_json::json!({ "body": body, "title": title }).to_string();
        let (status, _, bytes) = self
            .send(
                reqwest::Method::POST,
                &format!("repos/{repository}/issues"),
                token,
                Some(payload),
            )
            .await
            .map_err(|error| error.message)?;
        if status != reqwest::StatusCode::CREATED {
            return Err(format!(
                "GitHub refused the issue ({status}){}",
                refusal_message(&bytes)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| "GitHub issue response is not JSON".to_string())?;
        parsed["number"]
            .as_u64()
            .ok_or_else(|| "GitHub issue response has no number".to_string())
    }

    /// GitHub's public sealing key and the identifier each secret PUT must name.
    pub(crate) async fn repository_public_key(
        &self,
        token: &str,
        repository: &str,
    ) -> Result<(String, String), ConnectedServiceError> {
        crate::cli::connect_repo::repository_name(repository)
            .ok_or_else(|| local_error("invalid_repository", "invalid GitHub repository"))?;
        let (status, wait, bytes) = self
            .send(
                reqwest::Method::GET,
                &format!("repos/{repository}/actions/secrets/public-key"),
                token,
                None,
            )
            .await?;
        if status != reqwest::StatusCode::OK {
            return Err(secret_refusal(
                status,
                wait,
                "GitHub refused the repository public key",
            ));
        }
        #[derive(serde::Deserialize)]
        struct Key {
            key_id: String,
            key: String,
        }
        let key: Key = serde_json::from_slice(&bytes).map_err(|_| invalid_public_key())?;
        if key.key_id.is_empty() || key.key.is_empty() {
            return Err(invalid_public_key());
        }
        Ok((key.key_id, key.key))
    }

    /// Store only a sealed value; GitHub never receives the plaintext here.
    pub(crate) async fn put_repository_secret(
        &self,
        token: &str,
        repository: &str,
        name: &str,
        encrypted_value: &str,
        key_id: &str,
    ) -> Result<(), ConnectedServiceError> {
        crate::cli::connect_repo::repository_name(repository)
            .ok_or_else(|| local_error("invalid_repository", "invalid GitHub repository"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(local_error(
                "invalid_secret_name",
                "invalid GitHub secret name",
            ));
        }
        let body =
            serde_json::json!({ "encrypted_value": encrypted_value, "key_id": key_id }).to_string();
        let (status, wait, _) = self
            .send(
                reqwest::Method::PUT,
                &format!("repos/{repository}/actions/secrets/{name}"),
                token,
                Some(body),
            )
            .await?;
        if matches!(
            status,
            reqwest::StatusCode::CREATED | reqwest::StatusCode::NO_CONTENT
        ) {
            Ok(())
        } else {
            Err(secret_refusal(
                status,
                wait,
                "GitHub refused the repository secret",
            ))
        }
    }

    /// The holder hands the token back the moment it is done with it. GitHub's
    /// endpoint accepts only the token being revoked, so this call carries no
    /// other credential. A false is reported to Connect, never fatal.
    pub async fn revoke_installation_token(&self, token: &str) -> bool {
        matches!(
            self.send(reqwest::Method::DELETE, "installation/token", token, None)
                .await,
            Ok((status, _, _)) if status == reqwest::StatusCode::NO_CONTENT
        )
    }
}

fn invalid_public_key() -> ConnectedServiceError {
    local_error(
        "malformed_response",
        "GitHub returned an invalid repository public key",
    )
}

fn secret_refusal(
    status: reqwest::StatusCode,
    retry_after: Option<u64>,
    message: &str,
) -> ConnectedServiceError {
    ConnectedServiceError {
        status: status.as_u16(),
        retry_after,
        ..local_error("github_secret_refused", message)
    }
}

impl Default for GitHubApi {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::GitHubApi;
    use crate::cli::autofix::exit_check::{CheckedBrief, HandedLines};
    use sitecmd_protocol::engine_abi::Brief;

    #[tokio::test]
    async fn creates_a_pull_request_with_the_token_and_reads_its_number() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = vec![0_u8; 64 * 1024];
            let read = stream.read(&mut bytes).await.unwrap();
            let body = r#"{"number":12,"head":{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}"#;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes[..read]).to_string()
        });

        let api = GitHubApi::for_test(&format!("http://{address}")).unwrap();
        let created = api
            .create_pull_request(
                "ghs_t",
                "example-org/example-site",
                "sitecmd/x-1",
                "main",
                &CheckedBrief::issue(
                    Brief {
                        title: "Add header".into(),
                        body: "body".into(),
                    },
                    &HandedLines::default(),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            (created.number, created.head_sha.as_str()),
            (12, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        let request = captured.await.unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("post /repos/example-org/example-site/pulls http/1.1"),
            "{request}"
        );
        assert!(request.contains("authorization: bearer ghs_t"), "{request}");
        assert!(request.contains(r#""head":"sitecmd/x-1""#), "{request}");
    }
}
