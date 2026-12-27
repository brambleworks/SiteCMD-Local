//! Shared constants for timeouts, limits, and configuration values.

use std::time::Duration;

/// Time allowed for a connection to reach a loopback test server.
#[cfg(test)]
pub(crate) const LOOPBACK_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for external API calls (integrations, registries)
pub const API_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout for lightweight API calls (UptimeRobot, Plausible simple endpoints)
pub const API_TIMEOUT_SHORT: Duration = Duration::from_secs(10);

/// Shortest interval between hosted scan status reads.
pub const HOSTED_SCAN_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Longest wait for a hosted scan to finish.
pub const HOSTED_SCAN_WAIT_LIMIT: Duration = Duration::from_secs(20 * 60);

/// Maximum page requests in one hosted sites, scans, or issue groups walk.
pub const HOSTED_REPORT_MAX_PAGES: usize = 100;

/// GitHub's OIDC token response is one small JSON object containing a JWT.
/// Bound it independently from website scan bodies so a compromised runner
/// endpoint cannot make a CI process buffer an arbitrary response.
pub const GITHUB_OIDC_RESPONSE_MAX_BYTES: u64 = 64 * 1024;

/// Maximum response body size (10 MB). Responses larger than this are rejected.
pub const MAX_BODY_SIZE: u64 = 10 * 1024 * 1024;

/// Cumulative retained source and configuration text admitted by one Code Scan.
pub const CODE_SCAN_MAX_TEXT_BYTES: u64 = 64_000_000;

/// Default deadline for the whole Code Scan audit.
pub const CODE_SCAN_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// Maximum refused file paths shown when Connect rejects a baseline.
pub const CONNECT_REFUSED_FILE_DISPLAY_LIMIT: usize = 20;
/// Maximum `.sitecmd/config.json` size accepted by CLI and deep-link imports.
pub const MAX_CLI_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum `.sitecmd/last-scan.json` size accepted by CLI and deep-link imports.
pub const MAX_CLI_SCAN_BYTES: u64 = MAX_BODY_SIZE;

/// Maximum size of a connection export in a file or CI secret.
pub const MAX_CONNECTION_EXPORT_BYTES: usize = 64 * 1024;

/// Default HTTP client timeout for loopback scans.
pub const HTTP_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Local database inspection must not stall Code Scan during socket setup.
pub const CODE_SCAN_DATABASE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum time for one local database's inspection, from its connection to its last query.
pub const DATABASE_INSPECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared outbound User-Agent built from the shipped version.
pub static USER_AGENT: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| sitecmd_protocol::agent::user_agent(env!("CARGO_PKG_VERSION")));

/// Time allowed for a local Git command.
pub const GIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Time allowed for each GitHub CLI authentication, probe, or secret command.
pub const GITHUB_CLI_TIMEOUT: Duration = Duration::from_secs(15);
pub const GITHUB_CLI_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Length of the commit SHA used in GitHub Actions OIDC claims.
pub const GITHUB_COMMIT_SHA_LENGTH: usize = 40;

/// Maximum retained output per stream from a local Git command.
pub const GIT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Request budget for gate and CI evidence submission.
pub const CONNECTED_SUBMIT_TIMEOUT: Duration = Duration::from_secs(60);
/// Total attempts for retryable connected POSTs.
pub const CONNECTED_RETRY_MAX_ATTEMPTS: usize = 4;
/// Initial retry delay when Connect supplies no Retry-After header.
pub const CONNECTED_RETRY_BASE_DELAY: Duration = Duration::from_secs(2);
/// Maximum delay between retries.
pub const CONNECTED_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

/// Combined size limit for SQLite schema inspection inputs.
pub const SQLITE_INSPECTION_MAX_BYTES: u64 = 50_000_000;

/// Text that one SQLite inspection may keep. An expression can make much more than the file holds.
pub const SQLITE_INSPECTION_MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

#[cfg(test)]
pub const CREDENTIAL_LOCK_TEST_WAIT: Duration = Duration::from_millis(500);

#[cfg(all(test, unix))]
pub const AUDIT_FIFO_TEST_WAIT: Duration = Duration::from_secs(5);

#[cfg(test)]
mod tests {
    #[test]
    fn the_user_agent_ships_the_real_version_and_points_at_its_documentation() {
        let user_agent = super::USER_AGENT.as_str();
        assert_eq!(
            user_agent,
            format!(
                "SiteCMD/{} (+{})",
                env!("CARGO_PKG_VERSION"),
                sitecmd_protocol::agent::SCANNER_DOCS_URL
            )
        );
        assert!(!user_agent.contains("0.1.0"));
    }
}
