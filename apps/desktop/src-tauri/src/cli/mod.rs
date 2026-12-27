//! Project configuration, scan artifacts, and connected-service commands.

pub mod arguments;
pub mod audit;
#[cfg(unix)]
pub mod audit_interrupt;
pub mod audit_suppressions;
pub mod autofix;
pub mod check;
pub mod connect;
pub mod connect_repo;
mod connect_secrets;
mod connect_workflow;
pub mod connected;
pub mod connected_submit;
pub mod credential_store;
pub mod engine;
pub mod export;
pub mod fix;
pub mod hosted;
pub mod impact;
pub mod init;
pub mod lane;
#[cfg(any(test, feature = "test-support"))]
mod lane_test_support;
mod local_redirects;
pub mod login;
mod output;
pub mod rules;
pub mod saved_scan;
pub mod scan;
pub mod watch;

#[cfg(test)]
pub(crate) mod test_support;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::connected_service::{
    inactive_output, is_account_inactive, ConnectedServiceError, ACCOUNT_INACTIVE_GATE_NOTICE,
    ACCOUNT_INACTIVE_NOTICE, ACCOUNT_INACTIVE_RESULT_NOTICE,
};
use crate::core::audit::escape_terminal_text;

pub use audit_suppressions::CodeScanConfig;

/// Exit quietly on a broken standard stream while socket writes return errors.
#[cfg(unix)]
pub fn exit_on_broken_standard_stream() {
    let broken_pipe = std::io::Error::from_raw_os_error(libc::EPIPE).to_string();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if info
            .payload()
            .downcast_ref::<String>()
            .and_then(|message| {
                message
                    .strip_prefix("failed printing to stdout: ")
                    .or_else(|| message.strip_prefix("failed printing to stderr: "))
            })
            .is_some_and(|error| error == broken_pipe)
        {
            std::process::exit(1);
        }
        previous(info);
    }));
}

/// Why a command that reaches Connect stopped before its answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConnectStop {
    /// Connect said the account is inactive. `notice` is the sentence that is
    /// true of the door that said so, and `earlier` is what the command had
    /// already done, printed ahead of it when there is any.
    AccountInactive {
        notice: &'static str,
        earlier: String,
    },
    /// Anything else, in the words the command reports it with.
    Failed(String),
}

impl ConnectStop {
    /// A Connect refusal, read for an inactive account before `describe`
    /// turns it into the command's failure.
    pub(crate) fn refused(
        error: &ConnectedServiceError,
        describe: impl FnOnce(&ConnectedServiceError) -> String,
    ) -> Self {
        if is_account_inactive(error) {
            // A first door, which sent nothing of the person's, unless the
            // caller says otherwise.
            Self::AccountInactive {
                notice: ACCOUNT_INACTIVE_NOTICE,
                earlier: String::new(),
            }
        } else {
            Self::Failed(describe(error))
        }
    }

    /// The stop at a door whose request carries the person's data, or that
    /// runs after a step that changed state: an inactive account there says
    /// the result was not recorded, after `earlier`, what the command had
    /// already done, rather than saying nothing was sent.
    pub(crate) fn unrecorded(self, earlier: impl Into<String>) -> Self {
        match self {
            Self::AccountInactive { .. } => Self::AccountInactive {
                notice: ACCOUNT_INACTIVE_RESULT_NOTICE,
                earlier: earlier.into(),
            },
            failed => failed,
        }
    }

    /// The gate's stop. The gate records nothing even for an active account,
    /// so an inactive one is told the gate graded nothing.
    pub(crate) fn ungraded(self) -> Self {
        match self {
            Self::AccountInactive { .. } => Self::AccountInactive {
                notice: ACCOUNT_INACTIVE_GATE_NOTICE,
                earlier: String::new(),
            },
            failed => failed,
        }
    }
}

impl From<String> for ConnectStop {
    fn from(error: String) -> Self {
        Self::Failed(error)
    }
}

impl From<&str> for ConnectStop {
    fn from(error: &str) -> Self {
        Self::Failed(error.to_string())
    }
}

/// End a command that reaches Connect. An inactive account ends it as a
/// success, so the person's CI stays green, answering with the inactive
/// output shaped by `answer` into the command's own.
pub(crate) fn settle<T>(
    outcome: Result<T, ConnectStop>,
    answer: impl FnOnce(String) -> T,
) -> Result<T, String> {
    settle_in(outcome, answer, |name| std::env::var(name).ok())
}

/// `settle` reading the environment through `get_env`, where
/// `GITHUB_ACTIONS` decides whether the output carries the notice annotation.
pub(crate) fn settle_in<T>(
    outcome: Result<T, ConnectStop>,
    answer: impl FnOnce(String) -> T,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<T, String> {
    match outcome {
        Ok(done) => Ok(done),
        Err(ConnectStop::AccountInactive { notice, earlier }) => {
            let github_actions = get_env("GITHUB_ACTIONS").as_deref() == Some("true");
            Ok(answer(inactive_output(&earlier, notice, github_actions)))
        }
        Err(ConnectStop::Failed(error)) => Err(error),
    }
}

/// Version of the `.sitecmd/config.json` schema.
const CONFIG_VERSION: u32 = 1;

/// Project-level configuration stored in `.sitecmd/config.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliConfig {
    /// Schema version - increment when breaking changes are made.
    pub version: u32,
    /// Primary URL to scan (e.g. `https://example.com`).
    pub url: String,
    /// Human-readable project name.
    pub name: String,
    /// Fail checks on open issues at or above this severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<crate::core::scan_types::Severity>,
    /// Named environments mapping name → URL (e.g. `"staging"` → `"https://staging.example.com"`).
    #[serde(default)]
    pub environments: HashMap<String, String>,
    /// Code Scan findings acknowledged in source control for CLI and CI audits.
    #[serde(default, skip_serializing_if = "CodeScanConfig::is_empty")]
    pub code_scan: CodeScanConfig,
}

impl CliConfig {
    /// Create a new config with sensible defaults.
    pub fn new(url: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            version: CONFIG_VERSION,
            url: url.into(),
            name: name.into(),
            fail_on: None,
            environments: HashMap::new(),
            code_scan: CodeScanConfig::default(),
        }
    }
}

/// Walk up from the current directory looking for a `.sitecmd/` folder.
///
/// Returns the path to the `.sitecmd/` directory if found, or `None`.
pub fn find_config_dir() -> Option<PathBuf> {
    let start = std::env::current_dir().ok()?;
    #[cfg(unix)]
    let last = None;
    #[cfg(not(unix))]
    let last = Some(last_searched_folder(&start));
    config_dir_above(&start, last)
}

/// A path as a message shows it. A checkout chooses its folder names, and Git allows control
/// characters in them.
pub(crate) fn shown_path(path: &Path) -> String {
    crate::terminal_text::clean(&path.display().to_string())
}

fn config_dir_above(start: &Path, last: Option<&Path>) -> Option<PathBuf> {
    for folder in start.ancestors() {
        let candidate = folder.join(".sitecmd");
        if let Ok(metadata) = std::fs::symlink_metadata(&candidate) {
            if metadata.is_symlink() {
                return None;
            }
            if metadata.is_dir() && trusted_owner(&metadata, start) {
                return Some(candidate);
            }
        }
        if last == Some(folder) {
            break;
        }
    }
    None
}

/// Where the search ends without an owner to compare: the top folder of a repository that Git
/// itself accepts, which it does by its owner, or else the starting folder.
#[cfg(any(test, not(unix)))]
fn last_searched_folder(start: &Path) -> &Path {
    let accepted = crate::core::git::top_dir(start).is_ok();
    crate::core::git::checkout_top(start)
        .filter(|_| accepted)
        .unwrap_or(start)
}

/// Another user can plant `.sitecmd/` in a shared ancestor such as `/tmp`. Accept a folder
/// that belongs to this user, or to the owner of the starting directory, as in a mounted
/// CI checkout.
#[cfg(unix)]
fn trusted_owner(folder: &std::fs::Metadata, start: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let user = unsafe { libc::geteuid() };
    folder.uid() == user || std::fs::metadata(start).is_ok_and(|start| start.uid() == folder.uid())
}

#[cfg(not(unix))]
fn trusted_owner(_: &std::fs::Metadata, _: &Path) -> bool {
    true
}

/// Read and parse `config.json` from a `.sitecmd/` directory.
pub fn read_config(sitecmd_dir: &Path) -> Result<CliConfig, String> {
    read_optional_config(sitecmd_dir)?.ok_or_else(|| {
        format!(
            "{} does not exist",
            sitecmd_dir.join("config.json").display()
        )
    })
}

fn read_optional_config(sitecmd_dir: &Path) -> Result<Option<CliConfig>, String> {
    let path = sitecmd_dir.join("config.json");
    let limit = crate::constants::MAX_CLI_CONFIG_BYTES;
    let Some(contents) = read_optional_cli_artifact(sitecmd_dir, &path, limit)? else {
        return Ok(None);
    };
    let config: CliConfig = serde_json::from_str(&contents)
        .map_err(|e| escape_terminal_text(&format!("failed to parse {}: {}", path.display(), e)))?;
    if config.version != CONFIG_VERSION {
        return Err(format!(
            "unsupported .sitecmd/config.json version {}; expected {}",
            config.version, CONFIG_VERSION
        ));
    }
    Ok(Some(config))
}

/// The site that `--url` or `--env` names, or the one that the project config names.
fn resolve_site(
    url: Option<&str>,
    env_name: Option<&str>,
    default_env: Option<&str>,
) -> Result<String, String> {
    if let Some(url) = url {
        if env_name.is_some() {
            return Err(
                "--url cannot be combined with --env. Pass the one that names the site to scan."
                    .into(),
            );
        }
        return Ok(url.into());
    }
    let sitecmd_dir =
        find_config_dir().ok_or("No URL provided. Use --url or run `sitecmd init` first.")?;
    configured_site(read_config(&sitecmd_dir)?, env_name, default_env)
}

fn configured_site(
    config: CliConfig,
    env_name: Option<&str>,
    default_env: Option<&str>,
) -> Result<String, String> {
    if let Some(url) = env_name
        .or(default_env)
        .and_then(|name| config.environments.get(name))
    {
        return Ok(url.clone());
    }
    if env_name.is_none() {
        return Ok(config.url);
    }
    let mut names: Vec<_> = config
        .environments
        .keys()
        .map(|name| escape_terminal_text(name))
        .collect();
    names.sort();
    Err(format!(
        "--env must name an environment in .sitecmd/config.json. Available names: {}",
        names.join(", ")
    ))
}

fn read_optional_cli_artifact(
    root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, String> {
    use crate::core::safe_fs::{open_project_dir, read_project_path};

    let refusal = || {
        format!(
            "refused unsafe or unreadable CLI artifact {}",
            path.display()
        )
    };
    let relative = path.strip_prefix(root).map_err(|_| refusal())?;
    let dir = match open_project_dir(root) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refusal()),
    };
    let metadata = match dir.symlink_metadata(relative) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return Err(refusal()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("failed to inspect {}: {}", path.display(), error)),
    };
    if metadata.len() > max_bytes {
        return Err(format!(
            "{} is too large ({} bytes; maximum {})",
            path.display(),
            metadata.len(),
            max_bytes
        ));
    }
    let bytes = read_project_path(&dir, relative, max_bytes).map_err(|_| refusal())?;
    String::from_utf8(bytes).map(Some).map_err(|_| refusal())
}

/// Serialize and write `config.json` into a `.sitecmd/` directory.
///
/// Creates the directory if it does not exist.
pub fn write_config(sitecmd_dir: &Path, config: &CliConfig) -> Result<(), String> {
    std::fs::create_dir_all(sitecmd_dir)
        .map_err(|e| format!("failed to create {}: {}", sitecmd_dir.display(), e))?;
    let contents = serde_json::to_string_pretty(config)
        .map_err(|e| format!("failed to serialize config: {}", e))?;
    export::write_file(sitecmd_dir, "config.json", &contents)
}

#[cfg(test)]
mod tests {
    use super::{configured_site, read_config, resolve_site, CliConfig};
    use crate::connected_service::{ConnectedServiceError, ACCOUNT_INACTIVE_NOTICE};

    #[cfg(unix)]
    #[test]
    fn config_folder_of_another_user_is_not_trusted() {
        let filesystem_root = std::path::Path::new("/");
        let home = tempfile::tempdir().unwrap();
        let roots = std::fs::symlink_metadata(filesystem_root).unwrap();
        let mine = std::fs::symlink_metadata(home.path()).unwrap();
        assert!(super::trusted_owner(&mine, filesystem_root));
        assert!(super::trusted_owner(&roots, filesystem_root));
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(!super::trusted_owner(&roots, home.path()));
        }
    }

    #[test]
    fn a_search_without_owners_stays_in_the_repository() {
        // Bug: On Windows, a .sitecmd that another user made in the root of a drive chose the site
        // for every project without its own.
        let shared = tempfile::tempdir().unwrap();
        let repository = shared.path().join("repository");
        let folder = repository.join("app");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir(shared.path().join(".sitecmd")).unwrap();
        let found =
            |start| super::config_dir_above(start, Some(super::last_searched_folder(start)));
        assert_eq!(found(&folder), None);

        let git = std::process::Command::new("git")
            .current_dir(&repository)
            .args(["init", "--quiet"])
            .status();
        assert!(git.unwrap().success());
        assert_eq!(found(&folder), None);
        std::fs::create_dir(repository.join(".sitecmd")).unwrap();
        assert_eq!(found(&folder), Some(repository.join(".sitecmd")));
    }

    #[test]
    fn config_errors_do_not_print_terminal_controls() {
        // Bug: A cloned config writes escape sequences through a parse error or an environment name.
        let dir = tempfile::tempdir().unwrap();
        let config = r#"{"version":1,"url":"https://example.com","name":"x","fail_on":"\u001b]52;c;x\u0007\u202e"}"#;
        std::fs::write(dir.path().join("config.json"), config).unwrap();
        let parse = read_config(dir.path()).unwrap_err();
        assert!(parse.contains("unknown variant"), "{parse}");

        let mut config = CliConfig::new("https://example.com", "x");
        config
            .environments
            .insert("a\u{1b}[2J\u{202e}".into(), String::new());
        let names = configured_site(config, Some("missing"), None).unwrap_err();
        assert!(names.contains("Available names: a"), "{names}");
        for error in [parse, names] {
            assert!(
                !error.contains(['\u{1b}', '\u{7}', '\u{202e}']),
                "{error:?}"
            );
        }
    }

    #[test]
    fn a_site_comes_from_one_flag_or_from_the_config() {
        // Bug: `--url` with `--env` scans the URL and drops the environment without a word.
        let both = resolve_site(Some("https://a.example"), Some("production"), None);
        assert!(both.unwrap_err().contains("cannot be combined with --env"));

        let site = |env_name, default_env| {
            let mut config = CliConfig::new("https://example.com", "x");
            config
                .environments
                .insert("local".into(), "http://localhost:3000".into());
            configured_site(config, env_name, default_env).unwrap()
        };
        assert_eq!(site(None, None), "https://example.com");
        assert_eq!(site(None, Some("local")), "http://localhost:3000");
        assert_eq!(site(None, Some("absent")), "https://example.com");
        assert_eq!(site(Some("local"), None), "http://localhost:3000");
    }

    #[test]
    fn config_does_not_publish_a_second_scan_focus() {
        // The CLI config exposes a second focus vocabulary beside categories.
        let config = CliConfig::new("https://example.com", "Example");
        let value = serde_json::to_value(&config).unwrap();
        assert!(value.get("scan_type").is_none());
    }

    fn error(code: &str, message: &str) -> ConnectedServiceError {
        ConnectedServiceError {
            status: 409,
            code: code.into(),
            message: message.into(),
            request_id: Some("req_9f2".into()),
            details: None,
            retry_after: None,
        }
    }

    #[test]
    fn the_inactive_notice_is_annotated_only_when_github_actions_is_true() {
        // The variable is injected rather than set, so no test changes what a
        // parallel test reads from the process environment.
        let answer = |get_env: &dyn Fn(&str) -> Option<String>| {
            crate::cli::settle_in(
                Err::<String, _>(crate::cli::ConnectStop::refused(
                    &error("account_inactive", "This account is inactive."),
                    ToString::to_string,
                )),
                |notice| notice,
                get_env,
            )
            .expect("an inactive account is not a failure")
        };
        let github_actions = |value: &'static str| {
            move |name: &str| (name == "GITHUB_ACTIONS").then(|| value.to_string())
        };

        assert_eq!(
            answer(&github_actions("true")),
            format!("{ACCOUNT_INACTIVE_NOTICE}\n::notice title=SiteCMD::{ACCOUNT_INACTIVE_NOTICE}")
        );
        for value in ["false", "1", "TRUE", ""] {
            assert_eq!(
                answer(&github_actions(value)),
                ACCOUNT_INACTIVE_NOTICE,
                "{value:?}"
            );
        }
        assert_eq!(answer(&|_| None), ACCOUNT_INACTIVE_NOTICE);
        // Only this variable counts.
        assert_eq!(
            answer(&|name| (name != "GITHUB_ACTIONS").then(|| "true".to_string())),
            ACCOUNT_INACTIVE_NOTICE
        );
    }

    #[test]
    fn settle_reads_github_actions_from_the_process_environment() {
        // Read here, never written: the answer must match whatever this process
        // was started with, which under GitHub Actions is `true`.
        let github_actions = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true");
        let answer = crate::cli::settle(
            Err::<String, _>(crate::cli::ConnectStop::refused(
                &error("account_inactive", "This account is inactive."),
                ToString::to_string,
            )),
            |notice| notice,
        )
        .expect("an inactive account is not a failure");
        assert_eq!(
            answer,
            crate::connected_service::inactive_output("", ACCOUNT_INACTIVE_NOTICE, github_actions)
        );
    }

    #[test]
    fn read_config_rejects_oversized_files_before_json_parsing() {
        let project_root = tempfile::tempdir().expect("project tempdir");
        let sitecmd_dir = project_root.path().join(".sitecmd");
        std::fs::create_dir_all(&sitecmd_dir).expect("create .sitecmd");
        std::fs::write(sitecmd_dir.join("config.json"), "x".repeat(1_000_000))
            .expect("write oversized config");

        let error = read_config(&sitecmd_dir).expect_err("oversized config must be rejected");
        assert!(error.contains("too large"), "unexpected error: {error}");
    }

    #[test]
    fn read_config_rejects_an_unsupported_schema_version() {
        let project_root = tempfile::tempdir().expect("project tempdir");
        let sitecmd_dir = project_root.path().join(".sitecmd");
        std::fs::create_dir_all(&sitecmd_dir).expect("sitecmd directory");
        std::fs::write(
            sitecmd_dir.join("config.json"),
            r#"{"version":2,"url":"https://example.com","name":"Future config"}"#,
        )
        .expect("config fixture");

        let error = read_config(&sitecmd_dir).expect_err("future config must fail closed");
        assert!(
            error.contains("unsupported .sitecmd/config.json version 2"),
            "unexpected error: {error}"
        );
    }
}
