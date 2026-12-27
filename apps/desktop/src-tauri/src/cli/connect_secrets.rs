//! Write the two CI secrets with the person's GitHub CLI or show them once.

use std::ffi::OsStr;
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::connect::{notice, read_answer};
use crate::connected_export::CONNECTION_SECRET;
use crate::constants::{GITHUB_CLI_POLL_INTERVAL, GITHUB_CLI_TIMEOUT};
use crate::core::git::program_path;

const CI_SECRET: &str = "SITECMD_CI_TOKEN";
const GH_PROMPT: &str = "Add both secrets with the GitHub CLI? [y/N]";
const MANUAL_PROMPT: &str = "Press Enter after adding both secrets, or type q to quit.";
const STOPPED: &str = "Secret setup stopped before confirmation.";
const DISPLAY_FAILED: &str = "SiteCMD couldn't display the repository secrets.";
// Each stdin write must fit an empty pipe without blocking, on every platform.
const MAX_GITHUB_CLI_SECRET_BYTES: usize = 512;

#[derive(Clone, Copy)]
pub(super) struct GitHubCli<'a> {
    path: Option<&'a OsStr>,
    timeout: Duration,
}

impl<'a> GitHubCli<'a> {
    pub(super) fn new(path: Option<&'a OsStr>) -> Self {
        Self {
            path,
            timeout: GITHUB_CLI_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub(super) fn with_timeout(path: &'a OsStr, timeout: Duration) -> Self {
        Self {
            path: Some(path),
            timeout,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Outcome {
    Succeeded,
    Failed,
    TimedOut,
}

pub(super) fn provision(
    gh: GitHubCli<'_>,
    repository: &str,
    ci_token: &[u8],
    connection: &[u8],
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), &'static str> {
    if ci_token.len().max(connection.len()) <= MAX_GITHUB_CLI_SECRET_BYTES
        && gh.can_manage_secrets(repository)
    {
        notice(output, GH_PROMPT)
            .map_err(|_| "SiteCMD couldn't display the secret setup prompt.")?;
        let answer = read_answer(input).ok_or(STOPPED)?;
        if answer.trim().eq_ignore_ascii_case("q") {
            return Err(STOPPED);
        }
        if answer.trim().eq_ignore_ascii_case("y") {
            let notice_text = if gh.set_secret(repository, CI_SECRET, ci_token)
                == Outcome::Succeeded
            {
                match gh.set_secret(repository, CONNECTION_SECRET, connection) {
                    Outcome::Succeeded => return Ok(()),
                    Outcome::Failed => return Err("The GitHub CLI wrote SITECMD_CI_TOKEN but couldn't add SITECMD_CONNECTION. CI uploads can fail until both secrets are in place."),
                    Outcome::TimedOut => "The GitHub CLI timed out while adding SITECMD_CONNECTION after it wrote SITECMD_CI_TOKEN. Add both secrets yourself.",
                }
            } else {
                "The GitHub CLI couldn't add SITECMD_CI_TOKEN. Add both secrets yourself."
            };
            notice(output, notice_text).map_err(|_| DISPLAY_FAILED)?;
        }
    }

    notice(
        output,
        &format!("Add these secrets at https://github.com/{repository}/settings/secrets/actions"),
    )
    .map_err(|_| DISPLAY_FAILED)?;
    for (name, value) in [(CI_SECRET, ci_token), (CONNECTION_SECRET, connection)] {
        writeln!(output, "{name}")
            .and_then(|_| output.write_all(value))
            .and_then(|_| writeln!(output))
            .map_err(|_| DISPLAY_FAILED)?;
    }
    loop {
        notice(output, MANUAL_PROMPT).map_err(|_| DISPLAY_FAILED)?;
        match read_answer(input).as_deref() {
            Some("") => return Ok(()),
            None => return Err(STOPPED),
            Some(answer) if answer.trim().eq_ignore_ascii_case("q") => return Err(STOPPED),
            Some(_) => {}
        }
    }
}

impl GitHubCli<'_> {
    fn can_manage_secrets(self, repository: &str) -> bool {
        self.run(&["auth", "status", "--hostname", "github.com"], None) == Outcome::Succeeded
            && self.run(
                &[
                    "api",
                    &format!("repos/{repository}/actions/secrets/public-key"),
                ],
                None,
            ) == Outcome::Succeeded
    }

    fn set_secret(self, repository: &str, name: &str, value: &[u8]) -> Outcome {
        self.run(&["secret", "set", name, "--repo", repository], Some(value))
    }

    fn run(self, args: &[&str], input: Option<&[u8]>) -> Outcome {
        let mut command = Command::new("gh");
        match self.path {
            Some(path) => command.env("PATH", path),
            None => command.env("PATH", program_path()),
        };
        command
            .args(args)
            .env("GH_HOST", "github.com")
            .env("GH_PROMPT_DISABLED", "1")
            .env_remove(CI_SECRET)
            .env_remove(CONNECTION_SECRET)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            // Child diagnostics can include input from stdin.
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let start = Instant::now();
        let Ok(mut child) = command.spawn() else {
            return Outcome::Failed;
        };
        let written = input.is_none_or(|value| {
            child
                .stdin
                .take()
                .is_some_and(|mut stdin| stdin.write_all(value).is_ok())
        });
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() && written => return Outcome::Succeeded,
                Ok(Some(_)) => return Outcome::Failed,
                Ok(None) if start.elapsed() >= self.timeout => break Outcome::TimedOut,
                Ok(None) if written => {
                    std::thread::sleep(
                        GITHUB_CLI_POLL_INTERVAL.min(self.timeout.saturating_sub(start.elapsed())),
                    );
                }
                _ => break Outcome::Failed,
            }
        };
        let _ = child.kill();
        let _ = child.wait();
        outcome
    }
}
