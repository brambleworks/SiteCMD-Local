//! Write the two CI secrets with the person's GitHub CLI or show them once.

use std::ffi::OsStr;
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};

use super::connect::{notice, read_answer};
use crate::connected_export::CONNECTION_SECRET;

const CI_SECRET: &str = "SITECMD_CI_TOKEN";
const GH_PROMPT: &str = "Add both secrets with the GitHub CLI? [y/N]";
const MANUAL_PROMPT: &str = "Press Enter after adding both secrets, or type q to quit.";

pub(super) fn provision(
    gh_path: Option<&OsStr>,
    repository: &str,
    ci_token: &[u8],
    connection: &[u8],
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), &'static str> {
    if can_manage_secrets(gh_path, repository) {
        notice(output, GH_PROMPT)
            .map_err(|_| "SiteCMD couldn't display the secret setup prompt.")?;
        let answer = read_answer(input).ok_or("Secret setup stopped before confirmation.")?;
        if answer.eq_ignore_ascii_case("q") {
            return Err("Secret setup stopped before confirmation.");
        }
        if answer.eq_ignore_ascii_case("y") && set_secret(gh_path, repository, CI_SECRET, ci_token)
        {
            return if set_secret(gh_path, repository, CONNECTION_SECRET, connection) {
                Ok(())
            } else {
                Err("The GitHub CLI couldn't add the second secret.")
            };
        }
    }

    let displayed = || "SiteCMD couldn't display the repository secrets.";
    notice(
        output,
        &format!("Add these secrets at https://github.com/{repository}/settings/secrets/actions"),
    )
    .map_err(|_| displayed())?;
    for (name, value) in [(CI_SECRET, ci_token), (CONNECTION_SECRET, connection)] {
        writeln!(output, "{name}")
            .and_then(|_| output.write_all(value))
            .and_then(|_| writeln!(output))
            .map_err(|_| displayed())?;
    }
    notice(output, MANUAL_PROMPT).map_err(|_| displayed())?;
    if read_answer(input).is_some_and(|answer| answer.is_empty()) {
        Ok(())
    } else {
        Err("Secret setup stopped before confirmation.")
    }
}

fn gh_command(gh_path: Option<&OsStr>) -> Command {
    let mut command = Command::new("gh");
    if let Some(path) = gh_path {
        command.env("PATH", path);
    }
    command
        .env("GH_HOST", "github.com")
        .env("GH_PROMPT_DISABLED", "1")
        .env_remove(CI_SECRET)
        .env_remove(CONNECTION_SECRET)
        .stdin(Stdio::null())
        // Child diagnostics can include input from stdin.
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn can_manage_secrets(gh_path: Option<&OsStr>, repository: &str) -> bool {
    gh_command(gh_path)
        .args(["auth", "status", "--hostname", "github.com"])
        .status()
        .is_ok_and(|status| status.success())
        && gh_command(gh_path)
            .args([
                "api",
                &format!("repos/{repository}/actions/secrets/public-key"),
            ])
            .status()
            .is_ok_and(|status| status.success())
}

fn set_secret(gh_path: Option<&OsStr>, repository: &str, name: &str, value: &[u8]) -> bool {
    let Ok(mut child) = gh_command(gh_path)
        .args(["secret", "set", name, "--repo", repository])
        .stdin(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(value).is_ok());
    let succeeded = child.wait().is_ok_and(|status| status.success());
    written && succeeded
}
