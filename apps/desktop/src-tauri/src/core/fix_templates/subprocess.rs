//! Build and package-manager subprocesses inherit only PATH, HOME and CI.
//! The allowlist governs each child's initial environment. Processes running
//! under the same account share the job's privileges. Workflows must isolate
//! repository code from jobs with credentials or OIDC permissions.

use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::constants::AUTOFIX_MAX_LOG_BYTES;

/// The only parent variables a fix-job child may inherit. PATH locates the
/// package manager and HOME keeps its cache and config lookups working.
pub const ALLOWED_ENV: &[&str] = &["PATH", "HOME"];

// allow-inline-duration: the output-drain poll interval is private to this runner.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How long output a finished child left behind is still collected. It bounds
/// an orphan that inherited the pipes and never closes them.
// allow-inline-duration: a drain grace private to this runner, not a product timeout.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// The allowed names present in the parent, plus the `CI=true` every package
/// manager reads to pick its non-interactive behavior.
pub fn allowlisted_env(parent: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = ALLOWED_ENV
        .iter()
        .filter_map(|name| parent(name).map(|value| (name.to_string(), value)))
        .collect();
    env.push(("CI".to_string(), "true".to_string()));
    env
}

/// A command whose environment is built from nothing, so a variable has to be
/// on the allowlist to exist at all. Stdin is closed: nothing may prompt.
///
/// `lookup_path` is the `PATH` the child is given, which is also where the
/// program itself is looked for. Production passes `None` for the runner's
/// own; a caller that needs a missing tool to be deterministic passes a
/// directory it controls rather than editing this process's environment.
pub fn allowlisted_command(
    program: &str,
    args: &[&str],
    root: &Path,
    lookup_path: Option<&str>,
) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    for (name, value) in allowlisted_env(|name| std::env::var(name).ok()) {
        command.env(name, value);
    }
    if let Some(path) = lookup_path {
        command.env("PATH", path);
    }
    command.args(args).current_dir(root).stdin(Stdio::null());
    command
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub status: Option<i32>,
    pub log: String,
}

/// Runs to completion or the timeout. The bounded, redacted log records lines
/// from both streams in the order the readers complete them.
/// A timeout is an outcome, not an error: it answers `status: None` with the
/// output collected so far, so a hung step still explains itself.
pub fn run_captured(mut command: Command, timeout: Duration) -> Result<Captured, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} could not be started: {error}"))?;
    let (tx, rx) = mpsc::channel::<()>();
    let log = Arc::new(Mutex::new(Output::default()));
    for (index, stream) in [
        child
            .stdout
            .take()
            .map(|stream| Box::new(stream) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|stream| Box::new(stream) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .enumerate()
    {
        if let Some(stream) = stream {
            let log = Arc::clone(&log);
            let tx = tx.clone();
            std::thread::spawn(move || {
                capture_stream(stream, &log, index);
                drop(tx);
            });
        }
    }
    drop(tx);
    let started_at = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started_at.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let marker = format!("... {program} timed out after {}s\n", timeout.as_secs());
                    return Ok(finished(&log, &marker, None));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) => return Err(format!("{program} could not be waited on: {error}")),
        }
    };
    let _ = rx.recv_timeout(DRAIN_GRACE);
    Ok(finished(&log, "", status.code()))
}

#[derive(Default)]
struct Output {
    log: String,
    pending: [Vec<u8>; 2],
    discarding: [bool; 2],
    truncated: bool,
    closed: bool,
}

impl Output {
    fn retained_bytes(&self) -> usize {
        self.log.len() + self.pending.iter().map(Vec::len).sum::<usize>()
    }

    fn record_chunk(&mut self, index: usize, chunk: &[u8]) {
        for fragment in chunk.split_inclusive(|&byte| byte == b'\n') {
            if !self.discarding[index] {
                if fragment.len() <= AUTOFIX_MAX_LOG_BYTES - self.retained_bytes() {
                    self.pending[index].extend_from_slice(fragment);
                } else {
                    self.pending[index].clear();
                    self.discarding[index] = true;
                    self.truncated = true;
                }
            }
            if fragment.ends_with(b"\n") {
                if self.discarding[index] {
                    self.discarding[index] = false;
                } else {
                    self.complete_line(index);
                }
            }
        }
    }

    fn complete_line(&mut self, index: usize) {
        let pending = &self.pending[index];
        let bytes = pending.strip_suffix(b"\n").unwrap_or(pending);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        let line = String::from_utf8_lossy(bytes);
        let other_bytes = self.pending[1 - index].len();
        if self.log.len() + other_bytes + line.len() < AUTOFIX_MAX_LOG_BYTES {
            self.log.push_str(&line);
            self.log.push('\n');
        } else {
            self.truncated = true;
        }
        self.pending[index].clear();
    }
}

fn capture_stream(mut stream: impl Read, log: &Mutex<Output>, index: usize) {
    let mut buffer = [0; 8192];
    loop {
        let count = match stream.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let mut output = log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if output.closed {
            drop(output);
            let _ = io::copy(&mut stream, &mut io::sink());
            return;
        }
        if count == 0 {
            if !output.pending[index].is_empty() {
                output.complete_line(index);
            }
            return;
        }
        output.record_chunk(index, &buffer[..count]);
    }
}

fn finished(output: &Mutex<Output>, trailer: &str, status: Option<i32>) -> Captured {
    let mut output = output
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    output.closed = true;
    let mut log = std::mem::take(&mut output.log);
    let truncated = output.truncated;
    drop(output);

    if truncated {
        log.push_str("... (log truncated)\n");
    }
    log.push_str(trailer);
    Captured {
        log: crate::log_sanitizer::redact_secrets(&log),
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_stdout_and_stderr_lines_keep_their_arrival_order() {
        let output = Mutex::new(Output::default());
        capture_stream("starting build\n".as_bytes(), &output, 0);
        capture_stream("first warning\n".as_bytes(), &output, 1);
        capture_stream("building assets\n".as_bytes(), &output, 0);
        capture_stream("build failed\n".as_bytes(), &output, 1);
        assert_eq!(
            finished(&output, "", Some(1)).log,
            "starting build\nfirst warning\nbuilding assets\nbuild failed\n"
        );
    }

    #[test]
    fn a_partial_stdout_line_waits_for_completion_while_stderr_is_recorded() {
        let mut output = Output::default();
        output.record_chunk(0, b"partial ");
        output.record_chunk(1, b"warning\n");
        output.record_chunk(0, b"stdout\n");
        assert_eq!(output.log, "warning\npartial stdout\n");
    }

    #[test]
    fn oversized_unterminated_output_never_buffers_more_than_the_log_cap() {
        let cap = AUTOFIX_MAX_LOG_BYTES;
        let mut output = Output::default();
        let chunk = [b'x'; 8192];
        for _ in 0..(cap * 3).div_ceil(chunk.len()) {
            output.record_chunk(0, &chunk);
            assert!(output.retained_bytes() <= cap);
        }
        output.record_chunk(1, b"warning\n");
        let output = Mutex::new(output);
        assert_eq!(
            finished(&output, "", Some(0)).log,
            "warning\n... (log truncated)\n"
        );
    }

    #[test]
    fn the_child_environment_is_deny_by_default() {
        let parent = |name: &str| match name {
            "PATH" => Some("/usr/bin".to_string()),
            "HOME" => Some("/home/runner".to_string()),
            "INPUT_CONNECTION_EXPORT"
            | "SITECMD_CI_TOKEN"
            | "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
            | "GITHUB_TOKEN" => Some("secret".to_string()),
            _ => None,
        };
        let env = allowlisted_env(parent);
        assert_eq!(
            env,
            vec![
                ("PATH".to_string(), "/usr/bin".to_string()),
                ("HOME".to_string(), "/home/runner".to_string()),
                ("CI".to_string(), "true".to_string()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_spawned_child_sees_only_the_allowlist() {
        std::env::set_var("SITECMD_SUBPROCESS_PROBE", "leak");
        std::env::set_var("ACTIONS_ID_TOKEN_REQUEST_PROBE", "leak");
        let temp = tempfile::tempdir().unwrap();
        let captured = run_captured(
            allowlisted_command("env", &[], temp.path(), None),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(captured.status, Some(0));
        for line in captured.log.lines() {
            let name = line.split('=').next().unwrap_or("");
            assert!(
                matches!(name, "PATH" | "HOME" | "CI" | "PWD" | "_"),
                "leaked {name}"
            );
        }
        assert!(!captured.log.contains("PROBE"));
    }

    #[cfg(unix)]
    #[test]
    fn an_invalid_byte_does_not_end_the_stream() {
        let temp = tempfile::tempdir().unwrap();
        let captured = run_captured(
            allowlisted_command(
                "sh",
                &["-c", r"printf 'first\n\377bad\nlast\n'"],
                temp.path(),
                None,
            ),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(captured.status, Some(0));
        assert!(captured.log.contains("first"), "{}", captured.log);
        assert!(captured.log.contains("last"), "{}", captured.log);
    }

    #[cfg(unix)]
    #[test]
    fn a_timeout_keeps_the_output_so_far_and_reports_no_status() {
        let temp = tempfile::tempdir().unwrap();
        let captured = run_captured(
            allowlisted_command("sh", &["-c", "echo partial; sleep 5"], temp.path(), None),
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(captured.status, None);
        assert!(captured.log.contains("partial"), "{}", captured.log);
        assert!(
            captured.log.contains("timed out after 1s"),
            "{}",
            captured.log
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_background_process_holding_the_pipes_cannot_stall_the_drain() {
        let temp = tempfile::tempdir().unwrap();
        let started_at = std::time::Instant::now();
        let captured = run_captured(
            allowlisted_command("sh", &["-c", "echo done; (sleep 6 &)"], temp.path(), None),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
        let elapsed = started_at.elapsed();
        assert_eq!(captured.status, Some(0));
        assert!(captured.log.contains("done"), "{}", captured.log);
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
    }

    #[test]
    fn output_is_capped_and_redacted() {
        let temp = tempfile::tempdir().unwrap();
        let mut command = allowlisted_command(
            "sh",
            &[
                "-c",
                "echo token=ghp_abcdefghijklmnopqrstuvwxyz0123456789; exit 3",
            ],
            temp.path(),
            None,
        );
        command.env("PATH", std::env::var("PATH").unwrap_or_default());
        let captured = run_captured(command, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(captured.status, Some(3));
        assert!(
            !captured
                .log
                .contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            "{}",
            captured.log
        );
    }
}
