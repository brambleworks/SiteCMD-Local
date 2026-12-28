//! Hardened Git commands for project files and checkout provenance.
use crate::core::git_reach::{leads_to_network, nested_repository_leads_to_network};
use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// allow-inline-duration: git-command wall-clock timeout is private to
// this module and has no constants.rs equivalent.
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_GIT_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_GIT_INDEX_BYTES: usize = 64 * 1024 * 1024;

/// Command-line overrides applied to every git spawn. A registered project
/// tree may carry a hostile `.git/config`, so hooks, fsmonitor, and external
/// diff drivers are disabled, optional index writes are skipped, and no
/// transport protocol may be negotiated.
const GIT_HARDENING_ARGS: &[&str] = &[
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=",
    "-c",
    "core.sshCommand=",
    "-c",
    "diff.external=",
    "-c",
    "protocol.allow=never",
    // A fetch that Git starts on its own reads this address before it opens a transport.
    "-c",
    "fetch.bundleURI=",
    "-c",
    "credential.helper=",
    // A folder that holds the files of a bare repository isn't a repository. Git 2.38 and later.
    "-c",
    "safe.bareRepository=explicit",
    // `GIT_ALLOW_PROTOCOL` below permits a transport of this name, so it must not resolve.
    "-c",
    "alias.remote-none=",
];

/// An empty config file for `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM`. Git
/// for Windows maps `/dev/null` to `NUL` internally, but naming the device
/// directly keeps the intent obvious on both platforms.
#[cfg(windows)]
const GIT_NULL_CONFIG_FILE: &str = "NUL";
#[cfg(not(windows))]
const GIT_NULL_CONFIG_FILE: &str = "/dev/null";

/// The only variables a git child may inherit. Everything else, including
/// every `GIT_*`, `SSH_*`, `LD_PRELOAD`, and shell hook variable, is dropped.
/// These keep git's own startup working. PATH is set apart, by `program_path`.
const GIT_INHERITED_ENV: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
];

/// Variables set explicitly on every git child. `GIT_ALLOW_PROTOCOL` lists the only
/// permitted transports and outranks a repository's own `protocol.<name>.allow`,
/// which `protocol.allow=never` alone does not. `GIT_NO_LAZY_FETCH` stops a partial
/// clone from fetching a missing object; Git before 2.45 may ignore it.
const GIT_FIXED_ENV: &[(&str, &str)] = &[
    ("GIT_ALLOW_PROTOCOL", "none"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG_FILE),
    ("GIT_CONFIG_SYSTEM", GIT_NULL_CONFIG_FILE),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("LC_ALL", "C"),
];

/// PATH for a program that starts in a checkout.
pub(crate) fn program_path() -> OsString {
    absolute_folders(&std::env::var_os("PATH").unwrap_or_default())
}

/// An empty or relative folder in PATH would find the checkout's own program. PATH can't end up
/// empty either, because that means the working directory.
fn absolute_folders(path: &OsStr) -> OsString {
    let folders = std::env::split_paths(path).filter(|folder| folder.is_absolute());
    let path = std::env::join_paths(folders).unwrap_or_default();
    if path.is_empty() {
        return "/usr/bin:/bin".into();
    }
    path
}

/// Every Git command starts here. `None` when the checkout would send Git to a network path.
fn git_command(dir: &Path) -> Option<Command> {
    if leads_to_network(dir) {
        return None;
    }
    let mut command = Command::new("git");
    command.current_dir(dir).env("PATH", program_path());
    Some(command)
}

fn hardened_git_command(dir: &Path, args: &[impl AsRef<OsStr>]) -> Option<Command> {
    Some(harden(git_command(dir)?, args))
}

/// Reads one config file with Git's own parser and follows none of its includes. The repository
/// around the file isn't checked yet, so Git is told of one that can't exist.
pub(super) fn config_entries(file: &Path) -> Option<Vec<u8>> {
    let mut command = Command::new("git");
    command.current_dir(file.parent()?);
    let args = ["config", "--null", "--no-includes", "--list", "--file"];
    let mut command = harden(command, &args);
    command.arg(file).env("GIT_DIR", file.join("none"));
    bounded_git_stdout(command, MAX_GIT_OUTPUT_BYTES)
}

fn harden(mut command: Command, args: &[impl AsRef<OsStr>]) -> Command {
    command.env_clear().env("PATH", program_path());
    for key in GIT_INHERITED_ENV {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for (key, value) in GIT_FIXED_ENV {
        command.env(key, value);
    }
    command.args(GIT_HARDENING_ARGS).args(args);
    command
}

/// True when Git's index holds a path that a case-insensitive disk opens in place of this file in
/// the folder: another spelling of the file, or of a folder above it that also holds the project's
/// files, or a submodule or link in place of such a folder. `None` when Git can't read the index.
pub(crate) fn has_other_spelling(dir: &Path, path: &str) -> Option<bool> {
    let real = dir.canonicalize().ok()?;
    let Some(top) = checkout_top(&real) else {
        return Some(false);
    };
    let file = real.strip_prefix(top).ok()?.join(path);
    let depth = file.components().count() - Path::new(path).components().count();
    let wanted = folded_path(&index_path(&file));
    let folder = &wanted[..wanted.len() - folded_path(path.as_bytes()).len()];
    let wanted: Vec<_> = wanted.split('/').collect();
    let mut git = index_command(dir)?;
    git.args(["--full-name", ":/"]);
    let index = bounded_git_stdout(git, MAX_GIT_INDEX_BYTES)?;
    let (mut held, mut misplaced, mut folders) = (false, false, HashSet::<Vec<&[u8]>>::new());
    for indexed in index.split(|byte| *byte == 0).filter(|p| !p.is_empty()) {
        let folded = folded_path(indexed);
        let names: Vec<_> = folded.split('/').collect();
        let above = wanted.iter().take(names.len());
        if names.len() <= wanted.len() && names.iter().zip(above).all(|(a, b)| opens(a, b)) {
            held = true;
            misplaced |= !indexed.ends_with(path.as_bytes()) || !wanted.starts_with(&names);
        }
        if folded.starts_with(folder) {
            let parts = indexed.splitn(depth + 1, |byte| *byte == b'/');
            folders.insert(parts.take(depth).collect());
        }
    }
    Some(misplaced || (held && folders.len() > 1))
}

/// Whether a folded name can open the wanted one. Windows ignores dots and spaces at the end of a
/// name, and also opens `.sitecmd` as `SITECM~1`, which keeps the first two letters.
fn opens(name: &str, wanted: &str) -> bool {
    if name == wanted || name.trim_end_matches(['.', ' ']) == wanted {
        return true;
    }
    let Some((start, end)) = name.rsplit_once('~') else {
        return false;
    };
    let letters = wanted.chars().filter(|letter| !matches!(letter, '.' | ' '));
    let mut pairs = start.chars().zip(letters).take(2);
    !start.is_empty()
        && end.starts_with(|first: char| first.is_ascii_digit())
        && pairs.all(|(a, b)| a == b || !b.is_ascii_alphanumeric())
}

/// Every indexed path below the folder, folded and sorted.
pub(super) fn index_paths(dir: &Path) -> Option<Vec<String>> {
    let output = bounded_git_stdout(index_command(dir)?, MAX_GIT_INDEX_BYTES)?;
    let paths = output.split(|byte| *byte == 0);
    let mut paths: Vec<_> = paths.filter(|p| !p.is_empty()).map(folded_path).collect();
    paths.sort_unstable();
    Some(paths)
}

/// Git refuses a checkout that another user owns, as in a container. The hardened settings run
/// nothing from the repository, and a listed path only adds files to the audit.
fn index_command(dir: &Path) -> Option<Command> {
    let args = ["-c", "safe.directory=*", "ls-files", "--cached", "-z"];
    hardened_git_command(dir, &args)
}

/// The index can spell a path in another letter case or Unicode form than the file on disk. Each
/// character is folded alone, because lowercasing a whole word ends it in another sigma.
pub(crate) fn folded_path(path: &[u8]) -> String {
    let folded: String = String::from_utf8_lossy(path)
        .chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    sitecmd_protocol::url_path::nfkc(&folded)
}

/// A relative path as Git's index spells it.
pub(super) fn index_path(path: &Path) -> Cow<'_, [u8]> {
    if cfg!(windows) {
        Cow::Owned(path.to_string_lossy().replace('\\', "/").into_bytes())
    } else {
        Cow::Borrowed(path.as_os_str().as_encoded_bytes())
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    String::from_utf8(run_git_bytes(dir, args)?).ok()
}

fn run_git_bytes(dir: &Path, args: &[impl AsRef<OsStr>]) -> Option<Vec<u8>> {
    bounded_git_stdout(hardened_git_command(dir, args)?, MAX_GIT_OUTPUT_BYTES)
}

pub(crate) fn hooks_dir(dir: &Path) -> Result<std::path::PathBuf, String> {
    rev_parse_path(dir, &["--git-path", "hooks"])?
        .ok_or("Not a git repository. Run `sitecmd check --install` from within a git repo.".into())
}

/// The top folder of the working tree, where Git starts a pre-push hook.
pub(crate) fn top_dir(dir: &Path) -> Result<std::path::PathBuf, String> {
    let top = rev_parse_path(dir, &["--show-toplevel"])?
        .ok_or("Run `sitecmd check --install` from a working tree, not a bare repository.")?;
    if !is_checkout_top(&top, dir) {
        return Err("This repository's config names another folder as its working tree.".into());
    }
    Ok(top)
}

/// The nearest folder at or above this one that holds a `.git` entry.
pub(crate) fn checkout_top(dir: &Path) -> Option<&Path> {
    dir.ancestors()
        .find(|dir| dir.join(".git").symlink_metadata().is_ok())
}

/// A repository's own config can name any folder as its work tree, so compare it with the real one.
pub(crate) fn is_checkout_top(top: &Path, start: &Path) -> bool {
    start.canonicalize().is_ok_and(|start| {
        let nearest = checkout_top(&start);
        nearest.is_some_and(|nearest| top.canonicalize().is_ok_and(|top| top == nearest))
    })
}

fn rev_parse_path(dir: &Path, args: &[&str]) -> Result<Option<std::path::PathBuf>, String> {
    // rev-parse only resolves a path and needs the same configuration as git push.
    let output = git_command(dir).and_then(|mut command| {
        command.args(["-c", "safe.bareRepository=explicit", "rev-parse"]);
        command.args(args);
        bounded_git_stdout(command, MAX_GIT_OUTPUT_BYTES)
    });
    let Some(output) = output else {
        return Ok(None);
    };
    let path = output.strip_suffix(b"\n").unwrap_or(&output);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(path.strip_suffix(b"\r").unwrap_or(path))
            .map_err(|_| "Git returned an invalid path.")?,
    );
    if path.as_os_str().is_empty() {
        return Err("Git returned an empty path.".into());
    }
    Ok(Some(dir.join(path)))
}

fn bounded_git_stdout(mut command: Command, limit: usize) -> Option<Vec<u8>> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut exceeded_limit = false;
        let mut buf = [0_u8; 8192];

        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = limit.saturating_sub(output.len());
                    if n > remaining {
                        exceeded_limit = true;
                    }
                    if remaining > 0 {
                        output.extend_from_slice(&buf[..n.min(remaining)]);
                    }
                }
                Err(_) => {
                    exceeded_limit = true;
                    break;
                }
            }
        }

        let _ = tx.send((output, exceeded_limit));
    });

    let started_at = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started_at.elapsed() >= GIT_COMMAND_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    };

    if !status.success() {
        return None;
    }

    let (stdout, exceeded_limit) = rx.recv_timeout(Duration::from_millis(250)).ok()?;
    if exceeded_limit {
        return None;
    }
    Some(stdout)
}

/// A git invocation whose status and both streams the caller reads, for the
/// fix engine's apply, commit and push, which need the error text and a
/// timeout of their own.
pub(crate) struct GitRun {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl GitRun {
    pub fn ok(&self) -> bool {
        self.status == Some(0)
    }
}

pub(crate) fn run_git_command(
    dir: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<GitRun, String> {
    let mut command = hardened_git_command(dir, args)
        .ok_or("the checkout's Git files name a network path or can't be read")?;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("git could not be started: {error}"))?;
    let stdout = child.stdout.take().ok_or("git stdout unavailable")?;
    let stderr = child.stderr.take().ok_or("git stderr unavailable")?;
    let read_all = |mut stream: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut output = Vec::new();
            let mut buf = [0_u8; 8192];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining =
                            crate::constants::GIT_MAX_OUTPUT_BYTES.saturating_sub(output.len());
                        output.extend_from_slice(&buf[..n.min(remaining)]);
                    }
                }
            }
            output
        })
    };
    let stdout_reader = read_all(Box::new(stdout));
    let stderr_reader = read_all(Box::new(stderr));
    let started_at = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started_at.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git {} timed out after {}s",
                        args.first().unwrap_or(&""),
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(format!("git could not be waited on: {error}")),
        }
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| "git stdout reader failed".to_string())?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "git stderr reader failed".to_string())?;
    Ok(GitRun {
        status: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Read the current commit without comparing working-tree files.
pub(crate) fn checkout_head(dir: &Path) -> Option<String> {
    let head = run_git(dir, &["rev-parse", "HEAD"])?;
    let head = head.trim();
    if head.len() < 7
        || head.len() > 64
        || !head
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        return None;
    }
    Some(head.to_owned())
}

/// Match an object ID prefix against commit objects, independently of ref names.
pub(crate) fn resolve_commit_prefix(dir: &Path, prefix: &str) -> Option<String> {
    let candidates = run_git(dir, &["rev-parse", &format!("--disambiguate={prefix}")])?;
    let commits = candidates.lines().filter(|candidate| {
        candidate.len() == crate::constants::GITHUB_COMMIT_SHA_LENGTH
            && candidate.starts_with(prefix)
            && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    let mut resolved = None;
    for candidate in commits {
        if run_git(dir, &["cat-file", "-t", candidate])?.trim() == "commit" {
            if resolved.is_some() {
                return None;
            }
            resolved = Some(candidate.to_owned());
        }
    }
    resolved
}

/// Capture the current commit and certify cleanliness only when Git can check
/// it without invoking working-tree filters or entering submodule configs.
pub fn checkout_head_and_clean(project_path: &str) -> Option<(String, bool)> {
    let dir = Path::new(project_path);
    let head = checkout_head(dir)?;
    // Only Windows signs in to a server that a path names.
    let safe =
        !cfg!(windows) || top_dir(dir).is_ok_and(|top| !nested_repository_leads_to_network(&top));
    Some((head, safe && worktree_is_clean(dir, run_git)))
}

fn worktree_is_clean(dir: &Path, run: impl Fn(&Path, &[&str]) -> Option<String>) -> bool {
    let Some(keys) = run(dir, &["config", "--null", "--name-only", "--list"]) else {
        return false;
    };
    if keys.split('\0').any(|key| key.starts_with("filter.")) {
        return false;
    }
    run(
        dir,
        &[
            "-c",
            "status.submoduleSummary=false",
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules=dirty",
        ],
    )
    .is_some_and(|status| status.trim().is_empty())
}

#[cfg(test)]
#[path = "git_tests.rs"]
mod tests;
