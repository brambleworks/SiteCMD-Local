//! Checkout and GitHub repository identity for connection setup.

use std::path::{Path, PathBuf};

use crate::core::git::{is_checkout_top, run_git_command, GitRun};

pub(super) const NO_REPOSITORY: &str = "Could not tell which GitHub repository this is. Run it from a checkout whose origin is on GitHub, or pass --repo owner/name.";
const NO_CHECKOUT: &str = "Run sitecmd connect from a checkout of the site's repository.";

/// Accept only an owner and repository, so neither can change an API path.
pub(super) fn repository_name(value: &str) -> Option<String> {
    let (owner, name) = value.split_once('/')?;
    let valid = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    };
    (owner.len() <= 39 && name.len() <= 100 && valid(owner) && valid(name))
        .then(|| value.to_string())
}

/// Read GitHub's HTTPS, scp-style SSH and URL-style SSH remote spellings.
pub fn github_repository(remote_url: &str) -> Option<String> {
    let remote = remote_url.trim();
    let path = if let Some(path) = remote.strip_prefix("git@github.com:") {
        path.to_string()
    } else {
        let url = url::Url::parse(remote).ok()?;
        if url.host_str()? != "github.com"
            || url.password().is_some()
            || url.port().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(
                (url.scheme(), url.username()),
                ("https", "") | ("ssh", "git")
            )
        {
            return None;
        }
        url.path().strip_prefix('/')?.to_string()
    };
    repository_name(path.strip_suffix(".git").unwrap_or(&path))
}

pub(super) fn git(path: &Path, args: &[&str]) -> Result<GitRun, String> {
    run_git_command(path, args, crate::constants::GIT_TIMEOUT)
}

/// Audit the checkout root, even when invoked from one of its subdirectories.
pub(super) fn checkout(path: Option<&Path>) -> Result<(PathBuf, String), String> {
    let directory = path
        .map(Path::to_path_buf)
        .map(Ok)
        .unwrap_or_else(std::env::current_dir)
        .map_err(|_| NO_CHECKOUT)?;
    let root = repository_root(&directory).map_err(|_| NO_CHECKOUT)?;
    let head = crate::core::git::checkout_head(&root).ok_or(NO_CHECKOUT)?;
    Ok((root, head))
}

pub(super) enum RepositoryRootError {
    Unavailable,
    OwnershipRefused,
}

pub(super) fn repository_root(directory: &Path) -> Result<PathBuf, RepositoryRootError> {
    use RepositoryRootError::{OwnershipRefused, Unavailable};

    let directory = std::fs::canonicalize(directory).map_err(|_| Unavailable)?;
    let run = git(&directory, &["rev-parse", "--show-toplevel"]).map_err(|_| Unavailable)?;
    if !run.ok() {
        return Err(
            if run
                .stderr
                .lines()
                .any(|line| line.starts_with("fatal: detected dubious ownership in repository at "))
            {
                OwnershipRefused
            } else {
                Unavailable
            },
        );
    }
    std::fs::canonicalize(run.stdout.trim())
        .ok()
        .filter(|root| is_checkout_top(root, &directory))
        .ok_or(Unavailable)
}

pub(super) fn repository(root: &Path, flag: Option<&str>) -> Result<String, String> {
    if let Some(flag) = flag {
        return repository_name(flag).ok_or_else(|| NO_REPOSITORY.into());
    }
    let run = git(root, &["remote", "get-url", "origin"])
        .ok()
        .filter(GitRun::ok)
        .ok_or(NO_REPOSITORY)?;
    github_repository(run.stdout.trim()).ok_or_else(|| NO_REPOSITORY.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repository_cannot_name_another_folder_as_its_root() {
        // Bug: `core.worktree` in a checkout's own config moved the audit to any folder. From a
        // parent folder, the audit skips the checkout as a nested repository.
        let parent = tempfile::tempdir().unwrap();
        let checkout = tempfile::tempdir_in(&parent).unwrap();
        let other = tempfile::tempdir().unwrap();
        let folder = checkout.path().join("app");
        std::fs::create_dir(&folder).unwrap();
        assert!(git(checkout.path(), &["init", "--quiet"]).unwrap().ok());
        let top = checkout.path().canonicalize().unwrap();
        assert!(repository_root(&folder).is_ok_and(|root| root == top));

        for worktree in [other.path(), parent.path()] {
            let config = ["config", "core.worktree", worktree.to_str().unwrap()];
            assert!(git(checkout.path(), &config).unwrap().ok());
            assert!(repository_root(checkout.path()).is_err());
            assert!(repository_root(&folder).is_err());
        }
    }
}
