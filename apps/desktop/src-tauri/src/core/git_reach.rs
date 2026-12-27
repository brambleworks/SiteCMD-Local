//! What Git would open in a checkout before it runs a command.
//!
//! Windows signs in to the server that a network path names, so opening one hands that server the
//! user's credentials. A checkout from an archive brings its own `.git`, and Git's hardening options
//! don't cover the paths in it.

use crate::core::safe_fs::read_bounded_file;
use std::path::{Path, PathBuf};

const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
/// Git follows includes to a depth of 10 and alternates to a depth of 5.
const MAX_NESTING: usize = 10;
const MAX_LINK_DEPTH: usize = 4;

/// True when a `.git` entry that Git would find from the folder leads to a network path.
pub(super) fn leads_to_network(dir: &Path) -> bool {
    std::path::absolute(dir).map_or(true, |dir| dir.ancestors().any(git_entry_leads_to_network))
}

fn git_entry_leads_to_network(top: &Path) -> bool {
    let entry = top.join(".git");
    let Ok(metadata) = entry.symlink_metadata() else {
        return false;
    };
    if cfg!(windows) && metadata.is_symlink() {
        return true;
    }
    if entry.is_dir() {
        return git_dir_leads_to_network(&entry);
    }
    let pointer = settings(&entry).unwrap_or_default();
    let target = pointer.trim().strip_prefix("gitdir:").unwrap_or_default();
    is_network_path(target) || git_dir_leads_to_network(&top.join(target.trim()))
}

fn git_dir_leads_to_network(git_dir: &Path) -> bool {
    let common = settings(&git_dir.join("commondir")).unwrap_or_default();
    if is_network_path(&common) {
        return true;
    }
    let common = git_dir.join(common.trim());
    (cfg!(windows) && (holds_link(git_dir, MAX_LINK_DEPTH) || holds_link(&common, MAX_LINK_DEPTH)))
        || config_leads_to_network(&common.join("config"), MAX_NESTING)
        || config_leads_to_network(&git_dir.join("config.worktree"), MAX_NESTING)
        || alternates_lead_to_network(&common.join("objects"), MAX_NESTING)
}

/// Looks at every value and follows every `path`, whatever its section, so an include that Git
/// would skip counts too. A remote on a file server is fine, because no command here contacts one.
fn config_leads_to_network(config: &Path, nesting: usize) -> bool {
    let Some(text) = settings(config) else {
        return false;
    };
    let text = text
        .replace("\\\r\n", "")
        .replace("\\\n", "")
        .replace('"', "");
    text.lines().any(|line| {
        let mut parts = line.split('=');
        let key = parts.next().unwrap_or_default().trim_end();
        let key = key.to_ascii_lowercase();
        let includes = key.ends_with("path");
        !key.ends_with("url")
            && parts.any(|value| {
                is_network_path(value)
                    || (includes && {
                        let target = included(config, value.trim());
                        nesting == 0 || config_leads_to_network(&target, nesting - 1)
                    })
            })
    })
}

fn included(config: &Path, value: &str) -> PathBuf {
    let value = value.replace("\\\\", "\\");
    config.parent().unwrap_or(Path::new("")).join(value)
}

fn alternates_lead_to_network(objects: &Path, nesting: usize) -> bool {
    let text = settings(&objects.join("info/alternates")).unwrap_or_default();
    text.replace('"', "").lines().any(|line| {
        is_network_path(line)
            || (!line.trim().is_empty()
                && (nesting == 0
                    || alternates_lead_to_network(&objects.join(line.trim()), nesting - 1)))
    })
}

/// Windows takes either slash, and `\\?\` and `\\.\` name devices.
fn is_network_path(value: &str) -> bool {
    let mut start = value.trim_start().chars();
    let mut slash = || matches!(start.next(), Some('/' | '\\'));
    slash() && slash()
}

fn settings(path: &Path) -> Option<String> {
    let bytes = read_bounded_file(path, MAX_SETTINGS_BYTES)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn holds_link(dir: &Path, depth: usize) -> bool {
    dir.read_dir().is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry.file_type().is_ok_and(|kind| {
                kind.is_symlink()
                    || (kind.is_dir() && depth > 1 && holds_link(&entry.path(), depth - 1))
            })
        })
    })
}
