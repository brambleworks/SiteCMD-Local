//! What Git would open in a checkout before it runs a command.
//!
//! Windows signs in to the server that a network path names, so opening one hands that server the
//! user's credentials. A checkout from an archive brings its own `.git`, and Git's hardening options
//! don't cover the paths in it. A file that can't be read or followed counts as leading there.

use crate::core::git::config_entries;
use crate::core::safe_fs::read_bounded_file;
use std::ffi::OsStr;
use std::fs::FileType;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
/// Git follows includes to a depth of 10 and alternates to a depth of 5.
const MAX_NESTING: usize = 10;

/// True when a `.git` entry that Git would find from the folder leads to a network path.
pub(super) fn leads_to_network(dir: &Path) -> bool {
    std::path::absolute(dir).map_or(true, |dir| {
        dir.ancestors()
            .any(|top| git_entry_stays_local(top).is_none())
    })
}

/// True when a repository below the folder does. `git status` opens each one that it passes.
pub(super) fn nested_repository_leads_to_network(top: &Path) -> bool {
    let is_git = |name: &OsStr| name.eq_ignore_ascii_case(".git");
    any_entry_below(
        top,
        |_, name| !is_git(name),
        |folder, name, _| is_git(name) && folder != top && git_entry_stays_local(folder).is_none(),
    )
}

/// True when the folder holds a link at any depth. Git itself never opens its `lfs` folder.
pub(super) fn holds_link(git_dir: &Path) -> bool {
    any_entry_below(
        git_dir,
        |folder, name| folder != git_dir || name != "lfs",
        |_, _, kind| kind.is_symlink(),
    )
}

/// Looks at every entry below the folder without following links. An unreadable folder counts.
fn any_entry_below(
    top: &Path,
    enters: impl Fn(&Path, &OsStr) -> bool,
    found: impl Fn(&Path, &OsStr, FileType) -> bool,
) -> bool {
    let mut folders = vec![top.to_owned()];
    while let Some(folder) = folders.pop() {
        let entries = match folder.read_dir() {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        for entry in entries {
            let Ok((name, kind)) =
                entry.and_then(|entry| Ok((entry.file_name(), entry.file_type()?)))
            else {
                return true;
            };
            if found(&folder, &name, kind) {
                return true;
            }
            if kind.is_dir() && enters(&folder, &name) {
                folders.push(folder.join(name));
            }
        }
    }
    false
}

fn git_entry_stays_local(top: &Path) -> Option<()> {
    let entry = top.join(".git");
    let Ok(metadata) = entry.symlink_metadata() else {
        return Some(());
    };
    if cfg!(windows) && metadata.is_symlink() {
        return None;
    }
    if entry.is_dir() {
        return git_dir_stays_local(&entry);
    }
    let pointer = settings(&entry)?;
    let target = pointer.trim().strip_prefix("gitdir:").unwrap_or_default();
    git_dir_stays_local(&local_target(top, target.trim())?)
}

fn git_dir_stays_local(git_dir: &Path) -> Option<()> {
    let common = settings(&git_dir.join("commondir"))?;
    let common = local_target(git_dir, common.trim())?;
    if cfg!(windows)
        && (holds_link(&common) || (!git_dir.starts_with(&common) && holds_link(git_dir)))
    {
        return None;
    }
    config_stays_local(&common.join("config"), MAX_NESTING)?;
    config_stays_local(&git_dir.join("config.worktree"), MAX_NESTING)?;
    objects_stay_local(&common.join("objects"), MAX_NESTING)
}

/// Follows every include, so one that Git would skip counts too. A remote on a file server is fine,
/// because no command here contacts one.
fn config_stays_local(config: &Path, nesting: usize) -> Option<()> {
    match config.metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if is_missing(&error) => return Some(()),
        _ => return None,
    }
    for entry in config_entries(config)?.split(|byte| *byte == 0) {
        let entry = String::from_utf8_lossy(entry);
        let (key, value) = entry.split_once('\n').unwrap_or_default();
        let name = key.rsplit('.').next().unwrap_or_default();
        if matches!(name, "url" | "pushurl" | "insteadof" | "pushinsteadof") {
            continue;
        }
        let folder = config.parent()?;
        local_target(folder, value)?;
        if name == "path" && (key.starts_with("include.") || key.starts_with("includeif.")) {
            let included = local_target(folder, &expanded(value)?)?;
            config_stays_local(&included, nesting.checked_sub(1)?)?;
        }
    }
    Some(())
}

/// Git puts HOME in place of a leading `~`. `~user`, `%(prefix)` and `:(optional)` are its own to
/// resolve.
fn expanded(value: &str) -> Option<String> {
    if value.starts_with("~/") {
        return Some(std::env::var("HOME").ok()? + &value[1..]);
    }
    (!value.starts_with(['~', '%', ':'])).then(|| value.to_owned())
}

fn objects_stay_local(objects: &Path, nesting: usize) -> Option<()> {
    for line in settings(&objects.join("info/alternates"))?.lines() {
        // Git reads escapes in a quoted line, so it can spell any path.
        if line.starts_with('"') {
            return None;
        }
        if !line.is_empty() {
            objects_stay_local(&local_target(objects, line)?, nesting.checked_sub(1)?)?;
        }
    }
    Some(())
}

/// The path that a value names, seen from the folder. `None` when it leads to a server.
fn local_target(folder: &Path, value: &str) -> Option<PathBuf> {
    let target = folder.join(value);
    let away = is_network_path(value) || (cfg!(windows) && crosses_link(folder, &target));
    (!away).then_some(target)
}

/// True when a link stands on the way to the target. Links above the folder led to the project too.
pub(super) fn crosses_link(folder: &Path, target: &Path) -> bool {
    let mut steps: Vec<_> = target
        .ancestors()
        .filter(|step| !folder.starts_with(step))
        .collect();
    steps.reverse();
    steps
        .iter()
        .any(|step| step.symlink_metadata().is_ok_and(|step| step.is_symlink()))
}

/// Windows takes either slash, and `\\?\`, `\\.\` and `\??\` name devices. `%(prefix)`,
/// `:(optional)` or a scheme such as `files://` can stand before the path.
fn is_network_path(value: &str) -> bool {
    value
        .split("://")
        .flat_map(|part| part.split(')'))
        .any(|part| {
            let mut start = part.trim_start().chars();
            matches!(start.next(), Some('/' | '\\'))
                && matches!(start.next(), Some('/' | '\\' | '?'))
        })
}

/// A missing file has no settings. `None` when the file can't be read whole.
fn settings(path: &Path) -> Option<String> {
    if path
        .symlink_metadata()
        .is_err_and(|error| is_missing(&error))
    {
        return Some(String::new());
    }
    let bytes = read_bounded_file(path, MAX_SETTINGS_BYTES)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_missing(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}
