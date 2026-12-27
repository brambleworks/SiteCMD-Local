use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, OpenOptions};
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path};

use crate::core::atomic_write::replace_file;
use crate::core::git::checkout_top;
use crate::core::safe_fs::open_project_dir;

use crate::core::scan_types::ScanResult;

pub(in crate::cli) fn write_file(dir: &Path, name: &str, contents: &str) -> Result<(), String> {
    let path = dir.join(name);
    let options = OpenOptions::new();
    #[cfg(unix)]
    let options = {
        use cap_std::fs::OpenOptionsExt;
        let mut options = options;
        options.mode(0o600);
        options
    };
    open_project_dir(dir)
        .and_then(|dir| replace_file(&dir, OsStr::new(name), contents, options, None, |_| Ok(())))
        .map_err(|e| format!("failed to write {}: {}", path.display(), e))
}

/// Write a file that a command-line option names. Links are followed only above the working
/// directory, the project and their Git top folders: a checkout's own links choose no place to
/// write to.
pub(in crate::cli) fn write_report_file(
    path: &Path,
    contents: impl AsRef<[u8]>,
    project: Option<&Path>,
) -> io::Result<()> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = if !path.is_absolute() {
        open_report_parent(Path::new("."), parent)?
    } else if let Some((base, below)) = below_checkout(parent, project) {
        open_report_parent(base, below)?
    } else {
        std::fs::create_dir_all(parent)?;
        Dir::open_ambient_dir(parent, cap_std::ambient_authority())?
    };
    let permissions = match dir.symlink_metadata(name) {
        Ok(metadata) if metadata.is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output is a symbolic link",
            ));
        }
        Ok(metadata) if metadata.is_file() => Some(metadata.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
        Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let options = OpenOptions::new();
    #[cfg(unix)]
    let options = {
        use cap_std::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = options;
        if let Some(permissions) = &permissions {
            options.mode(permissions.mode() & 0o777);
        }
        options
    };
    replace_file(&dir, name, contents, options, permissions, |_| Ok(()))
}

/// Split an absolute path where it enters the checkout, however the path spells it. A link from
/// outside can lead to the top folder or to any folder below it.
fn below_checkout<'a>(parent: &'a Path, project: Option<&Path>) -> Option<(&'a Path, &'a Path)> {
    let mut bases = Vec::new();
    for base in [Some(Path::new(".")), project].into_iter().flatten() {
        let Ok(base) = base.canonicalize() else {
            continue;
        };
        bases.extend(checkout_top(&base).map(Path::to_owned));
        bases.push(base);
    }
    let ancestors: Vec<_> = parent.ancestors().collect();
    // Outermost first, because a link inside the checkout can point back into it.
    let base = ancestors.into_iter().rev().find(|ancestor| {
        ancestor
            .canonicalize()
            .is_ok_and(|path| bases.iter().any(|base| path.starts_with(base)))
    })?;
    Some((base, parent.strip_prefix(base).ok()?))
}

fn open_report_parent(base: &Path, parent: &Path) -> io::Result<Dir> {
    let mut dir = Dir::open_ambient_dir(base, cap_std::ambient_authority())?;
    for component in parent.components() {
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a relative path must stay beneath the working directory, and an absolute path into the project can't contain `..`",
                ));
            }
        };
        let child = match dir.open_dir_nofollow(name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match dir.create_dir(name) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(error) => return Err(error),
                }
                dir.open_dir_nofollow(name)
            }
            result => result,
        };
        dir = child.map_err(|error| {
            if dir
                .symlink_metadata(name)
                .is_ok_and(|entry| entry.is_symlink())
            {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "output parent is a symbolic link",
                )
            } else {
                error
            }
        })?;
    }
    Ok(dir)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn audit_replacement_temp_is_private_before_report_bytes_are_written() {
        use std::os::unix::fs::PermissionsExt;

        struct Contents<'a>(&'a Path);

        impl AsRef<[u8]> for Contents<'_> {
            fn as_ref(&self) -> &[u8] {
                let temp = std::fs::read_dir(self.0)
                    .unwrap()
                    .map(Result::unwrap)
                    .find(|entry| entry.file_name().to_string_lossy().starts_with(".sitecmd-"))
                    .unwrap();
                assert_eq!(temp.metadata().unwrap().permissions().mode() & 0o777, 0o100);
                b"replacement"
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        std::fs::write(&report, "original").unwrap();
        std::fs::set_permissions(&report, std::fs::Permissions::from_mode(0o100)).unwrap();
        write_report_file(&report, Contents(dir.path()), None).unwrap();
    }

    #[test]
    fn a_replaced_file_keeps_no_special_mode_bits() {
        // Bug: A set-user-ID file of another user became a set-user-ID file of whoever replaced it.
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        std::fs::write(&report, "original").unwrap();
        std::fs::set_permissions(&report, std::fs::Permissions::from_mode(0o4755)).unwrap();
        write_report_file(&report, "replacement", None).unwrap();
        let mode = report.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    #[test]
    fn artifact_writer_replaces_the_link_without_changing_its_target() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(".sitecmd");
        std::fs::create_dir(&dir).unwrap();
        let target = temp.path().join("fixture.txt");
        std::fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("issues.md")).unwrap();

        write_file(&dir, "issues.md", "report").unwrap();

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        assert_eq!(
            std::fs::read_to_string(dir.join("issues.md")).unwrap(),
            "report"
        );
    }

    #[test]
    fn artifact_writer_refuses_a_linked_config_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(".sitecmd");
        let target = temp.path().join("fixture");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &dir).unwrap();

        assert!(write_file(&dir, "issues.md", "report").is_err());
        assert!(!target.join("issues.md").exists());
    }
}

pub(super) fn build_last_scan_json(
    result: &ScanResult,
    requested_url: Option<&url::Url>,
) -> Result<String, String> {
    serde_json::to_string_pretty(&super::CachedScan {
        requested_url_digest: requested_url.map(super::url_digest),
        scan: result,
    })
    .map_err(|e| format!("failed to serialize scan result: {}", e))
}
