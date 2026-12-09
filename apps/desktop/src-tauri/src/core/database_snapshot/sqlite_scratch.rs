//! Private SQLite copies with a process lease for recovery after forced exits.

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const PREFIX: &str = "sitecmd-sqlite-v1-";
const NONCE_LENGTH: usize = 12;
const OWNER: &str = "owner";
const DATA: &str = "data";
const COPY_PREFIX: &str = "copy-";

pub(super) struct SnapshotDirectory {
    owned: Option<(Dir, File)>,
    data_path: PathBuf,
}

impl SnapshotDirectory {
    pub(super) fn create() -> io::Result<Self> {
        let root = std::env::temp_dir().canonicalize()?;
        let parent = crate::core::safe_fs::open_project_dir(&root)?;
        verify_temp_root(&parent)?;
        reap_stale(&parent)?;

        let prefix = format!("{PREFIX}{}-", std::process::id());
        let mut builder = tempfile::Builder::new();
        builder.prefix(&prefix).rand_bytes(NONCE_LENGTH);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let temporary = builder.tempdir_in(&root)?;
        let name = temporary
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(io::ErrorKind::InvalidData)?;
        let directory = parent.open_dir_nofollow(name)?;
        verify_private_directory(&directory)?;
        let mut lease = directory.open_with(OWNER, &owner_options(true))?.into_std();
        lease.try_lock().map_err(io::Error::from)?;
        lease.write_all(name.as_bytes())?;
        directory.create_dir(DATA)?;

        Ok(Self {
            owned: Some((directory, lease)),
            data_path: temporary.keep().join(DATA),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.data_path
    }
}

pub(super) fn create_copy(directory: &Path) -> io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new()
        .prefix(COPY_PREFIX)
        .rand_bytes(NONCE_LENGTH)
        .tempfile_in(directory)
}

impl Drop for SnapshotDirectory {
    fn drop(&mut self) {
        if let Some((directory, lease)) = self.owned.take() {
            let _ = remove_snapshot(directory, lease);
        }
    }
}

fn owner_options(create: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(create)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    options
}

fn reap_stale(parent: &Dir) -> io::Result<()> {
    for entry in parent.entries()?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_snapshot_name(name) {
            let _ = reap_snapshot(parent, name);
        }
    }
    Ok(())
}

fn is_snapshot_name(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .and_then(|suffix| suffix.split_once('-'))
        .is_some_and(|(pid, nonce)| {
            valid_nonce(nonce) && pid.parse::<i32>().is_ok_and(|pid| pid > 0)
        })
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == NONCE_LENGTH && nonce.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn reap_snapshot(parent: &Dir, name: &str) -> io::Result<()> {
    let directory = parent.open_dir_nofollow(name)?;
    verify_private_directory(&directory)?;
    if !directory.symlink_metadata(OWNER)?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let lease = directory
        .open_with(OWNER, &owner_options(false))?
        .into_std();
    if !lease.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut marker = Vec::new();
    (&lease)
        .take(name.len() as u64 + 1)
        .read_to_end(&mut marker)?;
    if marker != name.as_bytes() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // A snapshot creator holds the lease before writing the complete ownership marker.
    lease.try_lock().map_err(io::Error::from)?;
    remove_snapshot(directory, lease)
}

fn remove_snapshot(directory: Dir, lease: File) -> io::Result<()> {
    // Keep the ownership marker until the database and its sidecars are gone.
    match directory.open_dir_nofollow(DATA) {
        Ok(data) => {
            let mut copies = Vec::new();
            for entry in data.entries()? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(suffix) = name
                    .to_str()
                    .and_then(|name| name.strip_prefix(COPY_PREFIX))
                else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                let (nonce, sidecar) = suffix.split_once('-').unwrap_or((suffix, ""));
                if !valid_nonce(nonce)
                    || !matches!(sidecar, "" | "wal" | "shm" | "journal")
                    || !entry.file_type()?.is_file()
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                copies.push(name);
            }
            for name in copies {
                data.remove_file(name)?;
            }
            data.remove_open_dir()?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    directory.remove_file(OWNER)?;
    drop(lease);
    directory.remove_open_dir()
}

#[cfg(unix)]
fn verify_temp_root(directory: &Dir) -> io::Result<()> {
    use cap_std::fs::MetadataExt;
    let metadata = directory.dir_metadata()?;
    // SAFETY: geteuid has no preconditions.
    let user = unsafe { libc::geteuid() };
    if metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0 {
        static NOTICE: std::sync::Once = std::sync::Once::new();
        NOTICE.call_once(|| {
            eprintln!("SQLite inspection was skipped because the temporary directory is writable by other users and doesn't have the sticky bit set.");
        });
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if metadata.uid() == 0 || metadata.uid() == user {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[cfg(unix)]
fn verify_private_directory(directory: &Dir) -> io::Result<()> {
    use cap_std::fs::MetadataExt;
    let metadata = directory.dir_metadata()?;
    // SAFETY: geteuid has no preconditions.
    let user = unsafe { libc::geteuid() };
    if metadata.uid() == user && metadata.mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[cfg(not(unix))]
fn verify_temp_root(_: &Dir) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_directory(_: &Dir) -> io::Result<()> {
    Ok(())
}
