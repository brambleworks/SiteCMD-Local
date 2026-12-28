//! Atomic replacement relative to an opened parent directory.

use cap_std::fs::{Dir, File, OpenOptions, Permissions};
use std::ffi::OsStr;
use std::io::{self, Write};

pub(crate) fn replace_file(
    dir: &Dir,
    name: &OsStr,
    contents: impl AsRef<[u8]>,
    mut options: OpenOptions,
    permissions: Option<Permissions>,
    before_replace: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)
        .map_err(|_| io::Error::other("could not generate temporary file name"))?;
    let temp = format!(".sitecmd-{}.tmp", hex::encode(random));
    options.write(true).create_new(true);
    let mut file = dir.open_with(&temp, &options)?;
    let written = file
        .write_all(contents.as_ref())
        .and_then(|()| {
            permissions.map_or(Ok(()), |permissions| {
                file.set_permissions(without_special_bits(permissions))
            })
        })
        .and_then(|()| before_replace(&file));
    drop(file);
    let result = written.and_then(|()| dir.rename(&temp, dir, name));
    if result.is_err() {
        let _ = dir.remove_file(&temp);
    }
    result
}

/// The new file belongs to whoever runs SiteCMD, so another owner's set-user-ID bit must not reach it.
#[cfg(unix)]
fn without_special_bits(permissions: Permissions) -> Permissions {
    use cap_std::fs::PermissionsExt;
    Permissions::from_mode(permissions.mode() & 0o777)
}

#[cfg(not(unix))]
fn without_special_bits(permissions: Permissions) -> Permissions {
    permissions
}
