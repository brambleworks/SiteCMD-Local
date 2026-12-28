//! The saved scan in a project's .sitecmd folder, used only where this user's CLI saved it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Once;

use sha2::{Digest, Sha256};

use crate::app_identity::write_private_file;
use crate::core::safe_fs::read_bounded_file;

const FILE_NAME: &str = "last-scan.json";
const DIGEST_LENGTH: u64 = 64;
const NOT_SAVED_HERE: &str = "Ignoring .sitecmd/last-scan.json because SiteCMD didn't save it in this folder on this computer. Run `sitecmd scan` to save a new one.";
const REPLACED: &str = "A strict check compares against the scan that SiteCMD saved here last, but .sitecmd/last-scan.json was replaced or removed since. Run `sitecmd scan` to save a new one.";

/// Read the saved scan. A copy from a clone counts as no scan, because its author chose what
/// `fix` prints and whether `check` passes.
pub(super) fn read(dir: &Path) -> Result<Option<String>, String> {
    let (contents, recorded) = load(dir)?;
    if contents.is_some() && !recorded {
        static NOTICE: Once = Once::new();
        NOTICE.call_once(|| eprintln!("{NOT_SAVED_HERE}"));
    }
    Ok(contents.filter(|_| recorded))
}

/// Refuse to go on when the scan that this CLI saved was replaced or removed. A strict check would
/// otherwise accept every open issue as its first baseline.
pub(super) fn require_unchanged(dir: &Path) -> Result<(), String> {
    let (contents, recorded) = load(dir)?;
    if contents.is_some() == recorded {
        Ok(())
    } else {
        Err(REPLACED.into())
    }
}

/// The file's contents, and whether SiteCMD recorded them. Without a file, whether it recorded any.
fn load(dir: &Path) -> Result<(Option<String>, bool), String> {
    let limit = crate::constants::MAX_CLI_SCAN_BYTES;
    let contents = super::read_optional_cli_artifact(dir, &dir.join(FILE_NAME), limit)?;
    let digest = storage(dir)
        .and_then(|storage| record_path(&storage, dir).ok())
        .and_then(|path| read_bounded_file(&path, DIGEST_LENGTH));
    let recorded = digest.is_some_and(|digest| {
        contents
            .as_ref()
            .is_none_or(|contents| digest == hex_digest(contents.as_bytes()).as_bytes())
    });
    Ok((contents, recorded))
}

/// Save the scan and record its digest outside the project.
pub(super) fn write(dir: &Path, contents: &str) -> Result<(), String> {
    super::export::write_file(dir, FILE_NAME, contents)?;
    let storage = storage(dir).ok_or("couldn't find a folder for SiteCMD's own files")?;
    record(&storage, dir, contents)
}

/// Record the digest of a project's saved scan in SiteCMD's storage folder.
pub fn record(storage: &Path, dir: &Path, contents: &str) -> Result<(), String> {
    record_path(storage, dir)
        .and_then(|path| write_private_file(&path, hex_digest(contents.as_bytes()).as_bytes()))
        .map_err(|error| format!("failed to record the saved scan: {error}"))
}

fn record_path(storage: &Path, dir: &Path) -> io::Result<PathBuf> {
    let project = dir.canonicalize()?;
    let name = hex_digest(project.as_os_str().as_encoded_bytes());
    Ok(storage.join("saved-scans").join(name))
}

fn hex_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(not(test))]
fn storage(_: &Path) -> Option<PathBuf> {
    crate::app_identity::default_storage_dir()
}

/// Unit tests keep the record inside their own fixture.
#[cfg(test)]
fn storage(dir: &Path) -> Option<PathBuf> {
    Some(dir.join("test-storage"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_that_arrived_with_a_clone_is_not_used() {
        // Bug: A committed last-scan.json picks what fix prints and makes check pass unscanned.
        let project = tempfile::tempdir().unwrap();
        let dir = project.path();
        std::fs::write(dir.join(FILE_NAME), "planted").unwrap();
        assert_eq!(read(dir), Ok(None));

        write(dir, "saved").unwrap();
        assert_eq!(read(dir), Ok(Some("saved".into())));

        std::fs::write(dir.join(FILE_NAME), "replaced by a pull").unwrap();
        assert_eq!(read(dir), Ok(None));
    }

    #[test]
    fn a_strict_check_tells_a_replaced_scan_from_a_first_run() {
        // Bug: A pulled last-scan.json counted as no scan, so the check took the new issues as
        // its first baseline and passed.
        let project = tempfile::tempdir().unwrap();
        let dir = project.path();
        assert_eq!(require_unchanged(dir), Ok(()));
        std::fs::write(dir.join(FILE_NAME), "planted").unwrap();
        assert!(require_unchanged(dir).is_err());

        write(dir, "saved").unwrap();
        assert_eq!(require_unchanged(dir), Ok(()));
        std::fs::write(dir.join(FILE_NAME), "replaced by a pull").unwrap();
        assert!(require_unchanged(dir).is_err());
        std::fs::remove_file(dir.join(FILE_NAME)).unwrap();
        assert!(require_unchanged(dir).is_err());
    }

    #[test]
    fn a_record_does_not_cover_a_copy_in_another_folder() {
        let project = tempfile::tempdir().unwrap();
        let storage = project.path().join("storage");
        let paths = ["a", "b"].map(|name| {
            let dir = project.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            record_path(&storage, &dir).unwrap()
        });
        assert_ne!(paths[0], paths[1]);
        assert!(record_path(&storage, &project.path().join("missing")).is_err());
    }
}
