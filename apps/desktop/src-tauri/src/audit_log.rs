//! Best-effort JSONL audit log for sensitive operations.
//!
//! Write failures never change the result of the user operation.

use crate::time::now_utc;

use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};

const AUDIT_LOG_FILENAME: &str = "audit.log";

#[derive(Serialize)]
struct Entry<'a> {
    ts: String,
    op: &'a str,
    detail: serde_json::Value,
    result: &'a str,
}

/// Append a redacted audit entry before returning to the caller.
pub fn record(op: &str, detail: serde_json::Value, result: &str) {
    let Some(path) = audit_log_path() else { return };
    record_to(&path, op, detail, result);
}

/// Append to a specific path. Used for tests and for the public `record`
/// wrapper. Best-effort.
fn record_to(path: &Path, op: &str, detail: serde_json::Value, result: &str) {
    if let Some(parent) = path.parent() {
        if crate::app_identity::ensure_private_directory(parent).is_err() {
            return;
        }
    }
    let entry = Entry {
        ts: now_utc().to_rfc3339(),
        op,
        detail,
        result,
    };
    let Ok(line) = serde_json::to_string(&entry) else {
        return;
    };
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let Ok(mut file) = options.open(path) else {
        return;
    };
    if crate::app_identity::restrict_open_private_file(&file).is_err() {
        return;
    }
    let _ = writeln!(file, "{line}");
}

fn audit_log_path() -> Option<PathBuf> {
    let mut p = crate::app_identity::default_storage_dir()?;
    p.push(AUDIT_LOG_FILENAME);
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_to_appends_jsonl_entry_with_op_and_result() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("audit.log");

        record_to(&path, "test.op", serde_json::json!({"k": 1}), "ok");

        let log = std::fs::read_to_string(&path).expect("read audit log");
        assert!(log.contains(r#""op":"test.op""#), "missing op: {log}");
        assert!(log.contains(r#""result":"ok""#), "missing result: {log}");
        assert!(log.contains(r#""k":1"#), "missing detail payload: {log}");
        assert!(log.ends_with('\n'), "expected trailing newline: {log:?}");
    }

    #[test]
    fn record_to_appends_multiple_entries_on_separate_lines() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("audit.log");

        record_to(&path, "a", serde_json::json!({}), "ok");
        record_to(&path, "b", serde_json::json!({}), "fail");

        let log = std::fs::read_to_string(&path).expect("read audit log");
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "expected two JSONL lines, got {lines:?}");
        assert!(lines[0].contains(r#""op":"a""#));
        assert!(lines[0].contains(r#""result":"ok""#));
        assert!(lines[1].contains(r#""op":"b""#));
        assert!(lines[1].contains(r#""result":"fail""#));
    }

    #[test]
    fn record_to_creates_parent_directory_if_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("nested").join("dir").join("audit.log");

        record_to(&path, "x", serde_json::json!({}), "ok");

        assert!(path.exists(), "audit log not created: {}", path.display());
    }

    #[cfg(unix)]
    #[test]
    fn private_files_and_directories_are_owner_only() {
        use crate::cli::credential_store::{
            CredentialStore, OriginSource, StoreLocation, StoredToken,
        };
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let credentials = tmp.path().join("credentials").join("credentials.json");
        let log = tmp.path().join("audit").join(AUDIT_LOG_FILENAME);
        let store = CredentialStore::for_test(
            "https://connect.example",
            OriginSource::Command,
            None,
            Some(credentials.clone()),
        );
        let token = StoredToken {
            token_id: "fixture-id".into(),
            token: zeroize::Zeroizing::new("fixture-token".into()),
        };

        assert_eq!(
            store.save(&token, &|_| {}).unwrap(),
            StoreLocation::File(credentials.clone())
        );
        record_to(&log, "test.op", serde_json::json!({}), "ok");

        for path in [&credentials, &log] {
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(path), 0o600, "{}", path.display());
            assert_eq!(mode(path.parent().unwrap()), 0o700, "{}", path.display());
            fs::remove_file(path).unwrap();
            let target = path.with_extension("target");
            fs::write(&target, b"{}").unwrap();
            symlink(&target, path).unwrap();
        }

        assert!(store.save(&token, &|_| {}).is_err());
        record_to(&log, "test.op", serde_json::json!({}), "ok");
        for path in [&credentials, &log] {
            let target = path.with_extension("target");
            assert_eq!(fs::read_link(path).unwrap(), target);
            assert_eq!(fs::read(target).unwrap(), b"{}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn record_to_does_not_block_opening_an_audit_fifo() {
        use std::os::unix::fs::OpenOptionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("audit.log");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is a live, null-terminated path within the test directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (finished, done) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                record_to(&path, "x", serde_json::json!({}), "ok");
                finished.send(()).unwrap();
            });
            let result = done.recv_timeout(crate::constants::AUDIT_FIFO_TEST_WAIT);
            if result.is_err() {
                let _reader = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap();
                writer.join().unwrap();
            }
            result
        });

        assert_eq!(result, Ok(()), "audit logging waited for a FIFO reader");
    }

    // The writer persists caller-provided detail verbatim; callers own redaction.
    #[test]
    fn record_to_does_not_redact_callers_payload_so_callers_must_redact() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("audit.log");
        let raw_secret = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        record_to(
            &path,
            "test.canary",
            serde_json::json!({ "raw_token": raw_secret }),
            "ok",
        );

        let log = std::fs::read_to_string(&path).expect("read audit log");
        assert!(
            log.contains(raw_secret),
            "audit_log writes detail verbatim; if you change that contract, every existing call site needs auditing for redaction. log={log}"
        );
    }
}
