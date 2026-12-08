use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::cli_binary;

#[test]
fn init_stops_at_end_of_input() {
    let directory = tempfile::tempdir().unwrap();
    let mut child = Command::new(cli_binary())
        .arg("init")
        .current_dir(directory.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stderr = String::new();
    let mut diagnostics = BufReader::new(child.stderr.take().unwrap());
    diagnostics.read_line(&mut stderr).unwrap();
    let stopped_at_eof = stderr.contains("No URL given. Run sitecmd init <url> --yes.");
    if !stopped_at_eof {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();

    assert!(stopped_at_eof, "unexpected init diagnostic: {stderr:?}");
    assert_eq!(status.code(), Some(2), "{stderr}");
}

#[test]
fn init_with_a_url_reports_missing_project_name_input_instead_of_missing_url() {
    let directory = tempfile::tempdir().unwrap();
    let output = Command::new(cli_binary())
        .args(["init", "https://example.com"])
        .current_dir(directory.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("No project name given. Run sitecmd init <url> --yes."),
        "{stderr}"
    );
    assert!(!directory.path().join(".sitecmd").exists());
}

#[cfg(unix)]
#[test]
fn non_unicode_argument_is_a_usage_error() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let output = Command::new(cli_binary())
        .args(["init", "--name"])
        .arg(OsStr::from_bytes(b"\xff"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("arguments must be valid Unicode"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn closed_stdout_exits_without_a_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);

    let output = Command::new(cli_binary())
        .args(["rules", "--format", "json"])
        .stdout(Stdio::from(writer))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(output.status.code(), None, "{}: {stderr}", output.status);
}
