use std::io::{BufRead, BufReader, Write};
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
fn init_with_a_url_stops_when_input_ends_before_confirmation() {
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
        stderr.starts_with("Site URL [https://example.com]: ")
            && stderr.contains(
                "Input ended before the URL was confirmed. Run sitecmd init <url> --yes."
            ),
        "{stderr}"
    );
    assert!(!directory.path().join(".sitecmd").exists());
}

#[test]
fn init_with_a_homepage_stops_when_input_ends_before_confirmation() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"homepage":"https://homepage.example"}"#,
    )
    .unwrap();
    let output = Command::new(cli_binary())
        .arg("init")
        .current_dir(directory.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.starts_with("Site URL [https://homepage.example]: ")
            && stderr.contains(
                "Input ended before the URL was confirmed. Run sitecmd init <url> --yes."
            ),
        "{stderr}"
    );
    assert!(!directory.path().join(".sitecmd").exists());
}

#[test]
fn init_falls_back_to_the_detected_name_when_name_input_ends() {
    for (input, url, prompts) in [
        ("\n", "https://example.com", 1),
        (
            "http://[\nhttps://replacement.example\n",
            "https://replacement.example",
            2,
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"detected-project"}"#,
        )
        .unwrap();
        let mut child = Command::new(cli_binary())
            .args(["init", "https://example.com"])
            .current_dir(directory.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();

        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            stderr.matches("Site URL [https://example.com]: ").count(),
            prompts,
            "{stderr}"
        );
        assert!(
            stderr.contains("Project name [detected-project]: "),
            "{stderr}"
        );
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.path().join(".sitecmd/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["url"], url);
        assert_eq!(config["name"], "detected-project");
    }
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
