use std::process::Command;

const JOB: &str = "job_0123456789abcdef";

fn build_job() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sitecmd_cli"));
    command.env_clear().args(["autofix", "build-job", JOB]);
    command
}

#[test]
fn s2_build_refuses_a_connection_export_before_reading_artifacts() {
    let output = build_job()
        .env("SITECMD_CONNECTION_EXPORT", "fixture")
        .args([
            "--artifact-dir",
            "missing",
            "--result-dir",
            "missing-result",
            "--staged-sha256",
            &"0".repeat(64),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr.contains("refusing build-job with SITECMD_CONNECTION_EXPORT"),
        "{stderr}"
    );
    assert!(!stderr.contains("fixture"), "{stderr}");
}

#[test]
fn s2_build_refuses_missing_or_tampered_staged_input() {
    let staged = tempfile::tempdir().unwrap();
    let results = tempfile::tempdir().unwrap();
    for (contents, expected) in [
        (None, "staged.json could not be read"),
        (Some("{}"), "staged input digest does not match"),
    ] {
        if let Some(contents) = contents {
            std::fs::write(staged.path().join("staged.json"), contents).unwrap();
        }
        let output = build_job()
            .arg("--artifact-dir")
            .arg(staged.path())
            .arg("--result-dir")
            .arg(results.path())
            .args(["--staged-sha256", &"0".repeat(64)])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!results.path().join("build-result").exists());
    }
}
