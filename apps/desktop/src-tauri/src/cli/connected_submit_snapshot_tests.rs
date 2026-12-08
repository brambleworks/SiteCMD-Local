use std::path::{Path, PathBuf};
use std::process::Command;

use super::{clean_checkout, live_submit_args, run_submit, through, SubmitArgs};
use crate::cli::connect::test_support::connect_observing_audit;

fn isolated_storage(test: &str) -> Option<PathBuf> {
    const CHILD: &str = "SITECMD_TEST_CONNECTED_STORAGE";
    if let Some(path) = std::env::var_os(CHILD) {
        return Some(path.into());
    }
    let root = tempfile::tempdir().unwrap();
    let (_, module) = module_path!().split_once("::").unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg(format!("{module}::{test}"))
        .arg("--nocapture")
        .env(CHILD, root.path())
        .env("HOME", root.path())
        .env("XDG_DATA_HOME", root.path())
        .env("LOCALAPPDATA", root.path())
        .env("TMPDIR", root.path())
        .env("TMP", root.path())
        .env("TEMP", root.path())
        .env_remove("SITECMD_DB_PATH")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    None
}

fn contains_file(root: &Path, name: &str) -> bool {
    std::fs::read_dir(root).unwrap().any(|entry| {
        let entry = entry.unwrap();
        entry.file_name() == name
            || (entry.file_type().unwrap().is_dir() && contains_file(&entry.path(), name))
    })
}

#[tokio::test]
async fn submit_creates_no_local_database() {
    let Some(storage) = isolated_storage("submit_creates_no_local_database") else {
        return;
    };
    let (_repo, root, head) = clean_checkout();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_SUBMIT_STORAGE",
        Some(root),
        &head,
    );
    run_submit(SubmitArgs {
        dry_run: true,
        ..args
    })
    .await
    .unwrap();
    assert!(
        !contains_file(&storage, "sitecmd.db"),
        "submit wrote sitecmd.db"
    );
}

#[tokio::test]
async fn submit_refuses_a_subfolder_path() {
    let (_repo, root, head) = clean_checkout();
    let subfolder = root.join("subfolder");
    std::fs::create_dir(&subfolder).unwrap();
    std::fs::copy(root.join("package.json"), subfolder.join("package.json")).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let args = live_submit_args(
        workspace.path(),
        "SITECMD_TEST_SUBMIT_SUBFOLDER",
        Some(subfolder),
        &head,
    );
    let result = run_submit(SubmitArgs {
        dry_run: true,
        ..args
    })
    .await;
    assert_eq!(
        result.map(|_| "submitted a subtree".to_string()),
        Err(
            "Run this from the repository root. The site's baseline covers the whole repository."
                .into()
        )
    );
}

#[tokio::test]
async fn connect_audit_creates_no_database() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let Some(storage) = isolated_storage("connect_audit_creates_no_database") else {
        return;
    };
    let created = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&created);
    let audit_storage = storage.clone();
    connect_observing_audit(move || {
        observed.store(contains_file(&audit_storage, "audit.db"), Ordering::Relaxed);
    })
    .await
    .unwrap();
    assert!(
        !created.load(Ordering::Relaxed),
        "connect wrote audit.db before requesting approval"
    );
    assert!(
        !contains_file(&storage, "audit.db"),
        "connect left audit.db"
    );
}

mod standin_coverage {
    use super::*;
    use serde_json::{json, Value};

    async fn submit_coverage(root: PathBuf, head: &str, variable_prefix: &str) -> Value {
        let workspace = tempfile::tempdir().unwrap();
        let args = SubmitArgs {
            dry_run: true,
            ..live_submit_args(workspace.path(), variable_prefix, Some(root), head)
        };
        let payload: Value = serde_json::from_str(&run_submit(args).await.unwrap()).unwrap();
        payload["snapshot"]["coverage"].clone()
    }

    #[tokio::test]
    async fn a_refused_file_makes_the_snapshot_incomplete() {
        let (_repo, root, head) = clean_checkout();
        std::fs::File::create(root.join("oversized.txt"))
            .unwrap()
            .set_len(sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES + 1)
            .unwrap();
        let coverage = submit_coverage(root, &head, "SITECMD_TEST_REFUSED_COVERAGE").await;
        assert_eq!(coverage["complete"], false, "{coverage}");
        assert_eq!(
            coverage["exceptions"],
            json!([{ "checks_not_run": coverage["checks"], "reason": "session_incomplete" }])
        );
    }

    #[tokio::test]
    async fn a_clean_audit_stays_complete() {
        let (_repo, root, head) = clean_checkout();
        let coverage = submit_coverage(root, &head, "SITECMD_TEST_CLEAN_COVERAGE").await;
        assert_eq!(coverage["complete"], true, "{coverage}");
        assert!(coverage.get("exceptions").is_none());
    }
}

mod standin_snapshots {
    use super::super::{run_submit_with, UNATTESTED_HEAD};
    use super::*;
    use crate::cli::connected::{run_gate_with, GateArgs};
    use crate::connected_service::test_double::respond_in_sequence;
    use serde_json::{json, Value};

    fn gate_args(args: &SubmitArgs) -> GateArgs {
        GateArgs {
            connection_export: args.connection_export.clone(),
            passphrase_env: args.passphrase_env.clone(),
            token_env: args.token_env.clone(),
            project_path: args.project_path.clone(),
            threshold: "high".into(),
            strict: false,
            outputs: None,
        }
    }

    fn passing_verdict() -> String {
        json!({
            "verdict": "pass",
            "threshold": "high",
            "counts": { "new": 0, "failing": 0, "warned": 0 },
            "new_findings": [],
            "warnings": [],
        })
        .to_string()
    }

    #[tokio::test]
    async fn submit_and_gate_encode_the_same_occurrences() {
        let (_repo, root, head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = SubmitArgs {
            dry_run: true,
            ..live_submit_args(
                workspace.path(),
                "SITECMD_TEST_SNAPSHOT_PARITY",
                Some(root),
                &head,
            )
        };
        let gate = gate_args(&args);
        let (origin, captured) = respond_in_sequence(vec![(passing_verdict(), "200 OK")]).await;
        let submit_payload: Value = serde_json::from_str(&run_submit(args).await.unwrap()).unwrap();
        assert_eq!(
            run_gate_with(gate, through(&origin), &mut std::io::sink())
                .await
                .unwrap()
                .0,
            0
        );
        let requests = captured.await.unwrap();
        let gate_payload: Value =
            serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
        let occurrences = |payload: Value| {
            let mut occurrences: Vec<_> = payload["snapshot"]["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .map(|occurrence| {
                    json!([
                        occurrence["check"],
                        occurrence["location_hash"],
                        occurrence["instance_count"],
                        occurrence["severity"],
                        occurrence["confidence"],
                    ])
                    .to_string()
                })
                .collect();
            occurrences.sort_unstable();
            occurrences
        };
        let submitted = occurrences(submit_payload);
        assert!(!submitted.is_empty(), "fixture must produce findings");
        assert_eq!(submitted, occurrences(gate_payload));
    }

    async fn submit_and_gate_stderr(args: SubmitArgs, complete: bool) -> (String, String) {
        let gate = gate_args(&args);
        let (origin, captured) = respond_in_sequence(vec![
            (UNATTESTED_HEAD.into(), "200 OK"),
            (UNATTESTED_HEAD.into(), "200 OK"),
            ("{}".into(), "200 OK"),
            (passing_verdict(), "200 OK"),
        ])
        .await;
        let mut submit_stderr = Vec::new();
        run_submit_with(args, through(&origin), &mut submit_stderr)
            .await
            .unwrap();
        let mut gate_stderr = Vec::new();
        assert_eq!(
            run_gate_with(gate, through(&origin), &mut gate_stderr)
                .await
                .unwrap()
                .0,
            0
        );
        let requests = captured.await.unwrap();
        for request in &requests[2..] {
            assert!(!request.contains("oversized.txt"));
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["snapshot"]["coverage"]["complete"], complete);
        }
        (
            String::from_utf8(submit_stderr).unwrap(),
            String::from_utf8(gate_stderr).unwrap(),
        )
    }

    #[tokio::test]
    async fn submit_and_gate_warn_when_coverage_is_incomplete() {
        let (_repo, root, head) = clean_checkout();
        std::fs::File::create(root.join("oversized.txt"))
            .unwrap()
            .set_len(sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES + 1)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let args = live_submit_args(
            workspace.path(),
            "SITECMD_TEST_INCOMPLETE_NOTICE",
            Some(root),
            &head,
        );
        let (submit, gate) = submit_and_gate_stderr(args, false).await;
        let expected = "Code Scan skipped 1 files (file exceeds the size limit (1)), so SiteCMD can't confirm fixes in them. Run sitecmd audit --format json to list them.\n";
        assert_eq!(submit, expected);
        assert_eq!(gate, expected);
    }

    #[tokio::test]
    async fn complete_coverage_prints_no_skipped_file_notice() {
        let (_repo, root, head) = clean_checkout();
        let workspace = tempfile::tempdir().unwrap();
        let args = live_submit_args(
            workspace.path(),
            "SITECMD_TEST_COMPLETE_NOTICE",
            Some(root),
            &head,
        );
        let (submit, gate) = submit_and_gate_stderr(args, true).await;
        assert!(submit.is_empty(), "{submit}");
        assert!(gate.is_empty(), "{gate}");
    }
}
