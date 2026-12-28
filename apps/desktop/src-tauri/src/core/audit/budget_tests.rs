use super::{
    audit_observing_files, audit_with_interrupt_at, connected_audit_at, native_module_report,
    run_module_audit, AuditOptions,
};
use crate::constants::CODE_SCAN_MAX_TEXT_BYTES;
use sitecmd_engine_host::Interrupt;
use sitecmd_protocol::code_scan::CodeScanCoverageEntry;
use sitecmd_protocol::engine_abi::{Refusal, AUDIT_MAX_FILE_BYTES};
use std::fs;

#[test]
fn standin_production_audit_refuses_a_file_beyond_the_configured_text_budget() {
    let root = tempfile::tempdir().unwrap();
    let mut remaining = CODE_SCAN_MAX_TEXT_BYTES;
    for index in 0..remaining.div_ceil(AUDIT_MAX_FILE_BYTES) {
        let length = remaining.min(AUDIT_MAX_FILE_BYTES);
        let file = root.path().join(format!("input-{index:03}.rs"));
        fs::write(file, vec![b'\n'; length as usize]).unwrap();
        remaining -= length;
    }
    fs::write(root.path().join("z-over-budget.rs"), "x").unwrap();

    let mut bytes_sent = 0;
    let report =
        audit_observing_files(root.path(), |bytes| bytes_sent += bytes.len() as u64).unwrap();

    assert_eq!(bytes_sent, CODE_SCAN_MAX_TEXT_BYTES);
    let expected = [CodeScanCoverageEntry {
        relative_path: "z-over-budget.rs".into(),
        reason: Refusal::BudgetSpent,
    }];
    assert_eq!(report.coverage, expected, "audit_observing_files");

    let audit = audit_with_interrupt_at(root.path(), AuditOptions::default(), 0, &Interrupt::new());
    assert_eq!(audit.unwrap().coverage, expected, "audit_with_interrupt_at");
    let (_, report) = connected_audit_at(root.path(), 0).unwrap();
    assert_eq!(report.coverage, expected, "connected_audit_at");
}

#[test]
fn an_unreadable_index_makes_the_audit_incomplete() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("package.json"), "{}").unwrap();
    fs::write(root.path().join(".git"), "gitdir: missing\n").unwrap();
    fs::write(root.path().join(".gitignore"), "ignored.rs\n").unwrap();
    fs::write(root.path().join("ignored.rs"), "x").unwrap();

    let (_, report) = connected_audit_at(root.path(), 0).unwrap();
    let engine = sitecmd_engine_host::load().unwrap();
    assert!(report.coverage.contains(&CodeScanCoverageEntry {
        relative_path: ".git/index".into(),
        reason: Refusal::Unavailable,
    }));
    let coverage = crate::core::normalized_scan::code_coverage(engine.info(), &report);
    assert!(!coverage.successful);
}

#[cfg(unix)]
#[test]
fn a_file_with_a_path_too_long_to_name_stops_the_audit() {
    // Bug: A file whose path passed the display limit was left out without a word.
    let root = tempfile::tempdir().unwrap();
    let mut dir =
        cap_std::fs::Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
    // A colon keeps the path out of the listing, so the file is offered by its display path.
    let name = format!("a:{}", "b".repeat(240));
    for _ in 0..17 {
        dir.create_dir(&name).unwrap();
        dir = dir.open_dir(&name).unwrap();
    }
    dir.write("app.ts", "x").unwrap();
    let error = connected_audit_at(root.path(), 0).map(|_| ()).unwrap_err();
    assert!(error.to_string().contains("path"), "{error}");
}

#[test]
fn standin_module_session_uses_the_text_budget_left_after_preflight() {
    let root = tempfile::tempdir().unwrap();
    let settings = root.path().join("settings");
    fs::create_dir(&settings).unwrap();
    let env = "# Local configuration\n";
    fs::write(settings.join(".env"), env).unwrap();
    fs::write(root.path().join("app.rs"), "ab").unwrap();

    let (result, listing) = run_module_audit(
        root.path(),
        AuditOptions {
            inspect_local_databases: true,
        },
        0,
        &Interrupt::new(),
        env.len() as u64 + 1,
        &mut |_| {},
    )
    .unwrap();
    let report = native_module_report(result, &listing, 0).unwrap();

    assert!(report.coverage.contains(&CodeScanCoverageEntry {
        relative_path: "app.rs".into(),
        reason: Refusal::BudgetSpent,
    }));
}
