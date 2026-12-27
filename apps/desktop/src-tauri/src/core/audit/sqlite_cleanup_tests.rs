use crate::core::database_snapshot::{
    inspect_local_sqlite_file_with_hook, inspection_deadline, DrizzleMigrations,
};
use rusqlite::Connection;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MODE: &str = "SITECMD_TEST_SQLITE_INSPECTION_MODE";
const PROJECT: &str = "SITECMD_TEST_SQLITE_INSPECTION_PROJECT";

fn project() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    Connection::open(root.path().join("local.db"))
        .unwrap()
        .execute_batch("CREATE TABLE users (email TEXT);")
        .unwrap();
    root
}

fn run_inspection(test: &str, scratch: &Path, root: &Path, mode: &str) -> Output {
    let (_, module) = module_path!().split_once("::").unwrap();
    let executable = std::env::current_exe().unwrap();
    let mut command = if mode == "ignored-hangup" {
        let mut shell = Command::new("sh");
        shell
            .args(["-c", "trap '' HUP; exec \"$@\"", "sh"])
            .arg(executable);
        shell
    } else {
        Command::new(executable)
    };
    command
        .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
        .env(MODE, mode)
        .env(PROJECT, root)
        .env("TMPDIR", scratch)
        .output()
        .unwrap()
}

fn inspect_in_child(mode: &str) {
    let root = PathBuf::from(std::env::var_os(PROJECT).unwrap());
    let listing = crate::core::project_listing::list_project(&root).unwrap();
    let interrupt = crate::cli::audit_interrupt::install().unwrap();
    let signal = match mode {
        "terminate" => Some(libc::SIGTERM),
        "hangup" => Some(libc::SIGHUP),
        "kill" => Some(libc::SIGKILL),
        "finish" | "ignored-hangup" | "unsafe-temp" => None,
        _ => panic!("unknown test mode"),
    };
    let inspect = || {
        inspect_local_sqlite_file_with_hook(
            &listing,
            Path::new("local.db"),
            &DrizzleMigrations::default(),
            inspection_deadline(None),
            || {
                println!("SQLite main copy exists");
                if let Some(signal) = signal {
                    // SAFETY: The subprocess sends a selected Unix signal to itself.
                    assert_eq!(unsafe { libc::raise(signal) }, 0);
                    assert!(interrupt.is_triggered());
                }
                if mode == "ignored-hangup" {
                    // SAFETY: The subprocess sends SIGHUP to itself.
                    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
                    assert!(!interrupt.is_triggered());
                }
            },
        )
    };
    let snapshot = inspect();
    if signal.is_some() {
        crate::cli::audit_interrupt::reraise_received_signal();
    } else if mode == "unsafe-temp" {
        assert!(snapshot.is_none());
        assert!(inspect().is_none());
    } else {
        assert!(snapshot.is_some());
    }
}

#[test]
fn inherited_ignored_hangup_does_not_cancel_sqlite_inspection() {
    if let Ok(mode) = std::env::var(MODE) {
        inspect_in_child(&mode);
        return;
    }
    let root = project();
    let scratch = tempfile::tempdir().unwrap();
    let output = run_inspection(
        "inherited_ignored_hangup_does_not_cancel_sqlite_inspection",
        scratch.path(),
        root.path(),
        "ignored-hangup",
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("SQLite main copy exists"));
    assert!(scratch.path().read_dir().unwrap().next().is_none());
}

#[test]
fn unsafe_temp_permissions_report_one_sqlite_skip_without_the_path() {
    if let Ok(mode) = std::env::var(MODE) {
        inspect_in_child(&mode);
        return;
    }
    let root = project();
    let scratch = tempfile::Builder::new()
        .prefix("private-temp-fixture-")
        .tempdir()
        .unwrap();
    std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    let output = run_inspection(
        "unsafe_temp_permissions_report_one_sqlite_skip_without_the_path",
        scratch.path(),
        root.path(),
        "unsafe-temp",
    );
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let notice = "SQLite inspection was skipped because the temporary directory is writable by other users and doesn't have the sticky bit set.";
    assert_eq!(stderr.lines().collect::<Vec<_>>(), [notice]);
    assert!(scratch.path().read_dir().unwrap().next().is_none());
}

#[test]
fn terminating_sqlite_inspection_removes_the_copy() {
    if let Ok(mode) = std::env::var(MODE) {
        inspect_in_child(&mode);
        return;
    }
    let root = project();
    for (mode, signal) in [("terminate", libc::SIGTERM), ("hangup", libc::SIGHUP)] {
        let scratch = tempfile::tempdir().unwrap();
        let after = run_inspection(
            "terminating_sqlite_inspection_removes_the_copy",
            scratch.path(),
            root.path(),
            mode,
        );
        assert_eq!(after.status.signal(), Some(signal), "{after:?}");
        assert!(String::from_utf8_lossy(&after.stdout).contains("SQLite main copy exists"));
        assert!(
            scratch.path().read_dir().unwrap().next().is_none(),
            "{mode} left a database copy in the temporary directory"
        );
    }
}

#[test]
fn sqlite_inspection_reaps_a_killed_snapshot_and_keeps_unrelated_directories() {
    if let Ok(mode) = std::env::var(MODE) {
        inspect_in_child(&mode);
        return;
    }
    let root = project();
    let scratch = tempfile::tempdir().unwrap();
    let inspect = |mode| {
        run_inspection(
            "sqlite_inspection_reaps_a_killed_snapshot_and_keeps_unrelated_directories",
            scratch.path(),
            root.path(),
            mode,
        )
    };
    let killed = inspect("kill");
    assert_eq!(killed.status.signal(), Some(libc::SIGKILL), "{killed:?}");
    assert!(String::from_utf8_lossy(&killed.stdout).contains("SQLite main copy exists"));
    let stale = scratch.path().read_dir().unwrap().next().unwrap().unwrap();
    let unrelated = scratch.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    let stale_name = stale.file_name();
    let (prefix, _) = stale_name.to_str().unwrap().rsplit_once('-').unwrap();
    let unmarked = scratch.path().join(format!("{prefix}-unmarked1234"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&unmarked)
        .unwrap();
    let counterfeit_name = format!("{prefix}-counterfeit0");
    let counterfeit = scratch.path().join(&counterfeit_name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&counterfeit)
        .unwrap();
    std::fs::write(counterfeit.join("owner"), counterfeit_name).unwrap();
    std::fs::create_dir(counterfeit.join("data")).unwrap();
    let untouched = counterfeit.join("data/user.txt");
    std::fs::write(&untouched, "unrelated contents").unwrap();
    let link = scratch.path().join(format!("{prefix}-symlink12345"));
    symlink(&unrelated, &link).unwrap();
    let live_name = format!("sitecmd-sqlite-v1-{}-currentowner", std::process::id());
    let live = scratch.path().join(&live_name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&live)
        .unwrap();
    std::fs::write(live.join("owner"), live_name).unwrap();
    let live_lease = std::fs::File::options()
        .read(true)
        .write(true)
        .open(live.join("owner"))
        .unwrap();
    live_lease.try_lock().unwrap();
    std::fs::create_dir(live.join("data")).unwrap();
    let live_copy = live.join("data/copy-123456789012");
    std::fs::write(&live_copy, "active inspection fixture").unwrap();
    let finished = inspect("finish");
    assert!(finished.status.success(), "{finished:?}");
    assert!(String::from_utf8_lossy(&finished.stdout).contains("1 passed"));
    assert!(
        !stale.path().exists(),
        "SQLite copy survived the next inspection"
    );
    assert!(stale
        .file_name()
        .to_string_lossy()
        .starts_with("sitecmd-sqlite-v1-"));
    assert!(unrelated.is_dir());
    assert!(unmarked.is_dir());
    assert!(link.is_symlink());
    assert!(live_copy.is_file());
    assert_eq!(
        std::fs::read_to_string(&untouched).unwrap(),
        "unrelated contents"
    );
}

#[test]
fn sqlite_inspection_reaps_an_unlocked_snapshot_with_a_reused_pid() {
    if let Ok(mode) = std::env::var(MODE) {
        inspect_in_child(&mode);
        return;
    }
    let root = project();
    let scratch = tempfile::tempdir().unwrap();
    let name = format!("sitecmd-sqlite-v1-{}-reusedowner0", std::process::id());
    let stale = scratch.path().join(&name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stale)
        .unwrap();
    std::fs::write(stale.join("owner"), name).unwrap();
    std::fs::create_dir(stale.join("data")).unwrap();
    std::fs::write(stale.join("data/copy-123456789012"), "stale copy fixture").unwrap();
    let output = run_inspection(
        "sqlite_inspection_reaps_an_unlocked_snapshot_with_a_reused_pid",
        scratch.path(),
        root.path(),
        "finish",
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("SQLite main copy exists"));
    assert!(!stale.exists());
}
