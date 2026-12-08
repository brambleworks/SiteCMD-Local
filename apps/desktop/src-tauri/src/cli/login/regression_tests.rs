use super::test_support::ConnectDouble;
use super::tests::{assert_private, fixture, stored};
use super::*;
use crate::cli::credential_store::test_support::seed_pair;
use std::sync::Arc;

#[tokio::test]
async fn login_logout_environment_is_never_revoked_for_command_or_build_sources() {
    // Bug: logout can consume the shell bearer or omit W39 when the environment-presence check is flipped.
    const CHILD: &str = "SITECMD_LOGOUT_REGRESSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::login::regression_tests::login_logout_environment_is_never_revoked_for_command_or_build_sources"])
            .env(CHILD, "1").env("SITECMD_TOKEN", "environment-bearer").output().unwrap();
        assert!(result.status.success(), "logout subprocess failed");
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
        return;
    }
    for source in [OriginSource::Command, OriginSource::Build] {
        for seeded in [false, true] {
            let double =
                ConnectDouble::serve(vec![(String::new(), "204 No Content"); 3], None, &[]).await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("credentials.json");
            let store = Arc::new(CredentialStore::for_test(
                &double.origin,
                source,
                None,
                Some(path.clone()),
            ));
            if seeded {
                store.save(&stored("old-bearer"), &|_| {}).unwrap();
            }
            let mut stderr = Vec::new();
            let output = logout_with(&double.origin, &store, &mut stderr)
                .await
                .unwrap();
            let requests = double.captured.await.unwrap();
            assert_eq!(requests.len(), usize::from(seeded));
            assert!(
                requests
                    .iter()
                    .all(|request| !request.contains("environment-bearer")),
                "logout presented the environment bearer"
            );
            if seeded {
                assert!(
                    requests[0]
                        .to_lowercase()
                        .contains("authorization: bearer old-bearer"),
                    "logout used the wrong stored bearer"
                );
                assert_eq!(
                    output,
                    format!(
                        "Signed out. The token is revoked and removed from {}.",
                        path.display()
                    )
                );
            } else {
                assert_eq!(output, "No SiteCMD sign-in is saved on this computer.");
            }
            assert!(store.read_stored_all().unwrap().is_empty());
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!("{ENVIRONMENT_NOTICE}\n")
            );
        }
    }
}

#[tokio::test]
async fn login_keychain_commit_survives_file_cleanup_failure() {
    // Bug: a committed keychain save can be mistaken for failure, revoking N and forgetting K1.
    let double = ConnectDouble::serve(
        vec![
            fixture("issued"),
            fixture("login"),
            (String::new(), "204 No Content"),
            (String::new(), "204 No Content"),
        ],
        None,
        &["old-bearer", "file-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = seed_pair(&double.origin, &dir.path().join("credentials.json"));
    store
        .test_faults
        .cleanup
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut stderr = Vec::new();
    let output = login_with(&double.origin, &store, &mut stderr, |_| Box::pin(async {})).await;
    let requests = double.captured.await.unwrap();
    assert!(output.is_ok(), "keychain commit was reported as failure");
    assert_eq!(requests.len(), 4);
    assert!(
        requests[2..]
            .iter()
            .all(|request| !request.contains("Bearer sitecmd_pat_FIXTURE")),
        "new token was revoked after its successful save"
    );
    for bearer in ["old-bearer", "file-bearer"] {
        assert!(
            requests[2..]
                .iter()
                .any(|request| request.contains(&format!("Bearer {bearer}"))),
            "earlier token was not retired"
        );
    }
    assert!(
        store.read_stored().unwrap().unwrap().token.as_str() == "sitecmd_pat_FIXTURE",
        "committed token was shadowed"
    );
    assert_eq!(double.live.lock().unwrap().len(), 1);
    assert!(String::from_utf8(stderr)
        .unwrap()
        .contains("Revoked this computer's earlier SiteCMD token."));
}

#[tokio::test]
async fn login_fallback_retires_keychain_entry_and_newest_file_wins_when_delete_fails() {
    // Bug: an inaccessible keychain write can leave a revoked keychain bearer shadowing the live file token.
    for failed_delete in [false, true] {
        let double = ConnectDouble::serve(
            vec![
                fixture("issued"),
                fixture("login"),
                (String::new(), "204 No Content"),
                (String::new(), "204 No Content"),
            ],
            None,
            &["old-bearer", "file-bearer"],
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.json");
        let store = seed_pair(&double.origin, &path);
        store
            .test_faults
            .keyring_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        store
            .test_faults
            .keyring_delete
            .store(failed_delete, std::sync::atomic::Ordering::SeqCst);
        let output = login_with(&double.origin, &store, &mut Vec::new(), |_| {
            Box::pin(async {})
        })
        .await
        .unwrap();
        assert!(output.contains(path.to_str().unwrap()));
        let requests = double.captured.await.unwrap();
        assert_eq!(requests.len(), 4);
        for bearer in ["old-bearer", "file-bearer"] {
            assert!(
                requests[2..]
                    .iter()
                    .any(|request| request.contains(&format!("Bearer {bearer}"))),
                "fallback did not retire an earlier bearer"
            );
        }
        assert_eq!(double.live.lock().unwrap().len(), 1);
        assert!(
            store.read_stored().unwrap().unwrap().token.as_str() == "sitecmd_pat_FIXTURE",
            "revoked keychain bearer shadows the live fallback"
        );
        let reopened = store.reopen_for_test();
        assert_eq!(
            reopened.read_stored_all().unwrap().len(),
            if failed_delete { 2 } else { 1 }
        );
        assert!(
            reopened.read_stored().unwrap().unwrap().token.as_str() == "sitecmd_pat_FIXTURE",
            "newest-token selection was not persisted"
        );
    }
}

#[tokio::test]
async fn login_keychain_copy_and_pair_revocations_are_printed() {
    // Bug: login can strand a file token or print the file-only privacy suffix for a keychain save.
    let mut named = fixture("login");
    let mut body: serde_json::Value = serde_json::from_str(&named.0).unwrap();
    body["account_name"] = "Example account".into();
    named.0 = body.to_string();
    let double = ConnectDouble::serve(
        vec![
            fixture("issued"),
            named,
            (String::new(), "204 No Content"),
            (String::new(), "204 No Content"),
        ],
        None,
        &["old-bearer", "file-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = seed_pair(&double.origin, &dir.path().join("credentials.json"));
    let output = login_with(&double.origin, &store, &mut Vec::new(), |_| {
        Box::pin(async {})
    })
    .await
    .unwrap();
    assert_eq!(
        output,
        "Signed in to Example account. The token is saved in your system's keychain."
    );
    let requests = double.captured.await.unwrap();
    assert_eq!(requests.len(), 4);
    for bearer in ["old-bearer", "file-bearer"] {
        assert!(
            requests[2..]
                .iter()
                .any(|request| request.contains(&format!("Bearer {bearer}"))),
            "a discarded store bearer was not revoked"
        );
    }
    assert_private(&output);
}

#[tokio::test]
async fn login_logout_names_every_store_that_held_a_token() {
    // Bug: logout can claim cleanup from only one of the stores that held a bearer.
    let double = ConnectDouble::serve(
        vec![(String::new(), "204 No Content"); 2],
        None,
        &["old-bearer", "file-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let store = seed_pair(&double.origin, &path);
    let output = logout_with(&double.origin, &store, &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(
        output,
        format!(
            "Signed out. The token is revoked and removed from your system's keychain and {}.",
            path.display()
        )
    );
    let requests = double.captured.await.unwrap();
    assert_eq!(requests.len(), 2);
    for bearer in ["old-bearer", "file-bearer"] {
        assert!(
            requests
                .iter()
                .any(|request| request.contains(&format!("Bearer {bearer}"))),
            "stored bearer was not revoked"
        );
    }
    assert!(store.read_stored_all().unwrap().is_empty());
}

#[tokio::test]
async fn logout_retires_the_file_token_when_the_keychain_is_locked() {
    let double = ConnectDouble::serve(
        vec![(String::new(), "204 No Content")],
        None,
        &["old-bearer", "file-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let store = seed_pair(&double.origin, &path);
    store.lock_keychain_on_next_access();

    let result = logout_with(&double.origin, &store, &mut Vec::new()).await;

    assert!(
        !path.exists(),
        "logout left the readable file credential on disk"
    );
    let requests = double.captured.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("Bearer file-bearer"));
    assert_eq!(*double.live.lock().unwrap(), ["old-bearer".into()].into());
    assert_eq!(
        store.read_stored().unwrap().unwrap().token.as_str(),
        "old-bearer"
    );
    let error = result.unwrap_err();
    assert!(error.contains(&format!(
        "Signed out. The token is revoked and removed from {}.",
        path.display()
    )));
    assert!(error.contains("Unlock it and run sitecmd logout again."));
}

#[tokio::test]
async fn logout_reports_one_retry_when_the_keychain_locks_after_revocation_starts() {
    use std::sync::OnceLock;

    let locking = Arc::new(OnceLock::<Arc<CredentialStore>>::new());
    let lock_on_revoke = Arc::clone(&locking);
    let double = ConnectDouble::serve_with_delete_hook(
        vec![(String::new(), "204 No Content")],
        Arc::new(move || lock_on_revoke.get().unwrap().lock_keychain_on_next_access()),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CredentialStore::for_test(
        &double.origin,
        OriginSource::Command,
        Some(keyring_core::mock::Store::new().unwrap()),
        Some(dir.path().join("credentials.json")),
    ));
    store.save(&stored("old-bearer"), &|_| {}).unwrap();
    assert!(locking.set(Arc::clone(&store)).is_ok());

    let error = logout_with(&double.origin, &store, &mut Vec::new())
        .await
        .unwrap_err();

    assert_eq!(error.matches("sitecmd logout").count(), 1, "{error}");
    assert!(
        error.contains("Unlock it") && error.contains("The token was revoked"),
        "{error}"
    );
    assert!(store.read_stored().unwrap().is_some());
    assert_eq!(double.captured.await.unwrap().len(), 1);
    assert!(double.live.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_preserves_the_bearer_saved_while_revoking_an_older_one() {
    use std::sync::OnceLock;

    for use_keychain in [false, true] {
        let saving = Arc::new(OnceLock::<CredentialStore>::new());
        let save_on_revoke = Arc::clone(&saving);
        let double = ConnectDouble::serve_with_delete_hook(
            vec![(String::new(), "204 No Content")],
            Arc::new(move || {
                save_on_revoke
                    .get()
                    .unwrap()
                    .save(&stored("new-bearer"), &|_| {})
                    .unwrap();
            }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let backend = use_keychain.then(|| keyring_core::mock::Store::new().unwrap() as _);
        let store = Arc::new(CredentialStore::for_test(
            &double.origin,
            OriginSource::Command,
            backend,
            Some(dir.path().join("credentials.json")),
        ));
        store.save(&stored("old-bearer"), &|_| {}).unwrap();
        assert!(saving.set(store.reopen_for_test()).is_ok());
        double.live.lock().unwrap().insert("new-bearer".into());

        let result = logout_with(&double.origin, &store, &mut Vec::new()).await;

        let bearer = store.read_stored().unwrap().map(|token| token.token);
        assert_eq!(
            bearer.as_deref().map(String::as_str),
            Some("new-bearer"),
            "logout deleted the replacement bearer with keychain={use_keychain}"
        );
        let requests = double.captured.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("Bearer old-bearer"));
        assert_eq!(*double.live.lock().unwrap(), ["new-bearer".into()].into());
        let output = result.unwrap();
        assert!(output.contains("newer SiteCMD sign-in") && output.contains("was kept"));
        assert!(!output.contains("new-bearer"));
    }
}

#[tokio::test]
async fn logout_removes_the_keychain_bearer_without_a_configured_storage_directory() {
    let double = ConnectDouble::serve(
        vec![(String::new(), "204 No Content")],
        None,
        &["old-bearer"],
    )
    .await;
    let store = Arc::new(CredentialStore::for_test(
        &double.origin,
        OriginSource::Command,
        Some(keyring_core::mock::Store::new().unwrap()),
        None,
    ));
    store.save(&stored("old-bearer"), &|_| {}).unwrap();

    let result = logout_with(&double.origin, &store, &mut Vec::new()).await;

    assert_eq!(
        result.unwrap(),
        "Signed out. The token is revoked and removed from your system's keychain."
    );
    assert!(store.read_stored().unwrap().is_none());
    assert_eq!(double.captured.await.unwrap().len(), 1);
    assert!(double.live.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_reports_revocation_and_retry_when_the_credential_lock_fails() {
    let double = ConnectDouble::serve(
        vec![(String::new(), "204 No Content")],
        None,
        &["old-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CredentialStore::for_test(
        &double.origin,
        OriginSource::Command,
        None,
        Some(dir.path().join("credentials.json")),
    ));
    store.save(&stored("old-bearer"), &|_| {}).unwrap();
    let lock = dir.path().join("credentials.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(lock).unwrap();

    let error = logout_with(&double.origin, &store, &mut Vec::new())
        .await
        .unwrap_err();

    assert!(double.live.lock().unwrap().is_empty());
    assert!(store.read_stored().unwrap().is_some());
    assert!(error.contains("The token was revoked"), "{error}");
    assert!(
        error.contains("Run sitecmd logout again to remove the local copy"),
        "{error}"
    );
    assert_eq!(double.captured.await.unwrap().len(), 1);
}

#[tokio::test]
async fn logout_prints_one_retry_when_multiple_revoked_copies_cannot_be_removed() {
    let double = ConnectDouble::serve(
        vec![(String::new(), "204 No Content"); 2],
        None,
        &["old-bearer", "file-bearer"],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let store = seed_pair(&double.origin, &path);
    let lock = dir.path().join("credentials.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(lock).unwrap();

    let error = logout_with(&double.origin, &store, &mut Vec::new())
        .await
        .unwrap_err();

    assert_eq!(
        error.matches("Run sitecmd logout again").count(),
        1,
        "{error}"
    );
    assert_eq!(double.captured.await.unwrap().len(), 2);
    assert!(double.live.lock().unwrap().is_empty());
    assert_eq!(store.read_stored_all().unwrap().len(), 2);
}

#[test]
fn login_audit_entry_is_written_before_return() {
    const CHILD: &str = "SITECMD_LOGIN_AUDIT_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli::login::regression_tests::login_audit_entry_is_written_before_return",
            ])
            .env(CHILD, "1")
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .env("LOCALAPPDATA", dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, hold) = std::sync::mpsc::channel();
    let blocking_task = runtime.spawn_blocking(move || hold.recv().unwrap());
    let (result, log) = runtime.block_on(async {
        let double = ConnectDouble::serve(vec![fixture("secrets-unavailable")], None, &[]).await;
        let result = run_login(LoginArgs {
            connect_origin: Some(double.origin),
        })
        .await;
        let path = crate::app_identity::default_storage_dir()
            .unwrap()
            .join("audit.log");
        let log = std::fs::read_to_string(path);
        assert_eq!(double.captured.await.unwrap().len(), 1);
        (result, log)
    });
    release.send(()).unwrap();
    runtime.block_on(blocking_task).unwrap();

    assert_eq!(
        result.unwrap_err(),
        "could not request a SiteCMD sign-in code"
    );
    let entry: serde_json::Value =
        serde_json::from_str(&log.expect("login returned before its audit entry was written"))
            .unwrap();
    assert_eq!(entry["op"], "cli_login");
    assert_eq!(entry["result"], "error");
}

#[derive(Clone)]
struct RefusesWithEarlier(Arc<CredentialStore>);
impl LoginStore for RefusesWithEarlier {
    fn tokens(&self) -> Result<Vec<StoredToken>, String> {
        self.0.read_stored_all()
    }
    fn save(
        &self,
        _: &StoredToken,
        _on_commit: &dyn Fn(&StoreLocation),
    ) -> Result<StoreLocation, String> {
        Err("could not save to the system credential store".into())
    }
    fn remove_stored_location(
        &self,
        _: &StoreLocation,
        _: &StoredToken,
    ) -> Result<Removal, String> {
        panic!("earlier token must remain stored")
    }
}

#[tokio::test]
async fn login_failed_save_preserves_earlier_tokens_and_reports_the_store_reason() {
    // Bug: failed persistence can revoke the earlier sign-in or hide failed-cleanup recovery.
    for failed_revoke in [false, true] {
        let response = if failed_revoke {
            fixture("secrets-unavailable")
        } else {
            (String::new(), "204 No Content")
        };
        let double = ConnectDouble::serve(
            vec![fixture("issued"), fixture("login"), response],
            None,
            &["old-bearer", "file-bearer"],
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let concrete = seed_pair(&double.origin, &dir.path().join("credentials.json"));
        let error = login_with(
            &double.origin,
            &RefusesWithEarlier(concrete.clone()),
            &mut Vec::new(),
            |_| Box::pin(async {}),
        )
        .await
        .unwrap_err();
        if failed_revoke {
            assert_eq!(error, "Couldn't sign you in, because this computer couldn't save your sign-in. Delete the newest token on your account's Personal tokens page, then run `sitecmd login` again.");
        } else {
            assert_eq!(error, "could not save to the system credential store");
        }
        assert_eq!(failure_exit_code(&error), 2);
        assert!(
            concrete.read_stored_all().unwrap().len() == 2,
            "failed save changed the earlier sign-in"
        );
        let requests = double.captured.await.unwrap();
        assert_eq!(requests.len(), 3);
        assert!(
            requests[2].contains("Bearer sitecmd_pat_FIXTURE"),
            "cleanup did not use the minted bearer"
        );
        assert!(
            requests[2..]
                .iter()
                .all(|request| !request.contains("Bearer old-bearer")
                    && !request.contains("Bearer file-bearer")),
            "failed save revoked the earlier token"
        );
    }
}

#[test]
fn login_blank_environment_falls_back_and_preserves_source() {
    // Bug: a blank origin can suppress fallback, lose its source or pass without executing its subprocess.
    const CHILD: &str = "SITECMD_LOGIN_BLANK_ORIGIN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let actual = connect_origin(None);
        match option_env!("SITECMD_CONNECTED_ENDPOINT") {
            Some(_) => assert!(actual.unwrap().1 == OriginSource::Build),
            None => assert_eq!(actual.err().unwrap(), NO_ORIGIN),
        }
        std::env::set_var("SITECMD_CONNECT_ORIGIN", "https://env.example");
        let (origin, source) = connect_origin(None).unwrap();
        assert_eq!(origin, "https://env.example");
        assert!(source == OriginSource::Environment);
        let (origin, source) = connect_origin(Some("https://flag.example")).unwrap();
        assert_eq!(origin, "https://flag.example");
        assert!(source == OriginSource::Command);
        return;
    }
    let (origin, source) =
        resolve_origin(None, Some(" \t"), Some("https://build.example"), false).unwrap();
    assert_eq!(origin, "https://build.example");
    assert!(source == OriginSource::Build);
    for value in ["", " \t\n"] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::login::regression_tests::login_blank_environment_falls_back_and_preserves_source"])
            .env(CHILD, "1").env("SITECMD_CONNECT_ORIGIN", value).output().unwrap();
        assert!(result.status.success(), "blank-origin subprocess failed");
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "blank-origin subprocess did not execute its test"
        );
    }
}

#[tokio::test]
async fn login_dotted_origin_is_found_and_revoked_by_undotted_relogin() {
    // Bug: a DNS trailing dot can create a second stored identity and leave a live forgotten token.
    let mut next = fixture("login");
    let mut body: serde_json::Value = serde_json::from_str(&next.0).unwrap();
    body["token"] = "next-bearer".into();
    next.0 = body.to_string();
    let double = ConnectDouble::serve(
        vec![
            fixture("issued"),
            fixture("login"),
            fixture("issued"),
            next,
            (String::new(), "204 No Content"),
        ],
        None,
        &[],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    for (index, host) in ["localhost.", "localhost"].iter().enumerate() {
        let origin = double.origin.replace("127.0.0.1", host);
        let store = Arc::new(CredentialStore::for_test(
            &origin,
            OriginSource::Command,
            None,
            Some(path.clone()),
        ));
        let mut stderr = Vec::new();
        let result = login_with(&origin, &store, &mut stderr, |_| Box::pin(async {})).await;
        assert!(result.is_ok(), "canonical local origin was refused");
        if index == 1 {
            assert!(String::from_utf8(stderr)
                .unwrap()
                .contains("Revoked this computer's earlier SiteCMD token."));
        }
    }
    let requests = double.captured.await.unwrap();
    assert_eq!(requests.len(), 5);
    assert!(
        requests[4].contains("Bearer sitecmd_pat_FIXTURE"),
        "dotted login was not retired"
    );
    assert_eq!(double.live.lock().unwrap().len(), 1);
}
