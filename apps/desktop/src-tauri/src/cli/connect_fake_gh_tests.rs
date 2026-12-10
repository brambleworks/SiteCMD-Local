use super::*;
use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;

struct FakeGh(tempfile::TempDir);

impl FakeGh {
    fn new(auth: u8, key: u8, ci: u8, connection: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("gh");
        let script = format!(
            r#"#!/bin/sh
log="${{0%/*}}/calls"
printf '%s\n' "$1" >> "$log"
test -z "${{SITECMD_CI_TOKEN+x}}${{SITECMD_CONNECTION+x}}" || exit 90
case "$1" in
auth)
    test "$*" = "auth status --hostname github.com" || exit 91
    if test {auth} -ne 0; then printf '%s\n' 'gh: not signed in' >&2; fi
    exit {auth}
    ;;
api)
    test "$*" = "api repos/example-org/example-site/actions/secrets/public-key" || exit 92
    if test {key} -ne 0; then printf '%s\n' 'gh: HTTP 403 Forbidden' >&2; fi
    exit {key}
    ;;
secret)
    test "$#" -eq 5 && test "$2" = set && test "$4" = --repo &&
        test "$5" = example-org/example-site || exit 93
    IFS= read -r value || :
    test -n "$value" || exit 94
    case "$3:$value" in
    SITECMD_CI_TOKEN:sitecmd_ci_FIXTURE)
        printf '%s\n' 'ci-stdin' >> "$log"
        status={ci}
        ;;
    'SITECMD_CONNECTION:{{"schema_version":1,"site_id":"site-repo","fingerprint_key_version":'*)
        printf '%s\n' 'connection-stdin' >> "$log"
        status={connection}
        ;;
    *) exit 95 ;;
    esac
    printf '%s' "$value" >&2
    printf '%s' "$value"
    exit "$status"
    ;;
esac
exit 96
"#
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    async fn run(&self, harness: &Harness, input: &[u8]) -> (Result<String, String>, String) {
        harness
            .run_with(Cursor::new(input), self.0.path().as_os_str())
            .await
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.0.path().join(OsStr::new("calls"))).unwrap()
    }
}

#[tokio::test]
async fn signed_out_gh_or_forbidden_public_key_uses_manual_confirmation() {
    for (auth, key, calls) in [(1, 0, "auth\n"), (0, 1, "auth\napi\n")] {
        let harness = Harness::new(success(1)).await;
        let gh = FakeGh::new(auth, key, 0, 0);
        let (result, display) = gh.run(&harness, b"\n").await;
        assert!(result.is_ok());
        assert!(!display.contains(GH_PROMPT));
        assert!(!display.contains("gh: not signed in"));
        assert!(!display.contains("HTTP 403"));
        assert_eq!(gh.calls(), calls);
        assert_manual(&display);
        assert_eq!(harness.routes().last().unwrap(), CONFIRM);
    }
}

#[tokio::test]
async fn affirmative_gh_choice_puts_both_secrets_only_on_stdin() {
    let harness = Harness::new(success(1)).await;
    let gh = FakeGh::new(0, 0, 0, 0);
    let (result, output) = gh.run(&harness, b"y\n").await;
    let result = result.unwrap();
    assert!(!result.contains(CI_TOKEN) && !output.contains(CI_TOKEN));
    assert!(!output.contains("fingerprint_key"));
    assert!(!output.contains(MANUAL));
    assert_eq!(
        gh.calls(),
        "auth\napi\nsecret\nci-stdin\nsecret\nconnection-stdin\n"
    );
    assert_eq!(harness.routes().last().unwrap(), CONFIRM);
}

#[tokio::test]
async fn declining_gh_or_pressing_enter_defaults_to_manual() {
    for input in [b"n\n\n".as_slice(), b"\n\n"] {
        let harness = Harness::new(success(1)).await;
        let gh = FakeGh::new(0, 0, 0, 0);
        let (result, output) = gh.run(&harness, input).await;
        assert!(result.is_ok());
        assert!(output.contains(GH_PROMPT));
        assert_manual(&output);
        assert_eq!(gh.calls(), "auth\napi\n");
        assert_eq!(harness.routes().last().unwrap(), CONFIRM);
    }
}

#[tokio::test]
async fn first_gh_secret_failure_falls_back_without_echoing_its_diagnostics() {
    let harness = Harness::new(success(1)).await;
    let gh = FakeGh::new(0, 0, 1, 0);
    let (result, output) = gh.run(&harness, b"y\n\n").await;
    assert!(result.is_ok());
    assert_manual(&output);
    assert_eq!(gh.calls(), "auth\napi\nsecret\nci-stdin\n");
    assert_eq!(harness.routes().last().unwrap(), CONFIRM);
}

#[tokio::test]
async fn quitting_at_gh_prompt_or_failing_second_secret_skips_provisioning() {
    for (input, calls) in [
        (b"q\n".as_slice(), "auth\napi\n"),
        (
            b"y\n",
            "auth\napi\nsecret\nci-stdin\nsecret\nconnection-stdin\n",
        ),
    ] {
        let mut harness = Harness::new(success(2)).await;
        harness.args.rotate = true;
        let gh = FakeGh::new(0, 0, 0, 1);
        let (result, output) = gh.run(&harness, input).await;
        let error = result.unwrap_err();
        assert!(error.contains("Run sitecmd connect <url> --rotate again."));
        assert!(!error.contains(CI_TOKEN) && !output.contains(CI_TOKEN));
        assert!(!error.contains("fingerprint_key") && !output.contains("fingerprint_key"));
        assert_eq!(gh.calls(), calls);
        assert!(!harness.routes().iter().any(|route| route == CONFIRM));
    }
}
