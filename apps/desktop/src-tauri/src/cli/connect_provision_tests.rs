use std::io::{self, BufRead, Cursor, Read};

use serde_json::{json, Value};

use super::test_support::{success, Harness, Reply, CI_TOKEN, WORKFLOW};

const MANUAL: &str = "https://github.com/example-org/example-site/settings/secrets/actions";
const GH_PROMPT: &str = "Add both secrets with the GitHub CLI?";
const CONFIRM: &str = "POST /v1/connect/secrets-provisioned";

fn assert_manual(output: &str) -> crate::connected_export::ImportedSiteConnection {
    assert!(output.contains(MANUAL));
    assert!(output.contains("Press Enter"));
    assert_eq!(output.matches(CI_TOKEN).count(), 1);
    assert_eq!(output.matches("\"fingerprint_key\":").count(), 1);
    let json = output.lines().find(|line| line.starts_with('{')).unwrap();
    crate::connected_export::decode_site_connection(json).unwrap()
}

struct Confirm<'a>(&'a Harness, Cursor<&'static [u8]>);

impl Read for Confirm<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.1.read(bytes)
    }
}

impl BufRead for Confirm<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        assert_eq!(self.0.routes().last().unwrap(), "POST /v1/connect/ci-token");
        self.1.fill_buf()
    }

    fn consume(&mut self, count: usize) {
        self.1.consume(count);
    }
}

#[tokio::test]
async fn missing_gh_displays_each_secret_once_and_waits_before_reporting() {
    let harness = Harness::new(success(1)).await;
    let input = Confirm(&harness, Cursor::new(b"\n"));
    let (result, output) = harness
        .run_with(input, harness.missing_gh().as_os_str())
        .await;
    assert!(result.is_ok());
    assert!(!output.contains(GH_PROMPT));
    let export = assert_manual(&output);
    let requests = harness.requests.lock().unwrap();
    assert_eq!(requests.last().unwrap().route, CONFIRM);
    assert!(requests.last().unwrap().body.is_empty());
    assert!(requests[2..]
        .iter()
        .all(|request| request.connection_bearer));
    assert!(requests
        .iter()
        .all(|request| !request.body.contains(CI_TOKEN)));
    let baseline: Value = serde_json::from_str(&requests[2].body).unwrap();
    let key = sitecmd_protocol::sync::ProjectFingerprintKey::from_bytes(export.fingerprint_key);
    assert_eq!(
        baseline["snapshot"]["key_commitment"],
        key.commitment().as_str()
    );
}

#[tokio::test]
async fn quit_or_eof_at_manual_prompt_never_reports_the_secrets_as_added() {
    for input in [b"q\n".as_slice(), b""] {
        let harness = Harness::new(success(2)).await;
        let (result, output) = harness
            .run_with(Cursor::new(input), harness.missing_gh().as_os_str())
            .await;
        let error = result.unwrap_err();
        assert!(error.contains("Run sitecmd connect"));
        assert!(!error.contains(CI_TOKEN));
        assert_manual(&output);
        assert!(!harness.routes().iter().any(|route| route == CONFIRM));
    }
}

#[tokio::test]
async fn uppercase_or_padded_q_quits_manual_setup_before_enter_can_confirm() {
    for input in [b"Q\n\n".as_slice(), b"q \n\n", b" \tQ \n\n"] {
        let harness = Harness::new(success(1)).await;
        let (result, output) = harness
            .run_with(Cursor::new(input), harness.missing_gh().as_os_str())
            .await;
        assert!(result.is_err(), "a padded or uppercase q did not quit");
        assert_manual(&output);
        assert!(!harness.routes().iter().any(|route| route == CONFIRM));
    }
}

#[tokio::test]
async fn expired_connection_at_each_bearer_door_says_to_run_connect_again() {
    for step in 2..=4 {
        let mut replies = success(1);
        replies[step] = Reply::json(
            401,
            json!({"code":"unauthorized", "detail":"This request carried no credential this service accepts."}),
        );
        let harness = Harness::new(replies).await;
        let refusal = harness.run().await.0.unwrap_err();
        assert_eq!(
            refusal,
            "This connection expired. Run sitecmd connect again."
        );
        assert_eq!(super::failure_exit_code(&refusal), 1);
        assert_eq!(harness.routes().len(), step + 1);
    }
}

#[tokio::test]
async fn ci_token_for_another_repository_never_reaches_the_secret_setup() {
    let mut replies = success(1);
    replies[3] = Reply::json(200, json!({"token":CI_TOKEN,"repository":"other/repo"}));
    let harness = Harness::new(replies).await;
    let (result, output) = harness.run().await;
    assert!(result.is_err());
    assert!(!output.contains(MANUAL) && !output.contains(CI_TOKEN));
    assert_eq!(harness.routes().len(), 4);
}

#[tokio::test]
async fn missing_origin_head_and_two_workflows_send_the_interactive_choices() {
    let mut harness = Harness::new(success(1)).await;
    harness.args.branch = None;
    harness.args.workflow = None;
    let root = harness.args.path.as_ref().unwrap();
    std::fs::write(root.join(".github/workflows/a.yaml"), "name: Other\n").unwrap();
    let (result, output) = harness
        .run_with(
            Cursor::new(b"2\nrelease/site\n\n"),
            harness.missing_gh().as_os_str(),
        )
        .await;
    assert!(result.is_ok());
    assert!(output.contains("Which GitHub Actions workflow runs SiteCMD?"));
    assert!(output.contains("What's the repository's default branch?"));
    assert!(output.contains(".github/workflows/a.yaml"));
    assert_eq!(
        pins(&harness),
        json!({"default_branch":"release/site","workflow":WORKFLOW})
    );
}

#[tokio::test]
async fn branch_and_workflow_flags_bypass_both_questions() {
    let mut harness = Harness::new(success(1)).await;
    let root = harness.args.path.as_ref().unwrap();
    let workflow = ".github/workflows/a.yaml";
    std::fs::write(root.join(workflow), "name: CI\n").unwrap();
    harness.args.workflow = Some(workflow.into());
    harness.args.branch = Some("trunk".into());
    let (result, output) = harness.run().await;
    assert!(result.is_ok());
    assert!(!output.contains("Which GitHub Actions workflow"));
    assert!(!output.contains("default branch?"));
    assert_eq!(
        pins(&harness),
        json!({"default_branch":"trunk","workflow":workflow})
    );
}

#[tokio::test]
async fn origin_head_supplies_the_default_branch_without_input() {
    let mut harness = Harness::new(success(1)).await;
    harness.args.branch = None;
    let root = harness.args.path.as_ref().unwrap();
    let reference = root.join(".git/refs/remotes/origin");
    std::fs::create_dir_all(&reference).unwrap();
    std::fs::write(reference.join("HEAD"), "ref: refs/remotes/origin/trunk\n").unwrap();
    std::fs::write(reference.join("trunk"), format!("{}\n", harness.head)).unwrap();
    let (result, output) = harness.run().await;
    assert!(result.is_ok());
    assert!(!output.contains("default branch?"));
    assert_eq!(
        pins(&harness),
        json!({"default_branch":"trunk","workflow":WORKFLOW})
    );
}

#[tokio::test]
async fn no_workflow_links_to_the_example_before_requesting_a_code() {
    let mut harness = Harness::new(success(1)).await;
    harness.args.workflow = None;
    std::fs::remove_file(harness.args.path.as_ref().unwrap().join(WORKFLOW)).unwrap();
    let error = harness.run().await.0.unwrap_err();
    assert!(error.contains("#example-github-actions-workflow"));
    assert!(harness.routes().is_empty());
}

fn pins(harness: &Harness) -> Value {
    serde_json::from_str(&harness.requests.lock().unwrap()[3].body).unwrap()
}

#[tokio::test]
async fn a_lone_unrelated_workflow_is_shown_and_declining_never_requests_a_code() {
    let mut harness = Harness::new(success(1)).await;
    harness.args.workflow = None;
    let root = harness.args.path.as_ref().unwrap();
    std::fs::rename(root.join(WORKFLOW), root.join(".github/workflows/ci.yml")).unwrap();
    let (result, output) = harness
        .run_with(Cursor::new(b"n\n"), harness.missing_gh().as_os_str())
        .await;
    assert!(
        output.contains(".github/workflows/ci.yml"),
        "the workflow path was never shown"
    );
    assert!(result
        .unwrap_err()
        .contains("#example-github-actions-workflow"));
    assert!(
        harness.routes().is_empty(),
        "declining must precede the code request"
    );
}

#[tokio::test]
async fn a_lone_workflow_is_pinned_only_after_enter_or_y_and_shown_before_the_code() {
    for answer in [b"\n\n".as_slice(), b"y\n\n"] {
        let mut harness = Harness::new(success(1)).await;
        harness.args.workflow = None;
        let (result, output) = harness
            .run_with(Cursor::new(answer), harness.missing_gh().as_os_str())
            .await;
        assert!(result.is_ok());
        let (before_code, _) = output.split_once("To approve this connection").unwrap();
        assert!(before_code.contains("Does .github/workflows/sitecmd.yml run SiteCMD?"));
        assert!(before_code
            .contains("Using workflow .github/workflows/sitecmd.yml on default branch main."));
        assert_eq!(
            pins(&harness),
            json!({"default_branch":"main","workflow":WORKFLOW})
        );
    }
}

#[tokio::test]
async fn invalid_explicit_pins_report_the_flag_instead_of_asking_for_it_again() {
    let mut harness = Harness::new(success(1)).await;
    harness.args.workflow = Some(".github/workflows/missing.yml".into());
    assert!(harness
        .run()
        .await
        .0
        .unwrap_err()
        .starts_with("The file named by --workflow"));
    harness.args.workflow = Some(WORKFLOW.into());
    harness.args.branch = Some("bad branch".into());
    assert!(harness
        .run()
        .await
        .0
        .unwrap_err()
        .starts_with("The value named by --branch"));
    assert!(harness.routes().is_empty());
}

#[tokio::test]
async fn manual_confirmation_reprompts_after_text_without_redisplaying_secrets() {
    let harness = Harness::new(success(1)).await;
    let input = Confirm(&harness, Cursor::new(b"done\ny\n \n\n"));
    let (result, output) = harness
        .run_with(input, harness.missing_gh().as_os_str())
        .await;
    assert!(result.is_ok());
    assert_eq!(output.matches("Press Enter").count(), 4);
    assert_manual(&output);
    assert_eq!(harness.routes().last().unwrap(), CONFIRM);
}

#[tokio::test]
async fn additive_provisioning_receipt_fields_do_not_hide_first_connect_success() {
    let mut replies = success(1);
    replies[4] = Reply::json(200, json!({"extra_field":true}));
    let harness = Harness::new(replies).await;
    assert_eq!(
        harness.run().await.0.unwrap(),
        "example-org/example-site is connected to site-repo.example.com."
    );
}

#[tokio::test]
async fn rotation_success_says_replacement_keys_apply_when_ci_uses_the_token() {
    let mut harness = Harness::new(success(2)).await;
    harness.args.rotate = true;
    assert_eq!(
        harness.run().await.0.unwrap(),
        "Added both repository secrets for site-repo.example.com. The new keys take effect the first time CI uses the replacement token."
    );
}

#[tokio::test]
async fn provisioning_retry_does_not_display_the_secrets_again() {
    let mut replies = success(1);
    let mut unavailable = Reply::json(503, json!({"code":"unavailable"}));
    unavailable.retry_after = Some(2);
    replies.insert(4, unavailable);
    let harness = Harness::new(replies).await;
    let (result, output) = harness.run().await;
    assert!(result.is_ok());
    assert_manual(&output);
    assert_eq!(harness.routes()[4..], [CONFIRM, CONFIRM]);
    assert_eq!(harness.waits.lock().unwrap()[0].as_secs(), 2);
}

#[tokio::test]
async fn dropped_and_unavailable_provisioning_retries_are_bounded() {
    let mut replies = success(1);
    replies.truncate(4);
    for status in [0, 503, 503, 503] {
        replies.push(Reply::json(status, json!({"code":"unavailable"})));
    }
    let harness = Harness::new(replies).await;
    let (result, output) = harness.run().await;
    assert!(result.unwrap_err().contains("Run sitecmd connect"));
    assert_manual(&output);
    assert_eq!(harness.routes()[4..], [CONFIRM; 4]);
}

#[tokio::test]
async fn ci_token_retry_reuses_the_same_pins_and_only_displays_the_replacement() {
    let mut replies = success(1);
    replies.insert(3, Reply::json(503, json!({"code":"unavailable"})));
    let harness = Harness::new(replies).await;
    let (result, output) = harness.run().await;
    assert!(result.is_ok());
    assert_manual(&output);
    let requests = harness.requests.lock().unwrap();
    assert_eq!(requests[3].route, requests[4].route);
    assert!(requests[3].body.as_str() == requests[4].body.as_str());
}

#[tokio::test]
async fn both_secret_doors_hide_uncataloged_details_and_keep_actionable_refusals() {
    for step in [3, 4] {
        for (code, expected) in [
            ("connection_spent", "Specific refusal. Run sitecmd connect https://site-repo.example.com again."),
            ("unrecognized_code", "SiteCMD couldn't finish connecting example-org/example-site. Run sitecmd connect https://site-repo.example.com again."),
        ] {
            let mut replies = success(1);
            replies[step] = Reply::json(409, json!({"code":code, "detail":"Specific refusal."}));
            let harness = Harness::new(replies).await;
            assert_eq!(harness.run().await.0.unwrap_err(), expected);
            assert_eq!(harness.routes().len(), step + 1);
        }
    }
}

#[cfg(unix)]
#[path = "connect_fake_gh_tests.rs"]
mod fake_gh;
