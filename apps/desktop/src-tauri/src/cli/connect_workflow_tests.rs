//! Final connection messages follow Connect's workflow receipt.

use serde_json::json;

use super::test_support::{success, Harness, Reply};

#[tokio::test]
async fn connect_installed_workflow_reports_in_place() {
    // Bug: a repository whose workflow is merged still prints the merge instruction.
    let mut replies = success(1);
    replies[7] = Reply::fixture("secrets-provisioned-installed");
    let harness = Harness::new(replies).await;
    let (result, _) = harness.run().await;
    assert_eq!(
        result.unwrap().lines().last().unwrap(),
        "example-org/example-site is connected, and SiteCMD's workflow is in place."
    );
}

#[tokio::test]
async fn connect_open_workflow_reports_merge_instruction() {
    // Bug: an open setup pull request can be reported as an installed workflow.
    let harness = Harness::new(success(1)).await;
    let (result, _) = harness.run().await;
    assert_eq!(result.unwrap().lines().last().unwrap(),
        "example-org/example-site is connected. SiteCMD's workflow runs once you merge its setup pull request.");
}

#[tokio::test]
async fn connect_closed_workflow_reports_fixes_blocked() {
    // Bug: a closed setup pull request still prints the merge instruction.
    let mut replies = success(1);
    replies[7] = Reply::fixture("secrets-provisioned-setup-pr-closed");
    let harness = Harness::new(replies).await;
    let (result, _) = harness.run().await;
    assert_eq!(result.unwrap().lines().last().unwrap(),
        "The setup pull request was closed without merging. SiteCMD cannot run fixes until its workflow is in place.");
}

#[tokio::test]
async fn first_connect_does_not_call_a_pending_ci_token_write_a_failure() {
    assert_pending_ci_token_message(false).await;
}

#[tokio::test]
async fn rotation_does_not_call_a_pending_ci_token_write_a_failure() {
    assert_pending_ci_token_message(true).await;
}

async fn assert_pending_ci_token_message(rotate: bool) {
    for provisioned in [true, false] {
        let mut replies = success(if rotate { 2 } else { 1 });
        replies[7] = Reply::json(
            200,
            json!({"provisioned":provisioned, "workflow_state":"installed"}),
        );
        let mut harness = Harness::new(replies).await;
        harness.args.rotate = rotate;
        let output = harness.run().await.0.unwrap();
        let ci_token_notice = output
            .lines()
            .find(|line| line.contains("SITECMD_CI_TOKEN"));
        assert_eq!(
            ci_token_notice,
            (!provisioned).then_some("SiteCMD will write SITECMD_CI_TOKEN automatically."),
            "rotate={rotate}, provisioned={provisioned}"
        );
    }
}

#[tokio::test]
async fn connect_workflow_fallback_preserves_connection_and_rotation_messages() {
    for (state, rotate) in [
        ("setup_pending", false),
        ("future_state", false),
        ("installed", true),
        ("setup_pr_closed", true),
    ] {
        let mut replies = success(if rotate { 2 } else { 1 });
        if !rotate {
            replies[2] = Reply::json(
                200,
                json!({"status":"applied", "key_version":1, "withheld_routes":0}),
            );
        }
        replies[7] = Reply::json(200, json!({"provisioned":false, "workflow_state":state}));
        let mut harness = Harness::new(replies).await;
        harness.args.rotate = !rotate;
        let (result, stderr) = harness.run().await;
        let output = result.unwrap();
        assert_eq!(
            stderr.contains("Sent this checkout's findings under the new key."),
            rotate
        );
        assert_eq!(
            output.lines().last().unwrap(),
            if rotate {
                "Replaced example.com's connection keys. The old SITECMD_CONNECTION value no longer works."
            } else {
                "example-org/example-site is connected. SiteCMD's workflow runs once you merge its setup pull request."
            }
        );
    }
}
