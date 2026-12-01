use serde_json::{json, Value};
use tokio::process::Command;

use crate::cli::fix::{self, FixArgs};
use crate::connected_service::test_double::{request_line, respond_during};

const CHECK: &str = "security.headers~csp";
const RETRY: &str =
    "SiteCMD couldn't fetch fix text. Check your sign-in and try `sitecmd fix` again.";
const NO_GUIDE: &str = "SiteCMD doesn't have fix text for this check yet.";

#[tokio::test]
#[ignore = "runs inside an isolated environment from the hosted fix tests"]
async fn run_fix_in_child() {
    fix::run(FixArgs {
        all: false,
        id: Some(CHECK.into()),
        type_filter: None,
        category: None,
    })
    .await
    .unwrap();
}

async fn fix_output(status: &'static str, body: Value) -> (String, Vec<String>) {
    let replies = vec![
        (body.to_string(), status),
        ("{}".into(), "500 Unexpected Request"),
    ];
    let (output, requests) = respond_during(replies, async |origin| {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join(".sitecmd");
        std::fs::create_dir(&config).unwrap();
        let cache = json!({"hosted": {
            "connectOrigin": origin, "siteId": "site_a", "scanId": "hs_a",
            "url": "https://example.com", "overallScore": 80, "categoryScores": {},
            "timestamp": "2026-11-21T16:00:00.000Z",
            "issues": [
                {"checkId": "seo.title", "title": "Missing title", "category": "seo",
                    "severity": "critical", "occurrences": 1},
                {"checkId": CHECK, "title": "Missing CSP", "category": "security",
                    "severity": "high", "occurrences": 4}
            ]
        }});
        std::fs::write(config.join("last-scan.json"), cache.to_string()).unwrap();
        Command::new(std::env::current_exe().unwrap())
            .current_dir(dir.path())
            .env("SITECMD_CONNECT_ORIGIN", &origin)
            .env("SITECMD_TOKEN", "test-bearer")
            .args([
                "--exact",
                "cli::hosted::fix_tests::run_fix_in_child",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .await
            .unwrap()
    })
    .await;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    (String::from_utf8(output.stdout).unwrap(), requests)
}

fn occurrence(guide: Value) -> Value {
    json!({
        "current_sequence": 42,
        "next_cursor": "unused_cursor",
        "items": [{
            "check": CHECK, "identity": "web:/", "source": "web", "route": "/",
            "scope_routes": ["/"], "status": "present", "scope_membership": "in_scope"
        }],
        "fix_guide": guide
    })
}

#[tokio::test]
async fn fix_fetches_one_guide_for_the_selected_check() {
    let (text, requests) = fix_output("200 OK", occurrence(json!({
        "lead": "A policy controls which scripts can run.",
        "plain": ["Review which scripts are needed."],
        "steps": ["Inventory required origins."],
        "platforms": [
            {"key": "next", "display_name": "Next.js App Router", "steps": ["Set response headers."]},
            {"key": "vercel", "steps": ["Verify the deployed headers."]}
        ]
    }))).await;
    assert_eq!(requests.len(), 1, "{text}");
    assert_eq!(
        request_line(&requests[0]),
        "GET /v1/sites/site_a/occurrences?check=security.headers%7Ecsp&limit=1 HTTP/1.1"
    );
    assert!(requests[0]
        .to_ascii_lowercase()
        .contains("authorization: bearer test-bearer"));
    assert!(
        text.contains(concat!(
            "security.headers~csp - Missing CSP\n\n",
            "A policy controls which scripts can run.\n\n",
            "1. Review which scripts are needed.\n\n",
            "The details\n\n1. Inventory required origins.\n\n",
            "Next.js App Router\n\n1. Set response headers.\n\n",
            "Vercel\n\n1. Verify the deployed headers.\n",
        )),
        "{text}"
    );
}

#[tokio::test]
async fn fix_explains_refused_or_empty_occurrence_reads() {
    let mut output = Vec::new();
    for (status, body, message) in [
        (
            "403 Forbidden",
            json!({"code": "denied", "detail": "private\u{1b}[2J"}),
            RETRY,
        ),
        (
            "200 OK",
            json!({"current_sequence":42, "next_cursor":null, "items":[], "fix_guide":null}),
            NO_GUIDE,
        ),
        (
            "200 OK",
            occurrence(json!({"lead":"\u{07}", "steps":[], "platforms":[]})),
            NO_GUIDE,
        ),
    ] {
        let (text, requests) = fix_output(status, body).await;
        assert!(
            !text.contains("private") && !text.contains('\u{1b}'),
            "{text}"
        );
        output.push((text.contains(message), requests.len(), text));
    }
    assert!(
        output
            .iter()
            .all(|(shown, requests, _)| *shown && *requests == 1),
        "{output:?}"
    );
}

#[tokio::test]
async fn fix_drops_terminal_controls_from_fetched_text() {
    let (text, _) = fix_output("200 OK", occurrence(json!({
        "lead": "Heading\u{1b}[2J",
        "plain": ["Ow\u{7f}ner"],
        "steps": ["```\nline\tone\r\n```"],
        "platforms": [{"key":"next", "display_name":"Ne\u{85}xt.js", "steps":["Place\u{07} it here."]}]
    }))).await;
    assert!(
        text.contains(concat!(
            "Heading[2J\n\n1. Owner\n\nThe details\n\n",
            "1. ```\nline\tone\n```\n\nNext.js\n\n1. Place it here.\n",
        )),
        "{text}"
    );
    assert!(
        text.chars()
            .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\t')),
        "{text:?}"
    );
}
