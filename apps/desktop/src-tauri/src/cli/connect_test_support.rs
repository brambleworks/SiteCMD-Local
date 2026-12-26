//! Local wire doubles and disposable checkout for connection regressions.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use super::{connect_with, ConnectArgs, GitHubCli};
use crate::connected_service::ConnectedServiceClient;

pub(super) const REPOSITORY: &str = "example-org/example-site";
pub(super) const WORKFLOW: &str = ".github/workflows/sitecmd.yml";
pub(super) const CI_TOKEN: &str = "sitecmd_ci_FIXTURE";
pub(super) const SITE_URL: &str = "https://site-repo.example.com/entry";

pub(super) fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/connect/code-flow")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub(super) struct Reply {
    pub status: u16,
    pub body: Zeroizing<String>,
    pub retry_after: Option<u64>,
}

impl Reply {
    pub fn fixture(name: &str) -> Self {
        let wire = fixture(name);
        Self {
            status: wire["status"].as_u64().unwrap() as u16,
            body: Zeroizing::new(wire["body"].to_string()),
            retry_after: None,
        }
    }
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: Zeroizing::new(body.to_string()),
            retry_after: None,
        }
    }
}

pub(super) struct Request {
    pub route: String,
    pub body: Zeroizing<String>,
    pub connection_bearer: bool,
}

pub(super) struct Harness {
    pub args: ConnectArgs,
    pub head: String,
    pub requests: Arc<Mutex<Vec<Request>>>,
    pub waits: Arc<Mutex<Vec<std::time::Duration>>>,
    pub client: ConnectedServiceClient,
    task: tokio::task::JoinHandle<()>,
    _checkout: tempfile::TempDir,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Harness {
    pub async fn new(replies: Vec<Reply>) -> Self {
        Self::new_observing_requests(replies, |_| {}).await
    }

    async fn new_observing_requests(
        replies: Vec<Reply>,
        observe: impl Fn(&str) + Send + 'static,
    ) -> Self {
        let checkout = tempfile::tempdir().unwrap();
        let path = checkout.path();
        std::fs::write(path.join("package.json"), "{\"name\":\"connect-test\"}\n").unwrap();
        std::fs::write(path.join("app.js"), "export const run = x => eval(x);\n").unwrap();
        std::fs::create_dir_all(path.join(".github/workflows")).unwrap();
        std::fs::write(path.join(WORKFLOW), "name: SiteCMD\n").unwrap();
        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.name", "Test User"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "commit.gpgsign", "false"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:example-org/example-site.git",
            ],
            vec!["add", "."],
            vec!["commit", "-qm", "Fixture checkout"],
        ] {
            let output =
                crate::core::git::run_git_command(path, &args, crate::constants::GIT_TIMEOUT)
                    .unwrap();
            assert!(output.ok());
        }
        let head = crate::core::git::checkout_head_and_clean(&path.to_string_lossy())
            .unwrap()
            .0;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let task = tokio::spawn(async move {
            let mut replies: VecDeque<_> = replies.into();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Zeroizing::new(Vec::new());
                let (header_end, length) = loop {
                    let mut chunk = Zeroizing::new([0; 4096]);
                    let read = stream.read(&mut *chunk).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                    if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while bytes.len() < header_end + length {
                    let mut chunk = Zeroizing::new([0; 4096]);
                    let read = stream.read(&mut *chunk).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                }
                let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
                let first = headers.lines().next().unwrap();
                let route = first.strip_suffix(" HTTP/1.1").unwrap().to_string();
                observe(&route);
                captured.lock().unwrap().push(Request {
                    route,
                    body: Zeroizing::new(
                        std::str::from_utf8(&bytes[header_end..header_end + length])
                            .unwrap()
                            .to_string(),
                    ),
                    connection_bearer: headers.lines().any(|line| {
                        line.eq_ignore_ascii_case("authorization: Bearer sitecmd_cnx_FIXTURE")
                    }),
                });
                let reply = replies
                    .pop_front()
                    .unwrap_or_else(|| Reply::json(500, json!({})));
                if reply.status == 0 {
                    continue;
                }
                let retry_after = reply
                    .retry_after
                    .map(|seconds| format!("Retry-After: {seconds}\r\n"))
                    .unwrap_or_default();
                let response = Zeroizing::new(format!("HTTP/1.1 {} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{retry_after}\r\n{}", reply.status, reply.body.len(), reply.body.as_str()));
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self {
            args: ConnectArgs {
                url: "https://Site-Repo.example.com/path".into(),
                repository: None,
                branch: Some("main".into()),
                workflow: Some(WORKFLOW.into()),
                rotate: false,
                connect_origin: Some(origin.clone()),
                path: Some(PathBuf::from(path)),
            },
            head,
            requests,
            waits: Arc::new(Mutex::new(Vec::new())),
            client: ConnectedServiceClient::for_endpoint(&origin, None, true).unwrap(),
            task,
            _checkout: checkout,
        }
    }

    pub async fn run(&self) -> (Result<String, String>, String) {
        self.run_with(std::io::Cursor::new(b"\n"), self.missing_gh().as_os_str())
            .await
    }

    pub fn missing_gh(&self) -> PathBuf {
        self._checkout.path().join("missing-gh")
    }

    pub async fn run_with(
        &self,
        input: impl std::io::BufRead,
        gh: &std::ffi::OsStr,
    ) -> (Result<String, String>, String) {
        self.run_with_cli(input, GitHubCli::new(Some(gh))).await
    }

    pub async fn run_with_cli(
        &self,
        mut input: impl std::io::BufRead,
        gh: GitHubCli<'_>,
    ) -> (Result<String, String>, String) {
        let mut stderr = Vec::new();
        let waits = self.waits.clone();
        let result = connect_with(
            &self.args,
            &self.client,
            gh,
            &mut input,
            &mut stderr,
            move |delay| {
                waits.lock().unwrap().push(delay);
                Box::pin(async {})
            },
        )
        .await;
        (result, String::from_utf8(stderr).unwrap())
    }

    pub fn routes(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.route.clone())
            .collect()
    }
}

pub(in crate::cli) async fn connect_observing_audit(
    observe: impl Fn() + Send + 'static,
) -> Result<String, String> {
    let harness = Harness::new_observing_requests(success(1), move |route| {
        if route == "POST /v1/cli/codes" {
            observe();
        }
    })
    .await;
    harness.run().await.0
}

pub(super) fn success(version: i64) -> Vec<Reply> {
    let mut approved = fixture("connect");
    approved["body"]["key_version"] = json!(version);
    approved["body"]["rotation"] = json!(version != 1);
    approved["body"]["site_url"] = json!(SITE_URL);
    let baseline = if version == 1 {
        "baseline-bootstrapped"
    } else {
        "baseline-applied"
    };
    vec![
        Reply::fixture("issued"),
        Reply::json(200, approved["body"].clone()),
        Reply::fixture(baseline),
        Reply::json(200, json!({"token":CI_TOKEN,"repository": REPOSITORY})),
        Reply::json(200, json!({})),
    ]
}
