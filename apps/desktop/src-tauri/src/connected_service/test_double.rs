//! Loopback HTTP doubles for the connected-service wire tests: a listener that
//! answers a fixed response and hands back the exact bytes the client sent.

use crate::constants::LOOPBACK_ACCEPT_TIMEOUT;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// What every machine door answers a read-only account.
pub(crate) const ACCOUNT_INACTIVE_PROBLEM: &str = r#"{"type":"about:blank","title":"Forbidden","status":403,"detail":"This account is inactive.","code":"account_inactive","request_id":"req_0123456789abcdef"}"#;

/// What a CI door answers a subscription that cannot watch its sites.
pub(crate) const ENTITLEMENT_SUSPENDED_PROBLEM: &str = r#"{"type":"about:blank","title":"Forbidden","status":403,"detail":"This subscription cannot watch its sites.","code":"entitlement_suspended","request_id":"req_0123456789abcdef"}"#;

/// Answer one connection with `body` under `status`, returning the origin to
/// point a client at and the request that arrived.
pub(crate) async fn respond_once(
    body: &'static str,
    status: &'static str,
) -> (String, JoinHandle<String>) {
    respond_once_with_headers(body, status, &[]).await
}

/// `respond_once`, with `headers` (whole `Name: value` lines) added to the
/// response.
pub(crate) async fn respond_once_with_headers(
    body: &'static str,
    status: &'static str,
    headers: &'static [&'static str],
) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let captured = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener).await;
        read_and_answer(&mut stream, body, status, headers).await
    });
    (format!("http://{address}"), captured)
}

/// Answer one connection per response, in order, and return every request, for
/// the flows that make more than one call against the same origin. The body is
/// owned so a flow whose answer depends on the test's own fixtures, such as a
/// claim naming the checkout's head, can build one.
pub(crate) async fn respond_in_sequence(
    responses: Vec<(String, &'static str)>,
) -> (String, JoinHandle<Vec<String>>) {
    respond_in_sequence_with_headers(
        responses
            .into_iter()
            .map(|(body, status)| (body, status, &[][..]))
            .collect(),
    )
    .await
}

pub(crate) async fn respond_in_sequence_with_headers(
    responses: Vec<(String, &'static str, &'static [&'static str])>,
) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let captured = tokio::spawn(async move {
        let mut requests = Vec::with_capacity(responses.len());
        for (body, status, headers) in responses {
            let (mut stream, _) = accept(&listener).await;
            requests.push(read_and_answer(&mut stream, &body, status, headers).await);
        }
        requests
    });
    (format!("http://{address}"), captured)
}

/// Keep the listener alive until the flow completes, even between requests.
pub(crate) async fn respond_during<T>(
    responses: Vec<(String, &'static str)>,
    run: impl AsyncFnOnce(String) -> T,
) -> (T, Vec<String>) {
    respond_during_with_headers(
        responses
            .into_iter()
            .map(|(body, status)| (body, status, &[][..]))
            .collect(),
        run,
    )
    .await
}

pub(crate) async fn respond_during_with_headers<T>(
    responses: Vec<(String, &'static str, &'static [&'static str])>,
    run: impl AsyncFnOnce(String) -> T,
) -> (T, Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let run = run(format!("http://{address}"));
    tokio::pin!(run);
    let mut requests = Vec::with_capacity(responses.len());
    let serve = async {
        for (body, status, headers) in responses {
            let (mut stream, _) = listener.accept().await.expect("accept");
            requests.push(read_and_answer(&mut stream, &body, status, headers).await);
        }
        drop(listener);
    };
    let outcome = tokio::select! {
        () = serve => run.await,
        outcome = &mut run => outcome,
    };
    (outcome, requests)
}

/// The method, path and version a captured request opened with.
pub(crate) fn request_line(request: &str) -> &str {
    request.lines().next().unwrap_or_default()
}

/// A flow that short-circuits must fail the test rather than hang it, so a
/// connection that never arrives is bounded.
async fn accept(listener: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
    tokio::time::timeout(LOOPBACK_ACCEPT_TIMEOUT, listener.accept())
        .await
        .expect("a request before the loopback test deadline")
        .expect("accept")
}

#[tokio::test(start_paused = true)]
async fn loopback_accept_is_pending_after_ten_seconds_without_a_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut accepting = std::pin::pin!(accept(&listener));
    assert!(futures_util::poll!(&mut accepting).is_pending());
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert!(futures_util::poll!(&mut accepting).is_pending());
}

async fn read_and_answer(
    stream: &mut TcpStream,
    body: &str,
    status: &str,
    headers: &[&str],
) -> String {
    let request = read_request(stream).await;
    let extra: String = headers.iter().map(|line| format!("{line}\r\n")).collect();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .expect("respond");
    request
}

pub(crate) async fn read_request(stream: &mut TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    loop {
        let start = request.len();
        assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
        if &request[start..] == "\r\n" {
            break;
        }
    }
    let length = request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.unwrap();
    request.push_str(std::str::from_utf8(&body).unwrap());
    request
}
