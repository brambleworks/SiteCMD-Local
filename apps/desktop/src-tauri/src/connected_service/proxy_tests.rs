use super::test_double::{request_line, respond_during};
use super::*;
use tokio::process::Command;

const PROXY_CHILD: &str = "SITECMD_CONNECTED_PROXY_TEST_CHILD";
const SERVICE_HOST: &str = "connected-proxy-test.invalid";
const BYPASS_HOST: &str = "connected-direct.bypass.invalid";

#[tokio::test]
async fn connected_client_uses_a_proxy_on_a_private_address() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "connected_client_uses_a_proxy_on_a_private_address",
            "HTTPS_PROXY",
        )
        .await;
        return;
    }

    crate::dns_cache::TEST_LOOKUP.with_borrow_mut(|lookup| {
        *lookup = Some(Box::new(|host, port| {
            let ip = match host {
                SERVICE_HOST => [93, 184, 215, 14],
                "localhost" => [127, 0, 0, 1],
                _ => panic!("unexpected DNS lookup for {host}"),
            };
            Ok(vec![(ip, port).into()])
        }));
    });
    let error = request_to(SERVICE_HOST).await;
    assert_eq!(error.code, "transport_failed");
}

#[tokio::test]
async fn connected_client_does_not_require_local_dns_when_all_proxy_applies() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "connected_client_does_not_require_local_dns_when_all_proxy_applies",
            "ALL_PROXY",
        )
        .await;
        return;
    }

    crate::dns_cache::TEST_LOOKUP.with_borrow_mut(|lookup| {
        *lookup = Some(Box::new(|_, _| Err(std::io::ErrorKind::NotFound.into())));
    });
    assert_eq!(request_to(SERVICE_HOST).await.code, "transport_failed");
    assert_eq!(request_to(BYPASS_HOST).await.code, "unsafe_endpoint");
    assert_eq!(request_to("10.0.0.1").await.code, "unsafe_endpoint");
    assert_eq!(
        request_to("metadata.google.internal").await.code,
        "unsafe_endpoint"
    );
    assert!(ConnectedServiceClient::for_origin(&format!("http://{SERVICE_HOST}"), None).is_err());
}

async fn request_to(host: &str) -> ConnectedServiceError {
    let client =
        ConnectedServiceClient::for_origin(&format!("https://{host}"), Some("test-token")).unwrap();
    client
        .no_content(Method::GET, client.url(&["health"]).unwrap())
        .await
        .unwrap_err()
}

async fn assert_connect_reaches_proxy(test: &str, proxy_var: &str) {
    let (child, captured) =
        respond_during(vec![(String::new(), "502 Bad Gateway")], async |origin| {
            let proxy = origin.replace("127.0.0.1", "test:proxy@localhost");
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("connected_service::proxy_tests::{test}"),
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(PROXY_CHILD, "1")
                .env("HTTP_PROXY", "")
                .env("HTTPS_PROXY", "unsupported://proxy.invalid")
                .env("ALL_PROXY", "")
                .env("NO_PROXY", ".bypass.invalid")
                .env_remove("REQUEST_METHOD")
                .env(proxy_var, proxy)
                .output()
                .await
                .unwrap()
        })
        .await;
    let child_stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && child_stdout.contains("1 passed"),
        "{child_stdout}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert_eq!(
        captured
            .iter()
            .map(|request| request_line(request))
            .collect::<Vec<_>>(),
        [format!("CONNECT {SERVICE_HOST}:443 HTTP/1.1")]
    );
    assert!(captured[0].lines().any(|line| {
        line.split_once(": ").is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("proxy-authorization") && value == "Basic dGVzdDpwcm94eQ=="
        })
    }));
}
