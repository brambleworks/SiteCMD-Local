use super::test_double::{request_line, respond_during};
use super::*;
use tokio::process::Command;

const PROXY_CHILD: &str = "SITECMD_CONNECTED_PROXY_TEST_CHILD";
const SERVICE_HOST: &str = "connected-proxy-test.invalid";
const BYPASS_HOST: &str = "connected-direct.bypass.invalid";
const OIDC_HOST: &str = "broker.actions.githubusercontent.com";
const BEARER: &str = "test-token";

#[tokio::test]
async fn connected_client_uses_a_proxy_on_a_private_address() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "connected_client_uses_a_proxy_on_a_private_address",
            "HTTPS_PROXY",
            SERVICE_HOST,
        )
        .await;
        return;
    }

    crate::dns_resolver::TEST_LOOKUP.with_borrow_mut(|lookup| {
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
async fn an_http_proxy_match_cannot_override_the_https_proxy() {
    const TEST: &str = "an_http_proxy_match_cannot_override_the_https_proxy";
    if std::env::var_os(PROXY_CHILD).is_none() {
        let (child, captured) =
            respond_during(vec![(String::new(), "502 Bad Gateway")], async |origin| {
                proxy_child(TEST)
                    .env("HTTP_PROXY", "http://localhost:1")
                    .env("HTTPS_PROXY", origin)
                    .output()
                    .await
                    .unwrap()
            })
            .await;
        assert_proxy_child(child);
        assert_eq!(
            captured.len(),
            1,
            "HTTPS must receive its own proxy's CONNECT"
        );
        assert_eq!(
            request_line(&captured[0]),
            format!("CONNECT {SERVICE_HOST}:443 HTTP/1.1")
        );
        return;
    }

    refuse_local_dns();
    let url = url::Url::parse(&format!("http://{SERVICE_HOST}")).unwrap();
    let _ = crate::http_client::credentialed_transport_for_url(&url);
    assert_eq!(request_to(SERVICE_HOST).await.code, "transport_failed");
}

#[tokio::test]
async fn connected_client_does_not_require_local_dns_when_all_proxy_applies() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "connected_client_does_not_require_local_dns_when_all_proxy_applies",
            "ALL_PROXY",
            SERVICE_HOST,
        )
        .await;
        return;
    }

    refuse_local_dns();
    assert_eq!(request_to(SERVICE_HOST).await.code, "transport_failed");
    assert_eq!(request_to(BYPASS_HOST).await.code, "unsafe_endpoint");
    assert_eq!(request_to("10.0.0.1").await.code, "unsafe_endpoint");
    assert_eq!(
        request_to("metadata.google.internal").await.code,
        "unsafe_endpoint"
    );
    assert!(ConnectedServiceClient::for_origin(&format!("http://{SERVICE_HOST}"), None).is_err());
}

#[tokio::test]
async fn oidc_token_request_reaches_a_private_proxy_without_local_dns() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "oidc_token_request_reaches_a_private_proxy_without_local_dns",
            "HTTPS_PROXY",
            OIDC_HOST,
        )
        .await;
        return;
    }
    refuse_local_dns();
    assert_eq!(
        request_oidc().await,
        "GitHub's OIDC provider could not be reached"
    );
}

#[tokio::test]
async fn github_api_request_reaches_a_private_proxy_without_local_dns() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_connect_reaches_proxy(
            "github_api_request_reaches_a_private_proxy_without_local_dns",
            "HTTPS_PROXY",
            "api.github.com",
        )
        .await;
        return;
    }
    refuse_local_dns();
    let error = request_github_api().await;
    assert!(
        error.starts_with("Failed to fetch api.github.com"),
        "{error}"
    );
}

#[tokio::test]
async fn invalid_proxy_errors_name_the_variable_without_disclosing_credentials() {
    const MALFORMED: &str = "http://test:proxy-password@[::1";
    const SOCKS: &str = "socks5://test:proxy-password@localhost:1080";
    if std::env::var_os(PROXY_CHILD).is_none() {
        for (var, value) in [("HTTPS_PROXY", MALFORMED), ("ALL_PROXY", SOCKS)] {
            assert_proxy_child(
                proxy_child(
                    "invalid_proxy_errors_name_the_variable_without_disclosing_credentials",
                )
                .env(PROXY_CHILD, var)
                .env(var, value)
                .output()
                .await
                .unwrap(),
            );
        }
        return;
    }
    refuse_local_dns();
    let error = request_to(SERVICE_HOST).await;
    let variable = std::env::var(PROXY_CHILD).unwrap();
    assert_eq!(error.code, INVALID_PROXY_CONFIGURATION, "{error:?}");
    assert!(error.message.contains(&variable), "{error:?}");
    assert!(!format!("{error:?}").contains("proxy-password"));
    let hosted_error = crate::cli::hosted::HostedError::from(error);
    assert!(hosted_error.to_string().contains(&variable));
    assert!(!hosted_error.to_string().contains("proxy-password"));
    let login_error = ConnectedServiceClient::for_origin(&format!("https://{SERVICE_HOST}"), None)
        .unwrap()
        .request_code(&crate::connected_codes::CodeRequest::Login)
        .await
        .unwrap_err();
    assert!(login_error.message.contains(&variable));
    assert!(!login_error.message.contains("proxy-password"));
    for error in [request_oidc().await, request_github_api().await] {
        assert!(error.contains(&variable), "{error}");
        assert!(!error.contains("proxy-password"));
    }
    assert_eq!(request_to(BYPASS_HOST).await.code, "unsafe_endpoint");
}

#[tokio::test]
async fn direct_client_refuses_a_private_dns_answer_at_connection_time() {
    if std::env::var_os(PROXY_CHILD).is_none() {
        assert_proxy_child(
            proxy_child("direct_client_refuses_a_private_dns_answer_at_connection_time")
                .env("HTTPS_PROXY", "http://localhost:1")
                .output()
                .await
                .unwrap(),
        );
        return;
    }

    crate::dns_resolver::TEST_LOOKUP.with_borrow_mut(|lookup| {
        *lookup = Some(Box::new(|host, port| {
            assert_eq!(host, BYPASS_HOST);
            let ip = if port == 0 {
                [10, 0, 0, 1]
            } else {
                [93, 184, 215, 14]
            };
            Ok(vec![(ip, port).into()])
        }));
    });
    let url = url::Url::parse(&format!("https://{BYPASS_HOST}")).unwrap();
    let transport = crate::http_client::credentialed_transport_for_url(&url).unwrap();
    transport
        .validate_url(&url, crate::network_policy::UrlPolicy::ExternalCallback)
        .await
        .unwrap();
    let error = transport.client.get(url).send().await.unwrap_err();
    let message = crate::http_client::fetch_failure(BYPASS_HOST, &error);
    assert!(
        message.contains("Cannot access private/internal IP address '10.0.0.1'"),
        "{message}"
    );
}

fn refuse_local_dns() {
    crate::dns_resolver::TEST_LOOKUP.with_borrow_mut(|lookup| {
        *lookup = Some(Box::new(|_, _| Err(std::io::ErrorKind::NotFound.into())));
    });
}

async fn request_to(host: &str) -> ConnectedServiceError {
    let client =
        ConnectedServiceClient::for_origin(&format!("https://{host}"), Some(BEARER)).unwrap();
    client
        .no_content(Method::GET, client.url(&["health"]).unwrap())
        .await
        .unwrap_err()
}

async fn request_oidc() -> String {
    use crate::connected_ci::github_actions_oidc_request;
    use crate::connected_service::deployment_ordering::CiSubmissionAttestation;

    github_actions_oidc_request(
        CiSubmissionAttestation::GithubOidc,
        |key| match key {
            "GITHUB_ACTIONS" => Some("true".into()),
            "ACTIONS_ID_TOKEN_REQUEST_URL" => Some(format!("https://{OIDC_HOST}/token")),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => Some(BEARER.into()),
            _ => None,
        },
        "https://connected-proxy-test.invalid",
    )
    .unwrap()
    .unwrap()
    .send()
    .await
    .unwrap_err()
}

async fn request_github_api() -> String {
    crate::cli::autofix::github_api::GitHubApi::new()
        .repository_public_key(BEARER, "example-org/example-site")
        .await
        .unwrap_err()
        .message
}

async fn assert_connect_reaches_proxy(test: &str, proxy_var: &str, host: &str) {
    let (child, captured) =
        respond_during(vec![(String::new(), "502 Bad Gateway")], async |origin| {
            let proxy = origin.replace("127.0.0.1", "test:proxy@localhost");
            proxy_child(test)
                .env(proxy_var, proxy)
                .output()
                .await
                .unwrap()
        })
        .await;
    assert_proxy_child(child);
    assert_eq!(
        captured
            .iter()
            .map(|request| request_line(request))
            .collect::<Vec<_>>(),
        [format!("CONNECT {host}:443 HTTP/1.1")]
    );
    assert!(!captured[0].contains(BEARER));
    assert!(captured[0].lines().any(|line| {
        line.split_once(": ").is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("proxy-authorization") && value == "Basic dGVzdDpwcm94eQ=="
        })
    }));
}

fn proxy_child(test: &str) -> Command {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            &format!("connected_service::proxy_tests::{test}"),
            "--test-threads=1",
            "--nocapture",
        ])
        .env(PROXY_CHILD, "1")
        .env("HTTP_PROXY", "")
        .env("HTTPS_PROXY", "unsupported://proxy.invalid")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", ".bypass.invalid")
        .env_remove("REQUEST_METHOD");
    child
}

fn assert_proxy_child(child: std::process::Output) {
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
}
