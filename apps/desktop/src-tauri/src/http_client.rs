//! Shared pooled HTTP clients, including a narrowly scoped localhost variant.

use hyper_util::client::proxy::matcher::Intercept;
use reqwest::{Client, ClientBuilder, Proxy};
use std::fmt;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;

mod loopback_tls;
mod system_proxy;

const REDIRECT_LIMIT: usize = 10;

#[derive(Debug)]
pub enum BodyReadError {
    TooLarge { max_bytes: u64, received_bytes: u64 },
    TimedOut { timeout: Duration },
    Transport(reqwest::Error),
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge {
                max_bytes,
                received_bytes,
            } => write!(
                formatter,
                "response body exceeded the {} byte limit after {} bytes",
                max_bytes, received_bytes
            ),
            Self::TimedOut { timeout } => {
                write!(formatter, "response body timed out after {timeout:?}")
            }
            Self::Transport(_) => write!(formatter, "failed to read response body"),
        }
    }
}

impl std::error::Error for BodyReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::TooLarge { .. } | Self::TimedOut { .. } => None,
        }
    }
}

/// Read an HTTP response body without allowing chunked or dishonest responses
/// to allocate beyond the caller's byte budget.
///
/// `max_bytes` bounds the bytes this function yields, which for a compressed
/// response are the decoded bytes: reqwest strips `Content-Length` when it
/// decodes, so the declared-length shortcut cannot be used to smuggle a small
/// wire body that inflates past the cap, and the chunk loop measures what the
/// decoder produced.
pub async fn read_body_limited(
    mut response: reqwest::Response,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes {
            return Err(BodyReadError::TooLarge {
                max_bytes,
                received_bytes: content_length,
            });
        }
    }

    let read = async {
        let initial_capacity = response
            .content_length()
            .unwrap_or(0)
            .min(max_bytes)
            .try_into()
            .unwrap_or(0);
        let mut body = Vec::with_capacity(initial_capacity);
        while let Some(chunk) = response.chunk().await.map_err(BodyReadError::Transport)? {
            let received_bytes = body.len() as u64 + chunk.len() as u64;
            if received_bytes > max_bytes {
                return Err(BodyReadError::TooLarge {
                    max_bytes,
                    received_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    };

    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| BodyReadError::TimedOut { timeout })?
}

pub async fn read_json_limited<T>(
    response: reqwest::Response,
    max_bytes: u64,
    timeout: Duration,
) -> Result<T, String>
where
    T: serde::de::DeserializeOwned,
{
    let body = read_body_limited(response, max_bytes, timeout)
        .await
        .map_err(|error| error.to_string())?;
    serde_json::from_slice(&body).map_err(|error| format!("invalid JSON response: {error}"))
}

/// The whole reason a request failed, including the causes the top-level
/// message hides.
///
/// reqwest's `Display` renders only its own layer, so an expired certificate,
/// a refused connection, and a name that does not resolve all reach the user
/// as the same sentence: "error sending request for url (...)". Every one of
/// those reasons is already sitting in the error's source chain, which is
/// where the TLS verifier's "certificate is expired" lives. This appends each
/// layer that says something the text so far does not, so the reported reason
/// is the runtime's own words rather than a phrase list this code would have
/// to keep in step with reqwest, hyper, and rustls.
pub fn describe_request_error(error: &(dyn std::error::Error + 'static)) -> String {
    let mut described = error.to_string();
    let mut current = error.source();
    while let Some(layer) = current {
        let text = layer.to_string();
        if !text.is_empty() && !described.contains(&text) {
            described.push_str(": ");
            described.push_str(&text);
        }
        current = layer.source();
    }
    described
}

/// The message for a page fetch that never produced a response, shared by the
/// scan and verification paths so both name the same cause the same way.
pub fn fetch_failure(url: impl fmt::Display, error: &(dyn std::error::Error + 'static)) -> String {
    format!("Failed to fetch {}: {}", url, describe_request_error(error))
}

/// Negotiate response compression for ordinary traffic.
///
/// reqwest decodes gzip and brotli transparently, and the limited body readers
/// above count the decoded chunks, so a caller's byte cap bounds what a
/// compressed response is allowed to expand into rather than only what crossed
/// the wire. deflate stays off because origins implement it inconsistently, and
/// zstd stays off because it would add a C library to the build; both are
/// disabled explicitly so a transitive feature cannot switch them on.
fn negotiate_bounded_compression(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.gzip(true).brotli(true).no_deflate().no_zstd()
}

/// Shared HTTP client for production URLs, and the ordinary-traffic client for
/// registry metadata, integration APIs, and page fetches.
/// Reuses TCP/TLS connections across requests.
pub fn client() -> &'static Client {
    static CLIENT: LazyLock<Client> = LazyLock::new(|| {
        // reqwest builds with rustls-no-provider, so entry points that never
        // call `run()` (the CLI, examples) still need a crypto provider
        // installed before a client with a rustls backend can be built.
        let _ = rustls::crypto::ring::default_provider().install_default();
        negotiate_bounded_compression(Client::builder())
            .timeout(crate::constants::HTTP_CLIENT_TIMEOUT)
            .user_agent(crate::constants::USER_AGENT.as_str())
            .redirect(safe_redirect_policy(
                crate::network_policy::UrlPolicy::Redirect {
                    allow_local_dev: false,
                },
            ))
            .dns_resolver(crate::dns_cache::shared())
            .build()
            .expect("Failed to build HTTP client")
    });
    &CLIENT
}

fn loopback_builder() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    loopback_tls::configure(negotiate_bounded_compression(Client::builder()))
        .timeout(crate::constants::HTTP_CLIENT_TIMEOUT)
        .user_agent(crate::constants::USER_AGENT.as_str())
}

/// A single-hop client pinned to the loopback addresses approved for this URL.
pub(crate) fn for_local_scan(
    url: &url::Url,
    addresses: &[std::net::SocketAddr],
) -> Result<Client, reqwest::Error> {
    let mut builder = loopback_builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(UnpinnedLocalDns));
    if let Some(url::Host::Domain(host)) = url.host() {
        builder = builder.resolve_to_addrs(host, addresses);
    }
    builder.build()
}

struct UnpinnedLocalDns;

#[cfg(test)]
thread_local! {
    pub(crate) static UNPINNED_LOCAL_DNS_LOOKUPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl reqwest::dns::Resolve for UnpinnedLocalDns {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        #[cfg(test)]
        UNPINNED_LOCAL_DNS_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
        Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()) })
    }
}

fn credentialed_builder() -> ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    negotiate_bounded_compression(Client::builder())
        .timeout(crate::constants::API_TIMEOUT_SHORT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(crate::constants::USER_AGENT.as_str())
}

fn direct_credentialed_client() -> Result<&'static Client, CredentialedTransportError> {
    static DIRECT: OnceLock<reqwest::Result<Client>> = OnceLock::new();
    DIRECT
        .get_or_init(|| {
            credentialed_builder()
                .https_only(true)
                .no_proxy()
                .dns_resolver(crate::dns_cache::external_callback_resolver())
                .build()
        })
        .as_ref()
        .map_err(|_| CredentialedTransportError::ClientUnavailable)
}

pub(crate) fn credentialed_loopback_client() -> &'static Client {
    static CLIENT: LazyLock<Client> = LazyLock::new(|| {
        loopback_builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(crate::dns_cache::shared())
            .build()
            .expect("Failed to build credentialed loopback HTTP client")
    });
    &CLIENT
}

pub(crate) struct CredentialedTransport {
    pub(crate) client: &'static Client,
    via_proxy: bool,
}

impl CredentialedTransport {
    pub(crate) async fn validate_url(
        &self,
        url: &url::Url,
        policy: crate::network_policy::UrlPolicy,
    ) -> Result<(), String> {
        crate::network_policy::validate_credentialed_url(url, policy, self.via_proxy).await
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CredentialedTransportError {
    InvalidProxy(&'static str),
    ClientUnavailable,
}

impl CredentialedTransportError {
    pub(crate) fn message(self, unavailable: &str) -> String {
        match self {
            Self::InvalidProxy(source) => {
                format!("Invalid proxy configuration in {source}. Use an HTTP or HTTPS proxy URL.")
            }
            Self::ClientUnavailable => unavailable.to_owned(),
        }
    }
}

pub(crate) fn credentialed_transport_for_url(
    url: &url::Url,
) -> Result<CredentialedTransport, CredentialedTransportError> {
    if crate::core::localhost::is_strict_localhost(url) {
        return Ok(CredentialedTransport {
            client: credentialed_loopback_client(),
            via_proxy: false,
        });
    }

    static SYSTEM_PROXY: LazyLock<system_proxy::SystemProxy> =
        LazyLock::new(system_proxy::SystemProxy::new);
    static PROXIED: OnceLock<Result<Client, CredentialedTransportError>> = OnceLock::new();

    let (client, via_proxy) = match SYSTEM_PROXY
        .intercept(url)
        .map_err(CredentialedTransportError::InvalidProxy)?
    {
        Some(proxy) => {
            let client = PROXIED
                .get_or_init(|| build_proxied_client(&proxy, || SYSTEM_PROXY.source(url, &proxy)));
            (client.as_ref().map_err(|error| *error)?, true)
        }
        None => (direct_credentialed_client()?, false),
    };
    Ok(CredentialedTransport { client, via_proxy })
}

fn build_proxied_client(
    intercept: &Intercept,
    source: impl FnOnce() -> &'static str,
) -> Result<Client, CredentialedTransportError> {
    if !matches!(intercept.uri().scheme_str(), Some("http" | "https")) {
        return Err(CredentialedTransportError::InvalidProxy(source()));
    }
    let proxy = Proxy::https(intercept.uri().to_string())
        .map_err(|_| CredentialedTransportError::InvalidProxy(source()))?;
    let proxy = match intercept.basic_auth() {
        Some(auth) => proxy.custom_http_auth(auth.clone()),
        None => proxy,
    };
    credentialed_builder()
        .https_only(true)
        .proxy(proxy)
        .build()
        .map_err(|_| CredentialedTransportError::ClientUnavailable)
}

/// The policy a client applies to every URL a fetched page steers it to. It is
/// the policy of the origin the client was chosen for, so a redirect reaches
/// no further than the target the person named.
fn safe_redirect_policy(policy: crate::network_policy::UrlPolicy) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= REDIRECT_LIMIT {
            return attempt.error(std::io::Error::other("too many redirects"));
        }

        // Validate IP literals here; domain redirects are checked at DNS resolution.
        if let Err(error) =
            crate::network_policy::validate_redirect_target_nonblocking(attempt.url(), policy)
        {
            return attempt.error(std::io::Error::other(error));
        }

        attempt.follow()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn ptr<T>(r: &T) -> *const T {
        r as *const T
    }

    /// gzip a payload the way an origin would, so the tests exercise a real
    /// decoder rather than a hand-written byte fixture.
    fn gzip(payload: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(payload).expect("gzip the test payload");
        encoder.finish().expect("finish the gzip stream")
    }

    /// Read one request head, up to its blank line. A test server answers
    /// only after this, as a real one does: a response that arrives while the
    /// client is still sending its request fails the request in hyper.
    async fn read_request_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.expect("read request head");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        request
    }

    /// Answer exactly one request with a `Content-Encoding: gzip` body and
    /// hand back the request head the client sent.
    async fn serve_one_gzip_response(listener: TcpListener, body: Vec<u8>) -> String {
        let (mut stream, _) = listener.accept().await.expect("accept gzip request");
        let request = read_request_head(&mut stream).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .expect("write response head");
        stream.write_all(&body).await.expect("write gzip body");
        stream.shutdown().await.expect("close gzip response");
        String::from_utf8_lossy(&request).into_owned()
    }

    /// Bind a loopback server serving one gzip response, returning its URL and
    /// the join handle carrying the observed request head.
    async fn gzip_server(body: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gzip server");
        let addr = listener.local_addr().expect("gzip server address");
        let served = tokio::spawn(serve_one_gzip_response(listener, body));
        (format!("http://{addr}/payload"), served)
    }

    #[tokio::test]
    async fn ordinary_clients_negotiate_gzip_and_decode_transparently() {
        let payload = "SiteCMD registry metadata compresses well. ".repeat(200);
        let credentialed = credentialed_builder().no_proxy().build().unwrap();
        for (label, ordinary) in [
            ("production", client()),
            ("credentialed loopback", credentialed_loopback_client()),
            ("credentialed", &credentialed),
        ] {
            let (url, served) = gzip_server(gzip(payload.as_bytes())).await;
            let response = ordinary
                .get(&url)
                .send()
                .await
                .unwrap_or_else(|error| panic!("{label} client request failed: {error}"));

            assert!(
                response.headers().get("content-encoding").is_none(),
                "{label} client must consume Content-Encoding while decoding, not pass it through"
            );

            let body = read_body_limited(response, 1024 * 1024, std::time::Duration::from_secs(5))
                .await
                .unwrap_or_else(|error| panic!("{label} client body read failed: {error}"));
            assert_eq!(
                body,
                payload.as_bytes(),
                "{label} client must hand callers the decoded body"
            );

            let request = served.await.expect("gzip server task").to_ascii_lowercase();
            let accept_encoding = request
                .lines()
                .find(|line| line.starts_with("accept-encoding:"))
                .unwrap_or_else(|| {
                    panic!("{label} client sent no Accept-Encoding header:\n{request}")
                });
            assert!(
                accept_encoding.contains("gzip"),
                "{label} client must offer gzip, got `{accept_encoding}`"
            );
            assert!(
                accept_encoding.contains("br"),
                "{label} client must offer brotli, got `{accept_encoding}`"
            );
        }
    }

    #[tokio::test]
    async fn body_limit_rejects_a_response_that_inflates_past_the_cap() {
        // 256 KiB of one repeated byte: a few hundred bytes on the wire, far
        // past the cap once decoded. Bounding only the wire bytes would accept
        // it, which is the zip-bomb shape this cap exists to refuse.
        let inflated = vec![b'a'; 256 * 1024];
        let compressed = gzip(&inflated);
        let max_bytes = 4096;
        assert!(
            (compressed.len() as u64) < max_bytes,
            "fixture must be under the cap on the wire, got {} bytes",
            compressed.len()
        );

        let (url, served) = gzip_server(compressed).await;
        let response = client().get(&url).send().await.expect("request gzip bomb");
        let result =
            read_body_limited(response, max_bytes, std::time::Duration::from_secs(5)).await;

        assert!(
            matches!(
                result,
                Err(BodyReadError::TooLarge {
                    max_bytes: 4096,
                    ..
                })
            ),
            "the cap must apply to decoded bytes, got {result:?}"
        );
        let _ = served.await;
    }

    #[test]
    fn production_and_credentialed_loopback_clients_are_distinct() {
        assert_ne!(
            ptr(client()),
            ptr(credentialed_loopback_client()),
            "production and credentialed loopback clients must be separate instances"
        );
    }

    #[test]
    fn direct_credentialed_client_is_distinct_from_other_clients() {
        // Bug: A redirect-following scan client could carry credentialed bearers.
        let direct = direct_credentialed_client().unwrap();
        assert_ne!(ptr(direct), ptr(client()));
        assert_ne!(ptr(direct), ptr(credentialed_loopback_client()));
    }

    /// One layer of a synthetic error chain shaped like reqwest's.
    #[derive(Debug)]
    struct Layer {
        message: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    }

    impl Layer {
        fn leaf(message: &str) -> Self {
            Self {
                message: message.to_string(),
                source: None,
            }
        }

        fn wrapping(message: &str, source: Layer) -> Self {
            Self {
                message: message.to_string(),
                source: Some(Box::new(source)),
            }
        }
    }

    impl fmt::Display for Layer {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(&self.message)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source.as_deref().map(|source| source as _)
        }
    }

    #[test]
    fn an_expired_certificate_reaches_the_user_as_an_expired_certificate() {
        // The shape the CLI hit on expired.badssl.com: reqwest names only the
        // URL, and the verifier's reason is two layers down.
        let error = Layer::wrapping(
            "error sending request for url (https://expired.badssl.com/)",
            Layer::wrapping(
                "client error (Connect)",
                Layer::leaf(
                    "invalid peer certificate: Other(OtherError(\"\\\"*.badssl.com\\\" certificate is expired: -67818\"))",
                ),
            ),
        );
        assert!(
            !error.to_string().contains("certificate is expired"),
            "negative control: the top-level message alone must not already carry the reason, or this test proves nothing"
        );
        let described = describe_request_error(&error);
        assert!(
            described.contains("certificate is expired"),
            "the verifier's reason must survive the walk, got {described}"
        );
        assert!(
            described.starts_with("error sending request for url"),
            "the top-level message stays first, got {described}"
        );
    }

    #[test]
    fn a_refused_connection_and_a_missing_name_stay_distinguishable() {
        let refused = describe_request_error(&Layer::wrapping(
            "error sending request for url (http://example.com/)",
            Layer::wrapping(
                "tcp connect error",
                Layer::leaf("Connection refused (os error 61)"),
            ),
        ));
        assert!(refused.contains("Connection refused"), "got {refused}");

        let unresolved = describe_request_error(&Layer::wrapping(
            "error sending request for url (http://nope.invalid/)",
            Layer::wrapping(
                "dns error",
                Layer::leaf("failed to lookup address information"),
            ),
        ));
        assert!(
            unresolved.contains("failed to lookup address information"),
            "got {unresolved}"
        );
        assert_ne!(refused, unresolved);
    }

    #[test]
    fn a_cause_already_quoted_by_its_wrapper_is_not_repeated() {
        let described = describe_request_error(&Layer::wrapping(
            "invalid peer certificate: expired",
            Layer::leaf("expired"),
        ));
        assert_eq!(described, "invalid peer certificate: expired");
    }

    #[test]
    fn an_error_without_a_cause_is_reported_unchanged() {
        assert_eq!(
            describe_request_error(&Layer::leaf("too many redirects")),
            "too many redirects"
        );
    }

    #[tokio::test]
    async fn bounded_body_reader_rejects_oversized_chunked_response_before_eof() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind body-limit server");
        let addr = listener.local_addr().expect("body-limit server address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept body-limit request");
            read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .expect("write response head");
            for _ in 0..5 {
                stream
                    .write_all(b"8\r\n12345678\r\n")
                    .await
                    .expect("write response chunk");
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });

        let response = client()
            .get(format!("http://{addr}/oversized"))
            .send()
            .await
            .expect("request chunked response");
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read_body_limited(response, 32, std::time::Duration::from_secs(4)),
        )
        .await
        .expect("reader should reject before the server reaches EOF");

        assert!(matches!(
            result,
            Err(BodyReadError::TooLarge { max_bytes: 32, .. })
        ));
        server.abort();
    }
}
