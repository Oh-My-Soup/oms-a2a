//! SSRF-pinned HTTP/1.1 + HTTP/2 + TLS/mTLS transport client backed by `hyper` 1.x and
//! `tokio-rustls`.
//!
//! Every outbound request:
//! 1. Validates and resolves the target URL via [`NetPolicy`].
//! 2. Connects directly to the validated [`std::net::SocketAddr`] list to defeat DNS rebinding.
//! 3. Uses the original validated host for TLS SNI and server certificate verification.
//! 4. Enforces manual redirect handling per [`RedirectMode`], stripping authentication headers and
//!    never forwarding credentials across origins.
//! 5. Bounds connect timeouts, request timeouts, response body bytes, and stream frame sizes, and
//!    scrubs all registered secrets and URL queries from diagnostic errors.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

use crate::{
    auth::tls::{ALPN_H2_HTTP11, ALPN_H2_ONLY, TlsClientConfig},
    error::A2aError,
    model::{SecretString, ids::redact_url_for_debug, redact_secrets_in_text},
    net_policy::{MAX_REDIRECT_HOPS, NetPolicy, RedirectMode, UrlPurpose, ValidatedEndpoint},
};

/// Default TCP + TLS connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default total request timeout for unary operations.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard upper bound for unary request timeouts.
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Default maximum buffered response body size (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum gRPC message frame size accepted on the wire (16 MiB).
pub const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum client HTTP/1.1 read buffer / header section size (64 KiB).
const CLIENT_HTTP1_MAX_BUF_BYTES: usize = 64 * 1024;

/// Maximum client HTTP/2 header list size (64 KiB).
const CLIENT_HTTP2_MAX_HEADER_LIST_BYTES: u32 = 64 * 1024;

/// Maximum client HTTP/2 frame payload size (16 KiB).
const CLIENT_HTTP2_MAX_FRAME_BYTES: u32 = 16 * 1024;

/// Headers stripped automatically on any cross-origin redirect to prevent credential leakage.
const CROSS_ORIGIN_STRIPPED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "x-api-key",
    "x-a2a-notification-token",
];

/// Buffered HTTP response returned by [`PinnedHttpClient::send_buffered`].
#[derive(Debug, Clone)]
pub struct BufferedResponse {
    /// HTTP response status code.
    pub status: StatusCode,
    /// HTTP response headers.
    pub headers: HeaderMap,
    /// Bounded response body bytes.
    pub body: Bytes,
    /// Final redacted URL after any permitted redirects.
    pub final_url_redacted: String,
    /// Number of redirects followed.
    pub redirect_count: u8,
}

/// Guard handle aborting the background HTTP connection driver when dropped.
pub struct ConnectionDriverGuard(JoinHandle<()>);

impl Drop for ConnectionDriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Live streaming HTTP response returned by [`PinnedHttpClient::send_streaming`].
pub struct StreamingHttpResponse {
    /// HTTP response status code.
    pub status: StatusCode,
    /// HTTP response headers.
    pub headers: HeaderMap,
    /// Live `hyper` incoming body stream (yields both data frames and HTTP/2 trailers).
    pub body: Incoming,
    /// Background connection driver handle; aborted on drop to cancel in-flight streams cleanly.
    pub driver: ConnectionDriverGuard,
}

impl fmt::Debug for StreamingHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamingHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// Per-request options for [`PinnedHttpClient`].
pub struct TransportRequest<'a> {
    /// HTTP method.
    pub method: Method,
    /// Target URL string (validated and DNS-pinned via [`NetPolicy`]).
    pub url: &'a str,
    /// Semantic URL purpose governing SSRF / HTTPS validation.
    pub purpose: UrlPurpose,
    /// Request headers (caller must not leak unredacted secrets on errors).
    pub headers: HeaderMap,
    /// Request payload bytes.
    pub body: Bytes,
    /// Optional redirect mode override (`None` uses client default).
    pub redirect_mode: Option<RedirectMode>,
    /// Optional timeout override (`None` uses client default).
    pub timeout: Option<Duration>,
    /// Extra header names carrying credentials that must be stripped on cross-origin redirects.
    pub extra_sensitive_headers: &'a [HeaderName],
    /// Secrets to scrub from any transport or protocol error messages.
    pub secrets_to_scrub: &'a [&'a SecretString],
}

/// Shared SSRF-pinned HTTP/1.1 + HTTP/2 + TLS/mTLS client used across A2A client bindings,
/// discovery, OAuth2/OIDC flows, JWKS `jku` fetches, and Push Notification webhook delivery.
#[derive(Clone)]
pub struct PinnedHttpClient {
    net_policy: NetPolicy,
    tls_http: Arc<rustls::ClientConfig>,
    tls_h2: Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
    default_redirect_mode: RedirectMode,
}

impl fmt::Debug for PinnedHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinnedHttpClient")
            .field("net_policy", &self.net_policy)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("default_redirect_mode", &self.default_redirect_mode)
            .finish_non_exhaustive()
    }
}

impl PinnedHttpClient {
    /// Construct a new [`PinnedHttpClient`] enforcing `net_policy` and `tls_config`.
    pub fn new(net_policy: NetPolicy, tls_config: &TlsClientConfig) -> Result<Self, A2aError> {
        let tls_http = tls_config.build_rustls_config(ALPN_H2_HTTP11)?;
        let tls_h2 = tls_config.build_rustls_config(ALPN_H2_ONLY)?;
        Ok(Self {
            net_policy,
            tls_http,
            tls_h2,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_redirect_mode: RedirectMode::DenyAll,
        })
    }

    /// Borrow the active [`NetPolicy`].
    pub const fn net_policy(&self) -> &NetPolicy {
        &self.net_policy
    }

    /// Override the TCP+TLS connect timeout (clamped to 1..=30s).
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.clamp(Duration::from_secs(1), Duration::from_secs(30));
        self
    }

    /// Override the default request timeout (clamped to 1..=300s).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.clamp(Duration::from_secs(1), MAX_REQUEST_TIMEOUT);
        self
    }

    /// Override the maximum buffered response byte limit.
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Override the default [`RedirectMode`].
    pub const fn with_redirect_mode(mut self, mode: RedirectMode) -> Self {
        self.default_redirect_mode = mode;
        self
    }

    /// Execute a unary HTTP request over SSRF-pinned TCP/TLS with manual redirect enforcement and
    /// bounded response body collection.
    pub async fn send_buffered(
        &self,
        req: TransportRequest<'_>,
    ) -> Result<BufferedResponse, A2aError> {
        let timeout = req
            .timeout
            .unwrap_or(self.request_timeout)
            .clamp(Duration::from_millis(50), MAX_REQUEST_TIMEOUT);
        let redirect_mode = req.redirect_mode.unwrap_or(self.default_redirect_mode);
        let max_hops = match redirect_mode {
            RedirectMode::DenyAll => 0,
            RedirectMode::SameOriginOnly { max_hops }
            | RedirectMode::PolicyChecked { max_hops } => max_hops.min(MAX_REDIRECT_HOPS),
        };

        let scrub = |msg: String| scrub_error_message(&msg, req.secrets_to_scrub);

        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);

        let dns_remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        let mut current = tokio::time::timeout(
            dns_remaining,
            self.net_policy.validate_and_resolve(req.url, req.purpose),
        )
        .await
        .map_err(|_elapsed| A2aError::Internal {
            message: scrub(format!(
                "DNS resolution timed out for `{}`",
                redact_url_for_debug(req.url)
            )),
        })?
        .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;
        let mut method = req.method;
        let mut headers = req.headers;
        let mut body = req.body;
        let mut hops: u8 = 0;

        loop {
            let remaining = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .max(Duration::from_millis(1));
            let streamed = tokio::time::timeout(
                remaining,
                self.execute_single_http(
                    &current,
                    method.clone(),
                    headers.clone(),
                    body.clone(),
                    false,
                ),
            )
            .await
            .map_err(|_elapsed| A2aError::Internal {
                message: scrub(format!(
                    "HTTP request to `{}` timed out",
                    current.redacted_url()
                )),
            })?
            .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;

            if is_redirect_status(streamed.status) {
                if let Some(loc_hdr) = streamed.headers.get(header::LOCATION) {
                    if hops >= max_hops {
                        return Err(A2aError::invalid_field(
                            "url",
                            scrub(format!(
                                "HTTP redirect from `{}` rejected (max_hops={max_hops})",
                                current.redacted_url()
                            )),
                        ));
                    }
                    let location = loc_hdr.to_str().map_err(|_err| {
                        A2aError::invalid_field(
                            "url",
                            "redirect Location header is not valid ASCII",
                        )
                    })?;
                    let redirect_remaining = deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .max(Duration::from_millis(1));
                    let (next_endpoint, same_origin) = tokio::time::timeout(
                        redirect_remaining,
                        self.net_policy.validate_redirect_target(
                            &current.url,
                            location,
                            req.purpose,
                            redirect_mode,
                        ),
                    )
                    .await
                    .map_err(|_elapsed| A2aError::Internal {
                        message: scrub(format!(
                            "redirect DNS resolution timed out from `{}`",
                            current.redacted_url()
                        )),
                    })?
                    .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;

                    headers.remove(header::HOST);
                    if !same_origin {
                        strip_sensitive_headers(&mut headers, req.extra_sensitive_headers);
                    }
                    if matches!(
                        streamed.status,
                        StatusCode::SEE_OTHER | StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND
                    ) && method != Method::GET
                        && method != Method::HEAD
                    {
                        method = Method::GET;
                        body = Bytes::new();
                        headers.remove(header::CONTENT_LENGTH);
                        headers.remove(header::CONTENT_TYPE);
                    }
                    current = next_endpoint;
                    hops = hops.saturating_add(1);
                    continue;
                }
            }

            let StreamingHttpResponse {
                status,
                headers: resp_headers,
                body: resp_body,
                driver: _driver_guard,
            } = streamed;

            let remaining_body = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .max(Duration::from_millis(1));
            let collected = tokio::time::timeout(
                remaining_body,
                collect_bounded_body(resp_body, self.max_response_bytes),
            )
            .await
            .map_err(|_elapsed| A2aError::Internal {
                message: scrub(format!(
                    "reading HTTP response body from `{}` timed out",
                    current.redacted_url()
                )),
            })?
            .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;

            return Ok(BufferedResponse {
                status,
                headers: resp_headers,
                body: collected,
                final_url_redacted: current.redacted_url(),
                redirect_count: hops,
            });
        }
    }

    /// Open a live streaming HTTP response (used for SSE `SendStreamingMessage` /
    /// `SubscribeToTask`). Never follows redirects automatically.
    pub async fn send_streaming(
        &self,
        req: TransportRequest<'_>,
    ) -> Result<StreamingHttpResponse, A2aError> {
        let timeout = req
            .timeout
            .unwrap_or(self.request_timeout)
            .clamp(Duration::from_millis(50), MAX_REQUEST_TIMEOUT);
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        let dns_remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        let endpoint = tokio::time::timeout(
            dns_remaining,
            self.net_policy.validate_and_resolve(req.url, req.purpose),
        )
        .await
        .map_err(|_elapsed| A2aError::Internal {
            message: scrub_error_message(
                &format!(
                    "streaming DNS resolution timed out for `{}`",
                    redact_url_for_debug(req.url)
                ),
                req.secrets_to_scrub,
            ),
        })?
        .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;

        let remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        tokio::time::timeout(
            remaining,
            self.execute_single_http(&endpoint, req.method, req.headers, req.body, false),
        )
        .await
        .map_err(|_elapsed| A2aError::Internal {
            message: scrub_error_message(
                &format!(
                    "streaming HTTP connect to `{}` timed out",
                    endpoint.redacted_url()
                ),
                req.secrets_to_scrub,
            ),
        })?
        .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))
    }

    /// Open a live HTTP/2 gRPC request/response stream over SSRF-pinned TCP/TLS (ALPN `h2` or
    /// loopback h2c when explicitly permitted by [`NetPolicy`]).
    pub async fn send_grpc(
        &self,
        req: TransportRequest<'_>,
    ) -> Result<StreamingHttpResponse, A2aError> {
        let timeout = req
            .timeout
            .unwrap_or(self.request_timeout)
            .clamp(Duration::from_millis(50), MAX_REQUEST_TIMEOUT);
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        let dns_remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        let endpoint = tokio::time::timeout(
            dns_remaining,
            self.net_policy.validate_and_resolve(req.url, req.purpose),
        )
        .await
        .map_err(|_elapsed| A2aError::Internal {
            message: scrub_error_message(
                &format!(
                    "gRPC DNS resolution timed out for `{}`",
                    redact_url_for_debug(req.url)
                ),
                req.secrets_to_scrub,
            ),
        })?
        .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))?;

        let remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        tokio::time::timeout(
            remaining,
            self.execute_single_http(&endpoint, req.method, req.headers, req.body, true),
        )
        .await
        .map_err(|_elapsed| A2aError::Internal {
            message: scrub_error_message(
                &format!("gRPC request to `{}` timed out", endpoint.redacted_url()),
                req.secrets_to_scrub,
            ),
        })?
        .map_err(|err| scrub_a2a_error(err, req.secrets_to_scrub))
    }

    async fn execute_single_http(
        &self,
        endpoint: &ValidatedEndpoint,
        method: Method,
        mut headers: HeaderMap,
        body: Bytes,
        force_http2: bool,
    ) -> Result<StreamingHttpResponse, A2aError> {
        let tcp = connect_pinned(&endpoint.pinned_addrs, self.connect_timeout).await?;

        if endpoint.url.scheme() == "https" {
            let tls_cfg = if force_http2 {
                Arc::clone(&self.tls_h2)
            } else {
                Arc::clone(&self.tls_http)
            };
            let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|err| {
                A2aError::invalid_field("url", format!("invalid TLS SNI server name: {err}"))
            })?;
            let connector = TlsConnector::from(tls_cfg);
            let tls_stream =
                tokio::time::timeout(self.connect_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_elapsed| A2aError::Internal {
                        message: format!(
                            "TLS handshake timed out for `{}`",
                            endpoint.redacted_url()
                        ),
                    })?
                    .map_err(|err| A2aError::Internal {
                        message: format!(
                            "TLS handshake failed for `{}`: {err}",
                            endpoint.redacted_url()
                        ),
                    })?;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if force_http2 || negotiated_h2 {
                send_over_http2(tls_stream, endpoint, method, headers, body).await
            } else {
                ensure_host_header(&mut headers, endpoint)?;
                send_over_http1(tls_stream, endpoint, method, headers, body).await
            }
        } else if force_http2 {
            send_over_http2(tcp, endpoint, method, headers, body).await
        } else {
            ensure_host_header(&mut headers, endpoint)?;
            send_over_http1(tcp, endpoint, method, headers, body).await
        }
    }
}

async fn connect_pinned(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, A2aError> {
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => {
                drop(stream.set_nodelay(true));
                return Ok(stream);
            }
            Ok(Err(err)) => last_err = Some(err.to_string()),
            Err(_elapsed) => last_err = Some("TCP connect timed out".to_owned()),
        }
    }
    Err(A2aError::Internal {
        message: format!(
            "failed connecting to pinned endpoint address: {}",
            last_err.unwrap_or_else(|| "no resolved addresses".to_owned())
        ),
    })
}

async fn send_over_http1<S>(
    stream: S,
    endpoint: &ValidatedEndpoint,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StreamingHttpResponse, A2aError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(CLIENT_HTTP1_MAX_BUF_BYTES)
        .handshake(io)
        .await
        .map_err(|err| A2aError::Internal {
            message: format!(
                "HTTP/1.1 handshake failed for `{}`: {err}",
                endpoint.redacted_url()
            ),
        })?;

    let driver = tokio::spawn(async move {
        drop(conn.await);
    });

    let uri = build_path_and_query_uri(&endpoint.url)?;
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let request = builder
        .body(Full::new(body))
        .map_err(|err| A2aError::Internal {
            message: format!("failed constructing HTTP/1.1 request: {err}"),
        })?;

    let response = sender
        .send_request(request)
        .await
        .map_err(|err| A2aError::Internal {
            message: format!(
                "HTTP/1.1 request failed for `{}`: {err}",
                endpoint.redacted_url()
            ),
        })?;
    let (parts, incoming) = response.into_parts();
    Ok(StreamingHttpResponse {
        status: parts.status,
        headers: parts.headers,
        body: incoming,
        driver: ConnectionDriverGuard(driver),
    })
}

async fn send_over_http2<S>(
    stream: S,
    endpoint: &ValidatedEndpoint,
    method: Method,
    mut headers: HeaderMap,
    body: Bytes,
) -> Result<StreamingHttpResponse, A2aError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(CLIENT_HTTP2_MAX_HEADER_LIST_BYTES)
        .max_frame_size(CLIENT_HTTP2_MAX_FRAME_BYTES)
        .handshake(io)
        .await
        .map_err(|err| A2aError::Internal {
            message: format!(
                "HTTP/2 handshake failed for `{}`: {err}",
                endpoint.redacted_url()
            ),
        })?;

    let driver = tokio::spawn(async move {
        drop(conn.await);
    });

    // HTTP/2 requires :scheme and :authority pseudo-headers via absolute URI and forbids Host duplication.
    headers.remove(header::HOST);
    let uri: Uri = endpoint.url.as_str().parse().map_err(|err| {
        A2aError::invalid_field("url", format!("invalid HTTP/2 request URI: {err}"))
    })?;
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let request = builder
        .body(Full::new(body))
        .map_err(|err| A2aError::Internal {
            message: format!("failed constructing HTTP/2 request: {err}"),
        })?;

    let response = sender
        .send_request(request)
        .await
        .map_err(|err| A2aError::Internal {
            message: format!(
                "HTTP/2 request failed for `{}`: {err}",
                endpoint.redacted_url()
            ),
        })?;
    let (parts, incoming) = response.into_parts();
    Ok(StreamingHttpResponse {
        status: parts.status,
        headers: parts.headers,
        body: incoming,
        driver: ConnectionDriverGuard(driver),
    })
}

fn ensure_host_header(
    headers: &mut HeaderMap,
    endpoint: &ValidatedEndpoint,
) -> Result<(), A2aError> {
    // Always overwrite Host to match the validated target endpoint (prevents stale Host leakage
    // across redirects or caller overrides).
    let host_val = HeaderValue::from_str(&endpoint.host_header_value()).map_err(|err| {
        A2aError::invalid_field("url", format!("invalid Host header value: {err}"))
    })?;
    headers.insert(header::HOST, host_val);
    Ok(())
}

fn build_path_and_query_uri(url: &url::Url) -> Result<Uri, A2aError> {
    let mut pq = url.path().to_owned();
    if pq.is_empty() {
        pq.push('/');
    }
    if let Some(query) = url.query() {
        pq.push('?');
        pq.push_str(query);
    }
    pq.parse::<Uri>()
        .map_err(|err| A2aError::invalid_field("url", format!("invalid request path/query: {err}")))
}

/// Collect a `hyper::body::Incoming` stream into `Bytes` with a strict upper bound.
pub async fn collect_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, A2aError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| A2aError::Internal {
            message: format!("HTTP body stream error: {err}"),
        })?;
        if let Ok(data) = frame.into_data() {
            let new_len = buf.len().checked_add(data.len()).ok_or_else(|| {
                A2aError::payload_too_large("HTTP body length overflow", max_bytes)
            })?;
            if new_len > max_bytes {
                return Err(A2aError::payload_too_large(
                    "HTTP response body exceeds maximum permitted size",
                    max_bytes,
                ));
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

/// Encode a protobuf payload using the canonical 5-byte gRPC Length-Prefixed-Message framing
/// (`[0u8 (uncompressed), big-endian u32 length, payload]`).
pub fn encode_grpc_frame(payload: &[u8]) -> Result<Bytes, A2aError> {
    if payload.len() > MAX_GRPC_FRAME_BYTES {
        return Err(A2aError::payload_too_large(
            "gRPC message exceeds maximum frame size",
            MAX_GRPC_FRAME_BYTES,
        ));
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_err| {
        A2aError::payload_too_large("gRPC frame length exceeds u32", MAX_GRPC_FRAME_BYTES)
    })?;
    let total_len = payload.len().checked_add(5).ok_or_else(|| {
        A2aError::payload_too_large("gRPC frame size overflow", MAX_GRPC_FRAME_BYTES)
    })?;
    let mut framed = Vec::with_capacity(total_len);
    framed.push(0_u8);
    framed.extend_from_slice(&len_u32.to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(Bytes::from(framed))
}

/// Decode a single uncompressed gRPC Length-Prefixed-Message from `bytes`, verifying exact framing
/// and size bounds.
pub fn decode_grpc_frame(bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>, A2aError> {
    let header_slice = bytes.get(..5).ok_or_else(|| {
        A2aError::codec("gRPC payload shorter than 5-byte length-prefixed frame header")
    })?;
    let [compressed, len0, len1, len2, len3]: [u8; 5] = header_slice
        .try_into()
        .map_err(|_| A2aError::codec("gRPC frame header length mismatch"))?;
    if compressed != 0 {
        return Err(A2aError::unsupported_operation(
            "compressed gRPC messages are not supported",
        ));
    }
    let length = u32::from_be_bytes([len0, len1, len2, len3]) as usize;
    if length > max_bytes {
        return Err(A2aError::payload_too_large(
            "gRPC message frame exceeds maximum permitted size",
            max_bytes,
        ));
    }
    let expected_total = length
        .checked_add(5)
        .ok_or_else(|| A2aError::payload_too_large("gRPC frame length overflow", max_bytes))?;
    if bytes.len() != expected_total {
        return Err(A2aError::codec(format!(
            "gRPC unary frame length mismatch: header declared {length} bytes, received {}",
            bytes.len().saturating_sub(5)
        )));
    }
    Ok(bytes.get(5..expected_total).unwrap_or(&[]).to_vec())
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn strip_sensitive_headers(headers: &mut HeaderMap, extra: &[HeaderName]) {
    for name in CROSS_ORIGIN_STRIPPED_HEADERS {
        headers.remove(*name);
    }
    for name in extra {
        headers.remove(name);
    }
}

fn scrub_error_message(msg: &str, secrets: &[&SecretString]) -> String {
    let redacted_secrets = redact_secrets_in_text(msg, secrets);
    // Always scrub embedded URLs (query params, credentials, fragments, and opaque `data:`/`blob:`
    // URIs) even when `secrets` is empty or URLs are wrapped in quotes/parameters.
    if redacted_secrets.contains("://")
        || redacted_secrets.contains("data:")
        || redacted_secrets.contains("blob:")
    {
        scrub_embedded_urls(&redacted_secrets)
    } else {
        redacted_secrets
    }
}

fn scrub_embedded_urls(input: &str) -> String {
    const PREFIXES: [&str; 4] = ["https://", "http://", "data:", "blob:"];
    let mut out = String::with_capacity(input.len());
    let mut cursor: usize = 0;

    while let Some(rest) = input.get(cursor..) {
        let mut next_match: Option<usize> = None;
        for prefix in PREFIXES {
            if let Some(rel_idx) = rest.find(prefix) {
                next_match = Some(match next_match {
                    Some(prev) => prev.min(rel_idx),
                    None => rel_idx,
                });
            }
        }
        let Some(rel_start) = next_match else {
            out.push_str(rest);
            break;
        };
        let abs_start = cursor.saturating_add(rel_start);
        out.push_str(input.get(cursor..abs_start).unwrap_or(""));

        let after_start = input.get(abs_start..).unwrap_or("");
        let rel_end = after_start
            .find(|ch: char| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ')' | ']' | '}' | '>')
            })
            .unwrap_or(after_start.len());
        let candidate = after_start.get(..rel_end).unwrap_or("");
        let trimmed = candidate.trim_end_matches([',', ';']);
        out.push_str(&redact_url_for_debug(trimmed));
        if trimmed.len() < candidate.len() {
            out.push_str(candidate.get(trimmed.len()..).unwrap_or(""));
        }
        cursor = abs_start.saturating_add(rel_end);
    }

    out
}

pub(crate) fn scrub_a2a_error(err: A2aError, secrets: &[&SecretString]) -> A2aError {
    match err {
        A2aError::Internal { message } => A2aError::Internal {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::InvalidParams {
            message,
            violations,
        } => A2aError::InvalidParams {
            message: scrub_error_message(&message, secrets),
            violations: violations
                .into_iter()
                .map(|violation| crate::error::FieldViolation {
                    field: scrub_error_message(&violation.field, secrets),
                    description: scrub_error_message(&violation.description, secrets),
                })
                .collect(),
        },
        A2aError::Unauthenticated { message, challenge } => A2aError::Unauthenticated {
            message: scrub_error_message(&message, secrets),
            challenge: challenge.map(|ch| scrub_error_message(&ch, secrets)),
        },
        A2aError::PermissionDenied {
            message,
            required_scope,
        } => A2aError::PermissionDenied {
            message: scrub_error_message(&message, secrets),
            required_scope,
        },
        A2aError::JsonParse { message } => A2aError::JsonParse {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::InvalidRequest { message } => A2aError::InvalidRequest {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::InvalidAgentResponse { message } => A2aError::InvalidAgentResponse {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::Signature { message } => A2aError::Signature {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::Codec { message } => A2aError::Codec {
            message: scrub_error_message(&message, secrets),
        },
        A2aError::PayloadTooLarge {
            message,
            limit_bytes,
        } => A2aError::PayloadTooLarge {
            message: scrub_error_message(&message, secrets),
            limit_bytes,
        },
        A2aError::RateLimited {
            message,
            retry_after_secs,
        } => A2aError::RateLimited {
            message: scrub_error_message(&message, secrets),
            retry_after_secs,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::scrub_a2a_error;
    use crate::{
        error::{A2aError, FieldViolation},
        model::SecretString,
    };

    #[test]
    fn scrub_a2a_error_redacts_urls_violations_and_challenges_even_with_empty_secrets() {
        let err_with_violations = A2aError::InvalidParams {
            message: "bad url https://api.example.com/v1?api_key=leak123".to_owned(),
            violations: vec![FieldViolation::new(
                "webhook",
                "rejected https://hook.example.com/cb?token=secret-query-tok and data:text/plain;base64,U0VDUkVU",
            )],
        };
        let scrubbed = scrub_a2a_error(err_with_violations, &[]);
        assert!(matches!(
            scrubbed,
            A2aError::InvalidParams {
                ref message,
                ref violations,
            } if !message.contains("leak123")
                && violations.first().is_some_and(|violation| {
                    !violation.description.contains("secret-query-tok")
                        && !violation.description.contains("U0VDUkVU")
                })
        ));

        let ch_secret = SecretString::new("challenge-secret-xyz");
        let unauth_err = A2aError::Unauthenticated {
            message: "auth failed for challenge-secret-xyz".to_owned(),
            challenge: Some(
                "Bearer realm=\"https://idp.example.com/?k=leak\", error=\"challenge-secret-xyz\""
                    .to_owned(),
            ),
        };
        let scrubbed_unauth = scrub_a2a_error(unauth_err, &[&ch_secret]);
        assert!(matches!(
            scrubbed_unauth,
            A2aError::Unauthenticated {
                ref message,
                challenge: Some(ref ch),
            } if !message.contains("challenge-secret-xyz")
                && !ch.contains("challenge-secret-xyz")
                && !ch.contains("k=leak")
        ));
    }
}
