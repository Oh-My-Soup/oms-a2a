//! Multi-binding A2A v1.0.1 + v0.3.0 server serving Agent Card discovery, JSON-RPC 2.0,
//! HTTP+JSON/REST, and gRPC/HTTP2 over a single `hyper` 1.x HTTP/1.1 + HTTP/2 listener with
//! optional TLS 1.3 / mTLS, HSTS, inbound authentication, and rate limiting.

pub mod discovery;
pub mod grpc;
pub mod jsonrpc;
pub mod rest;
pub mod sse;

use std::{
    convert::Infallible,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder as AutoConnBuilder,
};
use percent_encoding::percent_decode_str;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    WELL_KNOWN_AGENT_CARD_PATH,
    auth::{
        AuthContext, ClientCertIdentity, InboundAuthenticator, TlsServerConfig,
        TokenBucketRateLimiter,
    },
    compat::ProtocolVersion,
    error::A2aError,
    model::TenantId,
    net_policy::NetPolicy,
    runtime::TaskRuntime,
    server::{
        discovery::{DiscoveryDocuments, WELL_KNOWN_JWKS_PATH, WELL_KNOWN_V03_AGENT_CARD_PATH},
        grpc::{grpc_error_response, handle_grpc_request, is_grpc_service_path},
        jsonrpc::{handle_jsonrpc_request, jsonrpc_error_response},
        rest::{handle_rest_request, http_error_response, match_rest_route},
        sse::ChannelBody,
    },
    signing::Jwks,
    transport::collect_bounded_body,
};

/// Default maximum HTTP request body size accepted by [`A2aServer`] (16 MiB).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum HTTP header section size accepted by [`A2aServer`] (64 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Default maximum concurrent client TCP/TLS connections served simultaneously.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 1_024;

/// Default timeout for completing a client TLS handshake before dropping the connection.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for reading HTTP/1.1 request headers before closing the connection.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for collecting a bounded HTTP request body.
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default HSTS `max-age` emitted whenever TLS is enabled (1 year).
pub const DEFAULT_HSTS_MAX_AGE_SECS: u64 = 31_536_000;

/// Configuration for [`A2aServer`].
#[derive(Clone)]
pub struct A2aServerConfig {
    /// Socket address to bind (`127.0.0.1:8080` by default — safe loopback bind).
    pub bind_addr: SocketAddr,
    /// Endpoint path serving JSON-RPC 2.0 `POST` requests (default `"/rpc"`).
    pub jsonrpc_path: String,
    /// Optional path prefix mounted in front of HTTP+JSON/REST routes (default `""`).
    pub rest_prefix: String,
    /// Whether to serve the v0.3.0 legacy `GET /.well-known/agent.json` discovery alias.
    pub enable_v03_agent_json_alias: bool,
    /// `Cache-Control` header applied to discovery endpoints (Section 8.6.1).
    pub card_cache_control: String,
    /// Supported A2A protocol versions negotiated via `A2A-Version` (default `[1.0, 0.3]`).
    pub supported_versions: Vec<ProtocolVersion>,
    /// Maximum incoming request body size in bytes (default 16 MiB).
    pub max_request_body_bytes: usize,
    /// Maximum HTTP header list / buffer size in bytes (default 64 KiB).
    pub max_header_bytes: usize,
    /// Maximum simultaneous open connections (default 1024).
    pub max_concurrent_connections: usize,
    /// Deadline for completing a client TLS handshake before dropping the connection (default 10s).
    pub tls_handshake_timeout: Duration,
    /// Deadline for reading HTTP/1.1 request headers (default 15s).
    pub header_read_timeout: Duration,
    /// Deadline for collecting a bounded request body (default 30s).
    pub body_read_timeout: Duration,
    /// `Strict-Transport-Security` max-age seconds emitted when TLS is active.
    pub hsts_max_age_secs: u64,
    /// Optional TLS 1.3 / mTLS server configuration.
    pub tls: Option<TlsServerConfig>,
    /// Optional public JWKS document served at `GET /.well-known/jwks.json`.
    pub jwks: Option<Jwks>,
    /// Outbound network policy enforced when validating client-registered push webhook URLs.
    pub net_policy: NetPolicy,
}

impl Default for A2aServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            jsonrpc_path: "/rpc".to_owned(),
            rest_prefix: String::new(),
            enable_v03_agent_json_alias: true,
            card_cache_control: "public, max-age=300".to_owned(),
            supported_versions: vec![ProtocolVersion::V1_0, ProtocolVersion::V0_3],
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            hsts_max_age_secs: DEFAULT_HSTS_MAX_AGE_SECS,
            tls: None,
            jwks: None,
            net_policy: NetPolicy::strict(),
        }
    }
}

impl fmt::Debug for A2aServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("jsonrpc_path", &self.jsonrpc_path)
            .field("rest_prefix", &self.rest_prefix)
            .field(
                "enable_v03_agent_json_alias",
                &self.enable_v03_agent_json_alias,
            )
            .field("supported_versions", &self.supported_versions)
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .field("max_header_bytes", &self.max_header_bytes)
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .field("tls_handshake_timeout", &self.tls_handshake_timeout)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("body_read_timeout", &self.body_read_timeout)
            .field("has_tls", &self.tls.is_some())
            .field("has_jwks", &self.jwks.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) struct ServerState {
    pub(crate) runtime: Arc<TaskRuntime>,
    pub(crate) authenticator: Arc<dyn InboundAuthenticator>,
    pub(crate) rate_limiter: Option<Arc<TokenBucketRateLimiter>>,
    pub(crate) discovery: DiscoveryDocuments,
    pub(crate) config: A2aServerConfig,
    pub(crate) hsts_header: Option<String>,
}

/// Multi-binding A2A server exposing Discovery, JSON-RPC 2.0, HTTP+JSON/REST, and gRPC/HTTP2
/// backed by a shared [`TaskRuntime`].
pub struct A2aServer {
    state: Arc<ServerState>,
    tls_acceptor: Option<TlsAcceptor>,
}

impl fmt::Debug for A2aServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aServer")
            .field("config", &self.state.config)
            .field("tls_enabled", &self.tls_acceptor.is_some())
            .finish_non_exhaustive()
    }
}

impl A2aServer {
    /// Construct a new [`A2aServer`] backed by `runtime`, `authenticator`, and `config`.
    pub fn new(
        runtime: Arc<TaskRuntime>,
        authenticator: Arc<dyn InboundAuthenticator>,
        rate_limiter: Option<Arc<TokenBucketRateLimiter>>,
        config: A2aServerConfig,
    ) -> Result<Self, A2aError> {
        let tls_acceptor = match &config.tls {
            Some(tls_cfg) => Some(TlsAcceptor::from(tls_cfg.build_rustls_config()?)),
            None => None,
        };
        let hsts_header = if tls_acceptor.is_some() {
            Some(format!(
                "max-age={}; includeSubDomains",
                config.hsts_max_age_secs
            ))
        } else {
            None
        };
        let discovery = DiscoveryDocuments::build(
            runtime.agent_card(),
            config.enable_v03_agent_json_alias,
            config.jwks.as_ref(),
            config.card_cache_control.clone(),
        )?;

        let state = Arc::new(ServerState {
            runtime,
            authenticator,
            rate_limiter,
            discovery,
            config,
            hsts_header,
        });
        Ok(Self {
            state,
            tls_acceptor,
        })
    }

    /// Bind the TCP listener and spawn the background server loop, returning a [`BoundA2aServer`]
    /// handle exposing the actual bound address (supports port `0` ephemeral binding for tests).
    pub async fn bind_and_spawn(self) -> Result<BoundA2aServer, A2aError> {
        let listener = TcpListener::bind(self.state.config.bind_addr)
            .await
            .map_err(|err| A2aError::Internal {
                message: format!(
                    "failed binding A2A server on {}: {err}",
                    self.state.config.bind_addr
                ),
            })?;
        let local_addr = listener.local_addr().map_err(|err| A2aError::Internal {
            message: format!("failed querying A2A server local address: {err}"),
        })?;
        let is_tls = self.tls_acceptor.is_some();
        let state = Arc::clone(&self.state);
        let acceptor = self.tls_acceptor;
        let conn_limit = Arc::new(Semaphore::new(
            state.config.max_concurrent_connections.max(1),
        ));

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((tcp_stream, peer_addr)) = accepted else {
                            continue;
                        };
                        drop(tcp_stream.set_nodelay(true));
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            drop(tcp_stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(tls_acc) = conn_acceptor {
                                if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                    conn_state.config.tls_handshake_timeout,
                                    tls_acc.accept(tcp_stream),
                                )
                                .await
                                {
                                    let client_cert = tls_stream
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|certs| certs.first())
                                        .and_then(|leaf| ClientCertIdentity::from_der(leaf).ok());
                                    serve_connection(
                                        tls_stream,
                                        conn_state,
                                        peer_addr,
                                        client_cert,
                                    )
                                    .await;
                                }
                            } else {
                                serve_connection(tcp_stream, conn_state, peer_addr, None).await;
                            }
                        });
                    }
                }
            }
        });

        Ok(BoundA2aServer {
            local_addr,
            is_tls,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }
}

/// Running handle for a bound [`A2aServer`].
pub struct BoundA2aServer {
    local_addr: SocketAddr,
    is_tls: bool,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl fmt::Debug for BoundA2aServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundA2aServer")
            .field("local_addr", &self.local_addr)
            .field("is_tls", &self.is_tls)
            .finish_non_exhaustive()
    }
}

impl BoundA2aServer {
    /// Bound socket address of the running server.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Base URL (`http://...` or `https://...`) for contacting this server.
    pub fn base_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://{}", self.local_addr)
    }

    /// Stop accepting connections and terminate the background server task.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent: bool = tx.send(()).is_ok();
        }
        self.task.abort();
    }
}

impl Drop for BoundA2aServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent: bool = tx.send(()).is_ok();
        }
        self.task.abort();
    }
}

async fn serve_connection<S>(
    stream: S,
    state: Arc<ServerState>,
    peer_addr: SocketAddr,
    client_cert: Option<ClientCertIdentity>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cert_arc = client_cert.map(Arc::new);
    let max_header_bytes = state.config.max_header_bytes.max(8 * 1024);
    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_buf_size(max_header_bytes)
        .header_read_timeout(state.config.header_read_timeout);
    builder
        .http2()
        .max_header_list_size(u32::try_from(max_header_bytes).unwrap_or(64 * 1024))
        .max_frame_size(16 * 1024);

    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        let req_cert = cert_arc.clone();
        async move {
            Ok::<_, Infallible>(
                route_request(&req_state, req, peer_addr, req_cert.as_deref()).await,
            )
        }
    });

    drop(builder.serve_connection(io, service).await);
}

#[derive(Debug, Clone, Copy)]
enum BindingKind {
    JsonRpc,
    Rest,
    Grpc,
}

async fn route_request(
    state: &Arc<ServerState>,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    client_cert: Option<&ClientCertIdentity>,
) -> Response<ChannelBody> {
    let hsts = state.hsts_header.as_deref();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(ToOwned::to_owned);

    // 1. Public Discovery endpoints (`GET /.well-known/...`) — no auth required, optional IP rate
    //    limit.
    if method == Method::GET {
        if path == WELL_KNOWN_AGENT_CARD_PATH {
            if let Err(err) = check_ip_rate_limit(state, peer_addr) {
                return http_error_response(&err, hsts);
            }
            return state.discovery.serve_v1_card(req.headers(), hsts);
        }
        if path == WELL_KNOWN_V03_AGENT_CARD_PATH {
            if let Err(err) = check_ip_rate_limit(state, peer_addr) {
                return http_error_response(&err, hsts);
            }
            if let Some(resp) = state.discovery.serve_v03_card(req.headers(), hsts) {
                return resp;
            }
            return not_found_response(hsts);
        }
        if path == WELL_KNOWN_JWKS_PATH {
            if let Err(err) = check_ip_rate_limit(state, peer_addr) {
                return http_error_response(&err, hsts);
            }
            if let Some(resp) = state.discovery.serve_jwks(req.headers(), hsts) {
                return resp;
            }
            return not_found_response(hsts);
        }
    }

    // 2. Classify binding (gRPC vs JSON-RPC vs HTTP+JSON/REST).
    let is_grpc = method == Method::POST && is_grpc_service_path(&path);
    let jsonrpc_match = if !is_grpc && method == Method::POST {
        match_jsonrpc_path(&path, &state.config.jsonrpc_path)
    } else {
        Ok(JsonRpcPathMatch::NotMatched)
    };
    let rest_match = if !is_grpc && matches!(jsonrpc_match, Ok(JsonRpcPathMatch::NotMatched)) {
        match_rest_route(&method, &path, &state.config.rest_prefix)
    } else {
        Ok(None)
    };

    let binding = if is_grpc {
        BindingKind::Grpc
    } else if matches!(jsonrpc_match, Ok(JsonRpcPathMatch::Matched { .. }) | Err(_)) {
        BindingKind::JsonRpc
    } else if matches!(rest_match, Ok(Some(_)) | Err(_)) {
        BindingKind::Rest
    } else {
        return not_found_response(hsts);
    };

    // 3. Enforce pre-authentication per-IP rate limit BEFORE invoking authenticator (defends
    //    against unauthenticated JWT/JWKS/crypto DoS).
    if let Err(err) = check_ip_rate_limit(state, peer_addr) {
        return binding_error(binding, &err, hsts);
    }

    // 4. Enforce inbound authentication BEFORE reading body or touching runtime state.
    let auth_ctx = AuthContext {
        headers: req.headers(),
        query: query.as_deref(),
        client_cert,
        remote_addr: peer_addr,
    };
    let caller = match state.authenticator.authenticate(&auth_ctx).await {
        Ok(identity) => identity,
        Err(err) => return binding_error(binding, &err, hsts),
    };

    // 5. Enforce post-authentication per-caller rate limit (scoped by tenant + auth scheme +
    //    principal so distinct schemes cannot collide).
    if let Some(limiter) = &state.rate_limiter {
        let bucket_key = match caller.tenant() {
            Some(tenant) => format!(
                "caller:{}:{}:{}",
                tenant.as_str(),
                caller.normalized_auth_scheme(),
                caller.principal()
            ),
            None => format!(
                "caller:default:{}:{}",
                caller.normalized_auth_scheme(),
                caller.principal()
            ),
        };
        if let Err(err) = limiter.check_and_consume(&bucket_key) {
            return binding_error(binding, &err, hsts);
        }
    }

    // 6. Collect bounded request body under explicit read deadline.
    let headers = req.headers().clone();
    let body = match tokio::time::timeout(
        state.config.body_read_timeout,
        collect_bounded_body(req.into_body(), state.config.max_request_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => return binding_error(binding, &err, hsts),
        Err(_) => {
            let err = A2aError::InvalidRequest {
                message: "request body read timed out".to_owned(),
            };
            return binding_error(binding, &err, hsts);
        }
    };

    // 7. Dispatch to the matched binding.
    match binding {
        BindingKind::Grpc => {
            handle_grpc_request(
                state,
                &caller,
                &path,
                &headers,
                query.as_deref(),
                body,
                hsts,
            )
            .await
        }
        BindingKind::JsonRpc => match jsonrpc_match {
            Ok(JsonRpcPathMatch::Matched {
                tenant: path_tenant,
            }) => {
                handle_jsonrpc_request(
                    state,
                    &caller,
                    &headers,
                    query.as_deref(),
                    path_tenant,
                    body,
                    hsts,
                )
                .await
            }
            Err(err) => jsonrpc_error_response(&serde_json::Value::Null, &err, hsts),
            Ok(JsonRpcPathMatch::NotMatched) => not_found_response(hsts),
        },
        BindingKind::Rest => match rest_match {
            Ok(Some(route)) => {
                handle_rest_request(
                    state,
                    &caller,
                    route,
                    &headers,
                    query.as_deref(),
                    body,
                    hsts,
                )
                .await
            }
            Err(err) => http_error_response(&err, hsts),
            Ok(None) => not_found_response(hsts),
        },
    }
}

#[derive(Debug, Clone)]
enum JsonRpcPathMatch {
    NotMatched,
    Matched { tenant: Option<TenantId> },
}

fn match_jsonrpc_path(path: &str, configured_path: &str) -> Result<JsonRpcPathMatch, A2aError> {
    let norm_cfg = if configured_path.is_empty() {
        "/"
    } else {
        configured_path
    };
    if path == norm_cfg {
        return Ok(JsonRpcPathMatch::Matched { tenant: None });
    }
    // Also accept `/{tenant}<jsonrpc_path>` when `jsonrpc_path` is non-root (e.g. `/{tenant}/rpc`).
    if norm_cfg != "/" {
        if let Some(prefix) = path.strip_suffix(norm_cfg) {
            let trimmed = prefix.trim_start_matches('/');
            if !trimmed.is_empty() && !trimmed.contains('/') {
                let decoded = percent_decode_str(trimmed)
                    .decode_utf8()
                    .map(std::borrow::Cow::into_owned)
                    .map_err(|_| {
                        A2aError::invalid_field("tenant", "invalid UTF-8 in tenant path segment")
                    })?;
                let tenant = TenantId::new(decoded)?;
                return Ok(JsonRpcPathMatch::Matched {
                    tenant: Some(tenant),
                });
            }
        }
    }
    Ok(JsonRpcPathMatch::NotMatched)
}

pub(crate) async fn validate_server_push_url(
    state: &ServerState,
    url: &str,
) -> Result<(), A2aError> {
    if state.runtime.agent_card().capabilities.push_notifications != Some(true) {
        return Err(A2aError::push_notification_not_supported());
    }
    let _validated = state.config.net_policy.validate_webhook_url(url).await?;
    Ok(())
}

fn check_ip_rate_limit(state: &ServerState, peer_addr: SocketAddr) -> Result<(), A2aError> {
    if let Some(limiter) = &state.rate_limiter {
        limiter.check_and_consume(&format!("ip:{}", peer_addr.ip()))?;
    }
    Ok(())
}

fn binding_error(
    binding: BindingKind,
    err: &A2aError,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    match binding {
        BindingKind::JsonRpc => jsonrpc_error_response(&serde_json::Value::Null, err, hsts_value),
        BindingKind::Rest => http_error_response(err, hsts_value),
        BindingKind::Grpc => grpc_error_response(err, hsts_value),
    }
}

fn not_found_response(hsts_value: Option<&str>) -> Response<ChannelBody> {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, crate::MEDIA_TYPE_A2A_JSON);
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    builder
        .body(ChannelBody::from_bytes(Bytes::from_static(
            br#"{"error":{"code":404,"status":"NOT_FOUND","message":"endpoint not found"}}"#,
        )))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}
