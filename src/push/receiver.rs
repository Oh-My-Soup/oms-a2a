//! Hardened Push Notification webhook receiver verifying auth credentials and
//! `X-A2A-Notification-Token` in constant time (`subtle`), enforcing expected task ID allowlists,
//! bounded idempotency deduplication, rate limiting, and bounded request body sizes
//! (Section 4.3.3 & 13.2).

use std::{
    collections::{HashSet, VecDeque},
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder as AutoConnBuilder,
};
use sha2::{Digest as _, Sha256};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};

use crate::{
    MEDIA_TYPE_A2A_JSON,
    auth::{TokenBucketRateLimiter, constant_time_eq_str},
    error::A2aError,
    model::{AuthenticationInfo, SecretString, StreamResponse, TaskId},
    push::sender::HEADER_A2A_NOTIFICATION_TOKEN,
    transport::collect_bounded_body,
};

/// Default maximum webhook POST body size accepted by [`PushWebhookReceiver`] (1 MiB).
pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;

/// Default bounded capacity of the SHA-256 idempotency deduplication cache.
pub const DEFAULT_MAX_DEDUPE_ENTRIES: usize = 4_096;

/// Default maximum concurrent client connections accepted by [`PushWebhookReceiver`].
pub const DEFAULT_MAX_CONCURRENT_WEBHOOK_CONNECTIONS: usize = 256;

/// Default maximum HTTP header buffer / header-list size accepted by [`PushWebhookReceiver`] (64 KiB).
pub const DEFAULT_MAX_WEBHOOK_HEADER_BYTES: usize = 64 * 1024;

/// Default HTTP/1.1 header read deadline for [`PushWebhookReceiver`].
pub const DEFAULT_WEBHOOK_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Default request body read deadline for [`PushWebhookReceiver`].
pub const DEFAULT_WEBHOOK_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Async handler invoked for each verified, non-duplicate push notification event.
#[async_trait]
pub trait PushEventHandler: Send + Sync + 'static {
    /// Process an authenticated, allowlisted, deduplicated [`StreamResponse`] notification.
    async fn handle_notification(&self, event: StreamResponse) -> Result<(), A2aError>;
}

/// Configuration for [`PushWebhookReceiver`].
#[derive(Clone)]
pub struct PushReceiverConfig {
    /// Optional expected `Authorization` scheme + credentials verified in constant time.
    pub expected_auth: Option<AuthenticationInfo>,
    /// Optional expected `X-A2A-Notification-Token` header verified in constant time.
    pub expected_token: Option<SecretString>,
    /// Maximum accepted webhook POST body bytes (default 1 MiB).
    pub max_body_bytes: usize,
    /// Maximum SHA-256 payload digests retained for idempotency deduplication (default 4096).
    pub max_dedupe_entries: usize,
    /// Optional per-caller IP token-bucket rate limiter.
    pub rate_limiter: Option<Arc<TokenBucketRateLimiter>>,
    /// Enforce explicit task ID allowlisting (default `true`; fail closed when enabled!).
    pub require_task_allowlist: bool,
    /// Maximum simultaneous open webhook connections (default 256).
    pub max_concurrent_connections: usize,
    /// Maximum HTTP header buffer / header-list bytes (default 64 KiB).
    pub max_header_bytes: usize,
    /// Deadline for reading HTTP/1.1 request headers (default 15s).
    pub header_read_timeout: Duration,
    /// Deadline for collecting a bounded webhook request body (default 15s).
    pub body_read_timeout: Duration,
}

impl Default for PushReceiverConfig {
    fn default() -> Self {
        Self {
            expected_auth: None,
            expected_token: None,
            max_body_bytes: DEFAULT_MAX_WEBHOOK_BODY_BYTES,
            max_dedupe_entries: DEFAULT_MAX_DEDUPE_ENTRIES,
            rate_limiter: None,
            require_task_allowlist: true,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WEBHOOK_CONNECTIONS,
            max_header_bytes: DEFAULT_MAX_WEBHOOK_HEADER_BYTES,
            header_read_timeout: DEFAULT_WEBHOOK_HEADER_READ_TIMEOUT,
            body_read_timeout: DEFAULT_WEBHOOK_BODY_READ_TIMEOUT,
        }
    }
}

impl fmt::Debug for PushReceiverConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PushReceiverConfig")
            .field("expected_auth", &self.expected_auth)
            .field("has_expected_token", &self.expected_token.is_some())
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_dedupe_entries", &self.max_dedupe_entries)
            .field("has_rate_limiter", &self.rate_limiter.is_some())
            .field("require_task_allowlist", &self.require_task_allowlist)
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .field("max_header_bytes", &self.max_header_bytes)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("body_read_timeout", &self.body_read_timeout)
            .finish()
    }
}

struct DedupeCache {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    capacity: usize,
}

impl DedupeCache {
    fn new(capacity: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(16),
        }
    }

    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.seen.contains(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if self.seen.contains(&digest) {
            return;
        }
        while self.seen.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(digest);
        self.order.push_back(digest);
    }
}

/// Hardened A2A Push Notification webhook receiver usable standalone or mounted inside a `hyper`
/// server.
pub struct PushWebhookReceiver {
    config: PushReceiverConfig,
    handler: Arc<dyn PushEventHandler>,
    allowed_tasks: RwLock<HashSet<TaskId>>,
    dedupe: Mutex<DedupeCache>,
}

impl fmt::Debug for PushWebhookReceiver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PushWebhookReceiver")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PushWebhookReceiver {
    /// Create a new [`PushWebhookReceiver`] invoking `handler` for verified events.
    pub fn new(config: PushReceiverConfig, handler: Arc<dyn PushEventHandler>) -> Self {
        let dedupe_cap = config.max_dedupe_entries;
        Self {
            config,
            handler,
            allowed_tasks: RwLock::new(HashSet::new()),
            dedupe: Mutex::new(DedupeCache::new(dedupe_cap)),
        }
    }

    /// Add `task_id` to the receiver's expected task allowlist.
    pub fn allow_task(&self, task_id: TaskId) {
        if let Ok(mut guard) = self.allowed_tasks.write() {
            guard.insert(task_id);
        }
    }

    /// Remove `task_id` from the receiver's expected task allowlist.
    pub fn disallow_task(&self, task_id: &TaskId) {
        if let Ok(mut guard) = self.allowed_tasks.write() {
            guard.remove(task_id);
        }
    }

    /// Handle one incoming webhook HTTP request with full constant-time verification, task ID
    /// allowlist enforcement, bounded body size, rate limiting, and idempotent replay dedupe.
    pub async fn handle_request(
        &self,
        req: Request<Incoming>,
        remote_addr: SocketAddr,
    ) -> Response<Full<Bytes>> {
        if req.method() != Method::POST {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                r#"{"error":"method not allowed"}"#,
                None,
            );
        }

        if let Some(limiter) = &self.config.rate_limiter {
            if let Err(err) = limiter.check_and_consume(&remote_addr.ip().to_string()) {
                let retry_after = match err {
                    A2aError::RateLimited {
                        retry_after_secs, ..
                    } => retry_after_secs,
                    _ => None,
                };
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    r#"{"error":"rate limit exceeded"}"#,
                    retry_after,
                );
            }
        }

        let headers = req.headers();
        let Ok(notification_token_hdr) =
            single_trimmed_header(headers, HEADER_A2A_NOTIFICATION_TOKEN)
        else {
            return json_response(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"duplicate or invalid notification token header"}"#,
                None,
            );
        };
        let Ok(auth_header_val) = single_trimmed_header(headers, header::AUTHORIZATION) else {
            return json_response(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"duplicate or invalid webhook Authorization header"}"#,
                None,
            );
        };

        if let Some(expected_token) = &self.config.expected_token {
            match notification_token_hdr {
                Some(tok) if constant_time_eq_str(tok, expected_token.expose_secret()) => {}
                _ => {
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        r#"{"error":"invalid or missing notification token"}"#,
                        None,
                    );
                }
            }
        }

        if let Some(expected_auth) = &self.config.expected_auth {
            let expected_full = match &expected_auth.credentials {
                Some(creds) if !creds.is_empty() => {
                    format!("{} {}", expected_auth.scheme.trim(), creds.expose_secret())
                }
                _ => expected_auth.scheme.trim().to_owned(),
            };
            match auth_header_val {
                Some(auth_hdr) if verify_auth_header_ct(auth_hdr, &expected_full) => {}
                _ => {
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        r#"{"error":"invalid or missing webhook Authorization credentials"}"#,
                        None,
                    );
                }
            }
        }

        let body_bytes = match tokio::time::timeout(
            self.config.body_read_timeout,
            collect_bounded_body(req.into_body(), self.config.max_body_bytes),
        )
        .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(A2aError::PayloadTooLarge { .. })) => {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    r#"{"error":"webhook payload exceeds maximum permitted size"}"#,
                    None,
                );
            }
            Ok(Err(_)) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"failed reading webhook request body"}"#,
                    None,
                );
            }
            Err(_) => {
                return json_response(
                    StatusCode::REQUEST_TIMEOUT,
                    r#"{"error":"webhook request body read timed out"}"#,
                    None,
                );
            }
        };

        let event: StreamResponse = match serde_json::from_slice(&body_bytes) {
            Ok(ev) => ev,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"invalid StreamResponse JSON payload"}"#,
                    None,
                );
            }
        };

        if self.config.require_task_allowlist {
            let Some(task_id) = extract_event_task_id(&event) else {
                return json_response(
                    StatusCode::FORBIDDEN,
                    r#"{"error":"notification payload missing expected taskId"}"#,
                    None,
                );
            };
            let allowed = self
                .allowed_tasks
                .read()
                .is_ok_and(|guard| guard.contains(task_id));
            if !allowed {
                return json_response(
                    StatusCode::FORBIDDEN,
                    r#"{"error":"taskId is not in the expected push notification allowlist"}"#,
                    None,
                );
            }
        }

        let digest_arr: [u8; 32] = Sha256::digest(&body_bytes).into();
        let is_duplicate = self
            .dedupe
            .lock()
            .is_ok_and(|guard| guard.contains(&digest_arr));
        if is_duplicate {
            return json_response(
                StatusCode::OK,
                r#"{"acknowledged":true,"duplicate":true}"#,
                None,
            );
        }

        if self.handler.handle_notification(event).await.is_err() {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"push notification handler failed"}"#,
                None,
            );
        }

        if let Ok(mut guard) = self.dedupe.lock() {
            guard.insert(digest_arr);
        }

        json_response(
            StatusCode::OK,
            r#"{"acknowledged":true,"duplicate":false}"#,
            None,
        )
    }

    /// Bind and spawn this receiver on `addr` using `hyper` HTTP/1.1 + HTTP/2.
    pub async fn bind_and_spawn(
        self: Arc<Self>,
        addr: SocketAddr,
    ) -> Result<BoundPushReceiver, A2aError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|err| A2aError::Internal {
                message: format!("failed binding push webhook receiver on {addr}: {err}"),
            })?;
        let local_addr = listener.local_addr().map_err(|err| A2aError::Internal {
            message: format!("failed reading push webhook receiver local address: {err}"),
        })?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let conn_limit = Arc::new(Semaphore::new(
            self.config.max_concurrent_connections.max(1),
        ));
        let receiver = Arc::clone(&self);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            continue;
                        };
                        drop(stream.set_nodelay(true));
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let recv_conn = Arc::clone(&receiver);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let max_header_bytes = recv_conn.config.max_header_bytes.max(8 * 1024);
                            let header_timeout = recv_conn.config.header_read_timeout;
                            let io = TokioIo::new(stream);
                            let service = service_fn(move |req: Request<Incoming>| {
                                let recv_req = Arc::clone(&recv_conn);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        recv_req.handle_request(req, peer_addr).await,
                                    )
                                }
                            });
                            let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                            builder
                                .http1()
                                .timer(TokioTimer::new())
                                .max_buf_size(max_header_bytes)
                                .header_read_timeout(header_timeout);
                            builder
                                .http2()
                                .max_header_list_size(
                                    u32::try_from(max_header_bytes).unwrap_or(64 * 1024),
                                )
                                .max_frame_size(16 * 1024);
                            drop(builder.serve_connection(io, service).await);
                        });
                    }
                }
            }
        });

        Ok(BoundPushReceiver {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }
}

/// Running background handle for a bound [`PushWebhookReceiver`].
pub struct BoundPushReceiver {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl BoundPushReceiver {
    /// Bound socket address of the receiver.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shut down the webhook receiver listener.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent: bool = tx.send(()).is_ok();
        }
        self.task.abort();
    }
}

impl Drop for BoundPushReceiver {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent: bool = tx.send(()).is_ok();
        }
        self.task.abort();
    }
}

fn single_trimmed_header<'a>(
    headers: &'a http::HeaderMap,
    name: impl header::AsHeaderName,
) -> Result<Option<&'a str>, &'static str> {
    let mut found: Option<&'a str> = None;
    for val in headers.get_all(name) {
        if found.is_some() {
            return Err("duplicate header");
        }
        let text = val.to_str().map_err(|_| "non-ascii header")?;
        found = Some(text.trim());
    }
    Ok(found)
}

fn verify_auth_header_ct(provided: &str, expected: &str) -> bool {
    // Compare HTTP auth scheme case-insensitively per RFC 9110 Section 11.1, and credentials in
    // constant time.
    match (
        provided.split_once(char::is_whitespace),
        expected.split_once(char::is_whitespace),
    ) {
        (Some((p_scheme, p_creds)), Some((e_scheme, e_creds))) => {
            p_scheme.eq_ignore_ascii_case(e_scheme)
                && constant_time_eq_str(p_creds.trim(), e_creds.trim())
        }
        (None, None) => provided.eq_ignore_ascii_case(expected),
        _ => false,
    }
}

fn extract_event_task_id(event: &StreamResponse) -> Option<&TaskId> {
    match event {
        StreamResponse::Task(task) => Some(&task.id),
        StreamResponse::StatusUpdate(update) => Some(&update.task_id),
        StreamResponse::ArtifactUpdate(update) => Some(&update.task_id),
        StreamResponse::Message(msg) => msg.task_id.as_ref(),
    }
}

fn json_response(
    status: StatusCode,
    body: &'static str,
    retry_after_secs: Option<u64>,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, MEDIA_TYPE_A2A_JSON);
    if let Some(secs) = retry_after_secs {
        builder = builder.header(header::RETRY_AFTER, secs.to_string());
    }
    builder
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
