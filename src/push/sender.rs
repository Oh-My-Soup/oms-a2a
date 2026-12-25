//! SSRF-safe Push Notification webhook sender with bounded timeout, exponential backoff retries,
//! consecutive-failure circuit breaker, and `TaskRuntime` integration (Section 4.3.3 & 13.2).

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use tokio::sync::Semaphore;

use crate::{
    MEDIA_TYPE_A2A_JSON,
    auth::TlsClientConfig,
    error::A2aError,
    model::{SecretString, StreamResponse, TaskPushNotificationConfig, ids::redact_url_for_debug},
    net_policy::{NetPolicy, RedirectMode, UrlPurpose},
    runtime::PushNotificationSink,
    transport::{PinnedHttpClient, TransportRequest},
};

/// HTTP header carrying the per-task verification token from `TaskPushNotificationConfig.token`.
pub const HEADER_A2A_NOTIFICATION_TOKEN: &str = "X-A2A-Notification-Token";

/// Default webhook request timeout (15 seconds, within A2A Section 13.2 recommended 10-30s).
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(15);

/// Minimum permitted webhook timeout (1 second).
pub const MIN_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum permitted webhook timeout (30 seconds).
pub const MAX_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum permitted retry attempts after the initial attempt.
pub const MAX_WEBHOOK_RETRIES: u32 = 8;

/// Maximum concurrent background webhook deliveries dispatched via [`PushNotificationSink`].
pub const DEFAULT_MAX_CONCURRENT_DELIVERIES: usize = 64;

/// Configuration for [`PushWebhookSender`].
#[derive(Debug, Clone)]
pub struct PushSenderConfig {
    /// Per-attempt HTTP timeout (clamped to `1..=30s`, default `15s`).
    pub timeout: Duration,
    /// Maximum retry attempts after an initial transient failure (clamped to `0..=8`, default `3`).
    pub max_retries: u32,
    /// Initial backoff delay before retry #1 (default `200ms`).
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff delay (default `5s`).
    pub max_backoff: Duration,
    /// Consecutive failure count before opening the circuit breaker for a webhook target
    /// (default `5`).
    pub circuit_breaker_threshold: u32,
    /// Cooldown duration before half-opening a tripped circuit (default `60s`).
    pub circuit_breaker_cooldown: Duration,
    /// Maximum distinct webhook circuit entries retained in memory (default `1024`).
    pub max_tracked_circuits: usize,
    /// Maximum concurrent async webhook deliveries spawned from [`PushNotificationSink`].
    pub max_concurrent_deliveries: usize,
}

impl Default for PushSenderConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            max_retries: 3,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(5),
            circuit_breaker_threshold: 5,
            circuit_breaker_cooldown: Duration::from_secs(60),
            max_tracked_circuits: 1_024,
            max_concurrent_deliveries: DEFAULT_MAX_CONCURRENT_DELIVERIES,
        }
    }
}

/// Delivery receipt returned by [`PushWebhookSender::deliver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryReceipt {
    /// HTTP 2xx status code returned by the webhook receiver.
    pub status_code: u16,
    /// Total attempts executed (1 = succeeded on first attempt).
    pub attempts: u32,
}

#[derive(Debug, Clone, Copy)]
struct CircuitState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    last_touched: Instant,
}

/// SSRF-safe Push Notification webhook sender enforcing [`NetPolicy`], bounded retries,
/// exponential backoff, consecutive-failure circuit breaking, and secret redaction.
#[derive(Clone)]
pub struct PushWebhookSender {
    http_client: PinnedHttpClient,
    config: PushSenderConfig,
    circuits: Arc<Mutex<HashMap<String, CircuitState>>>,
    concurrency: Arc<Semaphore>,
}

impl fmt::Debug for PushWebhookSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PushWebhookSender")
            .field("http_client", &self.http_client)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PushWebhookSender {
    /// Construct a [`PushWebhookSender`] with the given [`NetPolicy`], [`TlsClientConfig`], and
    /// [`PushSenderConfig`].
    pub fn new(
        net_policy: NetPolicy,
        tls_config: &TlsClientConfig,
        mut config: PushSenderConfig,
    ) -> Result<Self, A2aError> {
        config.timeout = config
            .timeout
            .clamp(MIN_WEBHOOK_TIMEOUT, MAX_WEBHOOK_TIMEOUT);
        config.max_retries = config.max_retries.min(MAX_WEBHOOK_RETRIES);
        config.circuit_breaker_threshold = config.circuit_breaker_threshold.max(1);
        config.max_tracked_circuits = config.max_tracked_circuits.max(16);
        config.max_concurrent_deliveries = config.max_concurrent_deliveries.max(1);

        let http_client = PinnedHttpClient::new(net_policy, tls_config)?
            .with_request_timeout(config.timeout)
            .with_redirect_mode(RedirectMode::DenyAll);

        let concurrency = Arc::new(Semaphore::new(config.max_concurrent_deliveries));
        Ok(Self {
            http_client,
            config,
            circuits: Arc::new(Mutex::new(HashMap::new())),
            concurrency,
        })
    }

    /// Borrow the active [`PushSenderConfig`].
    pub const fn config(&self) -> &PushSenderConfig {
        &self.config
    }

    /// Returns `true` if the circuit breaker for `webhook_url` is currently open.
    pub fn is_circuit_open(&self, webhook_url: &str) -> bool {
        let key = redact_url_for_debug(webhook_url);
        let Ok(guard) = self.circuits.lock() else {
            return false;
        };
        guard
            .get(&key)
            .and_then(|state| state.open_until)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Deliver `event` to the webhook configured in `push_config` with SSRF validation,
    /// `Authorization` + `X-A2A-Notification-Token` headers, bounded exponential backoff, and
    /// circuit-breaker protection.
    pub async fn deliver(
        &self,
        push_config: &TaskPushNotificationConfig,
        event: &StreamResponse,
    ) -> Result<DeliveryReceipt, A2aError> {
        let circuit_key = redact_url_for_debug(&push_config.url);
        self.check_circuit(&circuit_key)?;

        // Fail closed on SSRF / non-HTTPS before attempting any delivery or retry.
        let _validated = self
            .http_client
            .net_policy()
            .validate_webhook_url(&push_config.url)
            .await?;

        let payload_bytes = Bytes::from(serde_json::to_vec(event).map_err(|err| {
            A2aError::codec(format!(
                "failed serializing StreamResponse webhook body: {err}"
            ))
        })?);

        let mut base_headers = HeaderMap::new();
        base_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(MEDIA_TYPE_A2A_JSON),
        );
        let mut secrets_owned: Vec<SecretString> = Vec::new();
        let mut extra_sensitive: Vec<HeaderName> = Vec::new();

        if let Some(auth) = &push_config.authentication {
            let auth_val = match &auth.credentials {
                Some(creds) if !creds.is_empty() => {
                    secrets_owned.push(creds.clone());
                    format!("{} {}", auth.scheme.trim(), creds.expose_secret())
                }
                _ => auth.scheme.trim().to_owned(),
            };
            let hdr_val = HeaderValue::from_str(&auth_val).map_err(|_| {
                A2aError::invalid_field(
                    "authentication",
                    "invalid characters in push notification Authorization header",
                )
            })?;
            base_headers.insert(header::AUTHORIZATION, hdr_val);
            extra_sensitive.push(header::AUTHORIZATION);
        }

        if let Some(token) = &push_config.token {
            if !token.is_empty() {
                secrets_owned.push(token.clone());
                let token_name = HeaderName::from_static("x-a2a-notification-token");
                let token_val = HeaderValue::from_str(token.expose_secret()).map_err(|_| {
                    A2aError::invalid_field(
                        "token",
                        "invalid characters in push notification token header",
                    )
                })?;
                base_headers.insert(token_name.clone(), token_val);
                extra_sensitive.push(token_name);
            }
        }

        let secret_refs: Vec<&SecretString> = secrets_owned.iter().collect();
        let max_attempts = self.config.max_retries.saturating_add(1);
        let mut last_err = A2aError::Internal {
            message: format!("push notification delivery to `{circuit_key}` failed"),
        };

        for attempt in 1..=max_attempts {
            let resp_res = self
                .http_client
                .send_buffered(TransportRequest {
                    method: Method::POST,
                    url: &push_config.url,
                    purpose: UrlPurpose::PushWebhook,
                    headers: base_headers.clone(),
                    body: payload_bytes.clone(),
                    redirect_mode: Some(RedirectMode::DenyAll),
                    timeout: Some(self.config.timeout),
                    extra_sensitive_headers: &extra_sensitive,
                    secrets_to_scrub: &secret_refs,
                })
                .await;

            match resp_res {
                Ok(resp) if resp.status.is_success() => {
                    self.record_success(&circuit_key);
                    return Ok(DeliveryReceipt {
                        status_code: resp.status.as_u16(),
                        attempts: attempt,
                    });
                }
                Ok(resp) => {
                    let status = resp.status.as_u16();
                    let retryable = status == 429 || status >= 500;
                    last_err = A2aError::Internal {
                        message: format!(
                            "push webhook `{circuit_key}` returned HTTP {status} on attempt {attempt}"
                        ),
                    };
                    if !retryable {
                        self.record_failure(&circuit_key);
                        return Err(last_err);
                    }
                }
                Err(err) => {
                    // Never retry SSRF/validation rejections.
                    if matches!(err, A2aError::InvalidParams { .. }) {
                        self.record_failure(&circuit_key);
                        return Err(err);
                    }
                    last_err = err;
                }
            }

            if attempt < max_attempts {
                let shift = attempt.saturating_sub(1).min(16);
                let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
                let delay = self
                    .config
                    .initial_backoff
                    .saturating_mul(factor)
                    .min(self.config.max_backoff);
                tokio::time::sleep(delay).await;
            }
        }

        self.record_failure(&circuit_key);
        Err(last_err)
    }

    fn check_circuit(&self, key: &str) -> Result<(), A2aError> {
        let Ok(guard) = self.circuits.lock() else {
            return Ok(());
        };
        if let Some(state) = guard.get(key) {
            if let Some(open_until) = state.open_until {
                let now = Instant::now();
                if now < open_until {
                    let wait = open_until.saturating_duration_since(now).as_secs().max(1);
                    return Err(A2aError::RateLimited {
                        message: format!(
                            "push notification circuit breaker is open for `{key}` after {} consecutive failures",
                            state.consecutive_failures
                        ),
                        retry_after_secs: Some(wait),
                    });
                }
            }
        }
        Ok(())
    }

    fn record_success(&self, key: &str) {
        if let Ok(mut guard) = self.circuits.lock() {
            guard.remove(key);
        }
    }

    fn record_failure(&self, key: &str) {
        let Ok(mut guard) = self.circuits.lock() else {
            return;
        };
        let now = Instant::now();
        if !guard.contains_key(key) && guard.len() >= self.config.max_tracked_circuits {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, state)| state.last_touched)
                .map(|(circuit_key, _)| circuit_key.clone())
            {
                guard.remove(&oldest);
            }
        }
        let entry = guard.entry(key.to_owned()).or_insert(CircuitState {
            consecutive_failures: 0,
            open_until: None,
            last_touched: now,
        });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_touched = now;
        if entry.consecutive_failures >= self.config.circuit_breaker_threshold {
            entry.open_until = now.checked_add(self.config.circuit_breaker_cooldown);
        }
    }
}

impl PushNotificationSink for PushWebhookSender {
    fn notify(&self, configs: Vec<TaskPushNotificationConfig>, event: StreamResponse) {
        for cfg in configs {
            let sender = self.clone();
            let ev = event.clone();
            if let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() {
                tokio::spawn(async move {
                    let _permit = permit;
                    drop(sender.deliver(&cfg, &ev).await);
                });
            }
        }
    }
}
