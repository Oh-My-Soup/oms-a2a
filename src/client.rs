//! Multi-binding A2A v1.0.1 + v0.3.0 client supporting Agent Card discovery (with `ETag` caching,
//! v0.3.0 fallback, and optional JWS verification), Section 8.3.2 interface selection + automatic
//! binding fallback, and all 11 operations across JSON-RPC 2.0, HTTP+JSON/REST, and gRPC/HTTP2.

pub mod discovery;
pub mod grpc;
pub mod jsonrpc;
pub mod rest;
pub mod sse;

use std::{fmt, sync::Arc, time::Duration};

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::{
    HEADER_A2A_EXTENSIONS, HEADER_A2A_VERSION,
    auth::{OutboundAuth, TlsClientConfig},
    client::{
        discovery::{
            CardVerificationConfig, DiscoveryCache, DiscoveryResult, MAX_CACHED_CARDS,
            discover_agent_card,
        },
        grpc::GrpcStreamReader,
        jsonrpc::decode_jsonrpc_sse_frame,
        rest::decode_rest_sse_frame,
        sse::{DEFAULT_MAX_SSE_EVENT_BYTES, SseEventReader},
    },
    compat::ProtocolVersion,
    error::A2aError,
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest, ExtensionUri,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON,
        PROTOCOL_BINDING_JSONRPC, SendMessageRequest, SendMessageResponse, StreamResponse,
        SubscribeToTaskRequest, Task, TaskPushNotificationConfig, TenantId,
        ids::redact_url_for_debug,
    },
    net_policy::{NetPolicy, RedirectMode},
    transport::{
        DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT,
        PinnedHttpClient,
    },
};

/// Default maximum events consumed from a single client stream before failing closed (`CS-37`).
pub const DEFAULT_MAX_STREAM_EVENTS: usize = 100_000;

/// Supported standard A2A protocol bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolBinding {
    /// JSON-RPC 2.0 over HTTP(S) (`JSONRPC`).
    JsonRpc,
    /// HTTP+JSON/REST (`HTTP+JSON`).
    HttpJson,
    /// gRPC over HTTP/2 (`GRPC`).
    Grpc,
}

impl ProtocolBinding {
    /// Canonical `AgentInterface.protocolBinding` wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsonRpc => PROTOCOL_BINDING_JSONRPC,
            Self::HttpJson => PROTOCOL_BINDING_HTTP_JSON,
            Self::Grpc => PROTOCOL_BINDING_GRPC,
        }
    }

    /// Parse a canonical `protocolBinding` string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            PROTOCOL_BINDING_JSONRPC => Some(Self::JsonRpc),
            PROTOCOL_BINDING_HTTP_JSON => Some(Self::HttpJson),
            PROTOCOL_BINDING_GRPC => Some(Self::Grpc),
            _ => None,
        }
    }
}

/// Concrete resolved interface selected from `AgentCard.supportedInterfaces` per Section 8.3.2.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedInterface {
    /// Target interface URL.
    pub url: String,
    /// Resolved transport protocol binding.
    pub binding: ProtocolBinding,
    /// Optional tenant value declared on the interface (propagated onto every request).
    pub tenant: Option<TenantId>,
    /// Negotiated `Major.Minor` protocol version (`1.0` or `0.3`).
    pub protocol_version: ProtocolVersion,
}

impl fmt::Debug for SelectedInterface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelectedInterface")
            .field("url", &redact_url_for_debug(&self.url))
            .field("binding", &self.binding)
            .field("tenant", &self.tenant)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

/// Configuration for [`A2aClient`].
#[derive(Clone)]
pub struct A2aClientConfig {
    /// SSRF-safe outbound network policy (defaults to strict HTTPS & private-IP blocking).
    pub net_policy: NetPolicy,
    /// TLS / mTLS client configuration.
    pub tls: TlsClientConfig,
    /// Outbound authentication scheme (API Key, Bearer, Basic, `OAuth2`, Brokered).
    pub auth: OutboundAuth,
    /// Supported bindings enabled on this client (in client capability set; interface preference
    /// order is driven by `AgentCard.supportedInterfaces` per Section 8.3.2 unless overridden).
    pub supported_bindings: Vec<ProtocolBinding>,
    /// Supported A2A protocol versions (default `[1.0, 0.3]`).
    pub supported_versions: Vec<ProtocolVersion>,
    /// Extension URIs declared by this client via `A2A-Extensions` header.
    pub enabled_extensions: Vec<ExtensionUri>,
    /// Optional JWS verification policy for Agent Card discovery.
    pub card_verification: CardVerificationConfig,
    /// TCP+TLS connect timeout.
    pub connect_timeout: Duration,
    /// Unary request timeout.
    pub request_timeout: Duration,
    /// Maximum buffered response body bytes.
    pub max_response_bytes: usize,
    /// Maximum byte size of a single SSE or gRPC streaming frame.
    pub max_stream_frame_bytes: usize,
    /// Maximum number of events yielded per stream before failing closed.
    pub max_stream_events: usize,
    /// HTTP redirect policy (default `RedirectMode::DenyAll`).
    pub redirect_mode: RedirectMode,
}

impl Default for A2aClientConfig {
    fn default() -> Self {
        Self {
            net_policy: NetPolicy::strict(),
            tls: TlsClientConfig::default(),
            auth: OutboundAuth::None,
            supported_bindings: vec![
                ProtocolBinding::JsonRpc,
                ProtocolBinding::HttpJson,
                ProtocolBinding::Grpc,
            ],
            supported_versions: vec![ProtocolVersion::V1_0, ProtocolVersion::V0_3],
            enabled_extensions: Vec::new(),
            card_verification: CardVerificationConfig::default(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_stream_frame_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
            max_stream_events: DEFAULT_MAX_STREAM_EVENTS,
            redirect_mode: RedirectMode::DenyAll,
        }
    }
}

impl fmt::Debug for A2aClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aClientConfig")
            .field("net_policy", &self.net_policy)
            .field("tls", &self.tls)
            .field("auth", &self.auth)
            .field("supported_bindings", &self.supported_bindings)
            .field("supported_versions", &self.supported_versions)
            .field("enabled_extensions_count", &self.enabled_extensions.len())
            .field("card_verification_mode", &self.card_verification.mode)
            .field("redirect_mode", &self.redirect_mode)
            .finish_non_exhaustive()
    }
}

/// Multi-binding A2A protocol client supporting Discovery, JSON-RPC 2.0, HTTP+JSON/REST, and
/// gRPC/HTTP2.
#[derive(Clone)]
pub struct A2aClient {
    config: A2aClientConfig,
    http_client: PinnedHttpClient,
    discovery_cache: Arc<DiscoveryCache>,
}

impl fmt::Debug for A2aClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl A2aClient {
    /// Construct a new [`A2aClient`] with the provided [`A2aClientConfig`].
    pub fn new(config: A2aClientConfig) -> Result<Self, A2aError> {
        let http_client = PinnedHttpClient::new(config.net_policy.clone(), &config.tls)?
            .with_connect_timeout(config.connect_timeout)
            .with_request_timeout(config.request_timeout)
            .with_max_response_bytes(config.max_response_bytes)
            .with_redirect_mode(config.redirect_mode);
        Ok(Self {
            config,
            http_client,
            discovery_cache: Arc::new(DiscoveryCache::new(MAX_CACHED_CARDS)),
        })
    }

    /// Borrow the active [`A2aClientConfig`].
    pub const fn config(&self) -> &A2aClientConfig {
        &self.config
    }

    /// Borrow the underlying SSRF-pinned [`PinnedHttpClient`].
    pub const fn http_client(&self) -> &PinnedHttpClient {
        &self.http_client
    }

    /// Discover an Agent Card from `base_or_card_url` (with RFC 9111 `ETag` caching, v0.3.0
    /// `/.well-known/agent.json` fallback, and optional JWS verification).
    pub async fn discover(&self, base_or_card_url: &str) -> Result<AgentCard, A2aError> {
        Ok(self
            .discover_with_metadata(base_or_card_url, false)
            .await?
            .card)
    }

    /// Discover an Agent Card and return cache/revalidation/verification metadata.
    pub async fn discover_with_metadata(
        &self,
        base_or_card_url: &str,
        force_revalidate: bool,
    ) -> Result<DiscoveryResult, A2aError> {
        discover_agent_card(
            &self.http_client,
            &self.discovery_cache,
            &self.config.card_verification,
            self.config.redirect_mode,
            base_or_card_url,
            force_revalidate,
        )
        .await
    }

    /// Select all compatible interfaces from `card.supported_interfaces` in preference order per
    /// A2A Section 8.3.2, validating required extensions first.
    pub fn candidate_interfaces(
        &self,
        card: &AgentCard,
    ) -> Result<Vec<SelectedInterface>, A2aError> {
        // Validate that this client supports every required extension declared in the card.
        let missing_exts: Vec<String> = card
            .capabilities
            .extensions
            .iter()
            .filter(|ext| ext.required)
            .filter(|ext| !self.config.enabled_extensions.contains(&ext.uri))
            .map(|ext| ext.uri.as_str().to_owned())
            .collect();
        if !missing_exts.is_empty() {
            return Err(A2aError::extension_support_required(missing_exts));
        }

        let mut selected = Vec::new();
        for iface in &card.supported_interfaces {
            let Some(binding) = ProtocolBinding::parse(&iface.protocol_binding) else {
                continue;
            };
            if !self.config.supported_bindings.contains(&binding) {
                continue;
            }
            let Ok(protocol_version) = ProtocolVersion::negotiate(
                Some(&iface.protocol_version),
                &self.config.supported_versions,
            ) else {
                continue;
            };
            selected.push(SelectedInterface {
                url: iface.url.clone(),
                binding,
                tenant: iface.tenant.clone(),
                protocol_version,
            });
        }

        if selected.is_empty() {
            return Err(A2aError::unsupported_operation(
                "AgentCard declares no compatible supportedInterfaces for this client",
            ));
        }
        Ok(selected)
    }

    /// Select the single preferred interface from `card` per Section 8.3.2.
    pub fn select_interface(&self, card: &AgentCard) -> Result<SelectedInterface, A2aError> {
        self.candidate_interfaces(card)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                A2aError::unsupported_operation("AgentCard declares no compatible interface")
            })
    }

    /// Build `A2A-Version` and `A2A-Extensions` headers for outbound requests.
    pub(crate) fn build_service_headers(
        &self,
        version: ProtocolVersion,
    ) -> Result<HeaderMap, A2aError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_lowercase(HEADER_A2A_VERSION.to_ascii_lowercase().as_bytes())
                .map_err(|_| A2aError::Internal {
                    message: "invalid A2A-Version header name".to_owned(),
                })?,
            HeaderValue::from_static(version.as_str()),
        );
        if !self.config.enabled_extensions.is_empty() {
            let joined = self
                .config
                .enabled_extensions
                .iter()
                .map(ExtensionUri::as_str)
                .collect::<Vec<_>>()
                .join(",");
            let ext_val = HeaderValue::from_str(&joined).map_err(|_| {
                A2aError::invalid_field("extensions", "invalid characters in A2A-Extensions header")
            })?;
            headers.insert(
                HeaderName::from_lowercase(HEADER_A2A_EXTENSIONS.to_ascii_lowercase().as_bytes())
                    .map_err(|_| A2aError::Internal {
                    message: "invalid A2A-Extensions header name".to_owned(),
                })?,
                ext_val,
            );
        }
        Ok(headers)
    }

    /// Execute `SendMessage` against a specific [`SelectedInterface`].
    pub async fn send_message(
        &self,
        iface: &SelectedInterface,
        req: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::send_message(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::send_message(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::send_message(self, iface, req).await,
        }
    }

    /// Execute `SendMessage` against an [`AgentCard`], selecting the preferred interface per
    /// Section 8.3.2 and automatically falling back across alternative interfaces on transport
    /// failure.
    pub async fn send_message_with_fallback(
        &self,
        card: &AgentCard,
        req: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2aError> {
        let candidates = self.candidate_interfaces(card)?;
        let mut last_err = None;
        for iface in &candidates {
            match self.send_message(iface, req.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(err) if is_transport_fallback_eligible(&err) => last_err = Some(err),
                Err(err) => return Err(err),
            }
        }
        Err(last_err
            .unwrap_or_else(|| A2aError::unsupported_operation("no candidate interface succeeded")))
    }

    /// Execute `SendStreamingMessage` against a specific [`SelectedInterface`].
    pub async fn send_streaming_message(
        &self,
        iface: &SelectedInterface,
        req: SendMessageRequest,
    ) -> Result<ClientEventStream, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::send_streaming_message(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::send_streaming_message(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::send_streaming_message(self, iface, req).await,
        }
    }

    /// Execute `GetTask` against a specific [`SelectedInterface`].
    pub async fn get_task(
        &self,
        iface: &SelectedInterface,
        req: GetTaskRequest,
    ) -> Result<Task, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::get_task(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::get_task(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::get_task(self, iface, req).await,
        }
    }

    /// Execute `ListTasks` against a specific [`SelectedInterface`].
    pub async fn list_tasks(
        &self,
        iface: &SelectedInterface,
        req: ListTasksRequest,
    ) -> Result<ListTasksResponse, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::list_tasks(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::list_tasks(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::list_tasks(self, iface, req).await,
        }
    }

    /// Execute `CancelTask` against a specific [`SelectedInterface`].
    pub async fn cancel_task(
        &self,
        iface: &SelectedInterface,
        req: CancelTaskRequest,
    ) -> Result<Task, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::cancel_task(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::cancel_task(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::cancel_task(self, iface, req).await,
        }
    }

    /// Execute `SubscribeToTask` against a specific [`SelectedInterface`].
    pub async fn subscribe_to_task(
        &self,
        iface: &SelectedInterface,
        req: SubscribeToTaskRequest,
    ) -> Result<ClientEventStream, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::subscribe_to_task(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::subscribe_to_task(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::subscribe_to_task(self, iface, req).await,
        }
    }

    /// Execute `CreateTaskPushNotificationConfig` against a specific [`SelectedInterface`].
    pub async fn create_push_notification_config(
        &self,
        iface: &SelectedInterface,
        cfg: TaskPushNotificationConfig,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::create_push_config(self, iface, cfg).await,
            ProtocolBinding::HttpJson => rest::create_push_config(self, iface, cfg).await,
            ProtocolBinding::Grpc => grpc::create_push_config(self, iface, cfg).await,
        }
    }

    /// Execute `GetTaskPushNotificationConfig` against a specific [`SelectedInterface`].
    pub async fn get_push_notification_config(
        &self,
        iface: &SelectedInterface,
        req: GetTaskPushNotificationConfigRequest,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::get_push_config(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::get_push_config(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::get_push_config(self, iface, req).await,
        }
    }

    /// Execute `ListTaskPushNotificationConfigs` against a specific [`SelectedInterface`].
    pub async fn list_push_notification_configs(
        &self,
        iface: &SelectedInterface,
        req: ListTaskPushNotificationConfigsRequest,
    ) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::list_push_configs(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::list_push_configs(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::list_push_configs(self, iface, req).await,
        }
    }

    /// Execute `DeleteTaskPushNotificationConfig` against a specific [`SelectedInterface`].
    pub async fn delete_push_notification_config(
        &self,
        iface: &SelectedInterface,
        req: DeleteTaskPushNotificationConfigRequest,
    ) -> Result<(), A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::delete_push_config(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::delete_push_config(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::delete_push_config(self, iface, req).await,
        }
    }

    /// Execute `GetExtendedAgentCard` against a specific [`SelectedInterface`].
    pub async fn get_extended_agent_card(
        &self,
        iface: &SelectedInterface,
        req: GetExtendedAgentCardRequest,
    ) -> Result<AgentCard, A2aError> {
        match iface.binding {
            ProtocolBinding::JsonRpc => jsonrpc::get_extended_agent_card(self, iface, req).await,
            ProtocolBinding::HttpJson => rest::get_extended_agent_card(self, iface, req).await,
            ProtocolBinding::Grpc => grpc::get_extended_agent_card(self, iface, req).await,
        }
    }
}

enum ClientStreamInner {
    JsonRpcSse {
        reader: SseEventReader,
        use_v03_wire: bool,
    },
    RestSse {
        reader: SseEventReader,
    },
    Grpc {
        reader: GrpcStreamReader,
    },
}

/// Unified client streaming handle for JSON-RPC SSE, HTTP+JSON SSE, and gRPC/HTTP2 server
/// streams. Dropping this handle cancels the underlying connection immediately.
pub struct ClientEventStream {
    inner: ClientStreamInner,
    emitted: usize,
    max_events: usize,
}

impl fmt::Debug for ClientEventStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientEventStream")
            .field("emitted", &self.emitted)
            .field("max_events", &self.max_events)
            .finish_non_exhaustive()
    }
}

impl ClientEventStream {
    pub(crate) const fn from_jsonrpc_sse(
        reader: SseEventReader,
        use_v03_wire: bool,
        max_events: usize,
    ) -> Self {
        Self {
            inner: ClientStreamInner::JsonRpcSse {
                reader,
                use_v03_wire,
            },
            emitted: 0,
            max_events,
        }
    }

    pub(crate) const fn from_rest_sse(reader: SseEventReader, max_events: usize) -> Self {
        Self {
            inner: ClientStreamInner::RestSse { reader },
            emitted: 0,
            max_events,
        }
    }

    pub(crate) const fn from_grpc(reader: GrpcStreamReader, max_events: usize) -> Self {
        Self {
            inner: ClientStreamInner::Grpc { reader },
            emitted: 0,
            max_events,
        }
    }

    /// Read the next [`StreamResponse`] from the remote A2A agent (`Ok(None)` on clean end).
    pub async fn next_event(&mut self) -> Result<Option<StreamResponse>, A2aError> {
        if self.emitted >= self.max_events {
            return Err(A2aError::RateLimited {
                message: format!(
                    "client stream exceeded maximum of {} events",
                    self.max_events
                ),
                retry_after_secs: None,
            });
        }
        let next = match &mut self.inner {
            ClientStreamInner::JsonRpcSse {
                reader,
                use_v03_wire,
            } => match reader.next_data().await? {
                Some(data) => Some(decode_jsonrpc_sse_frame(&data, *use_v03_wire)?),
                None => None,
            },
            ClientStreamInner::RestSse { reader } => match reader.next_data().await? {
                Some(data) => Some(decode_rest_sse_frame(&data)?),
                None => None,
            },
            ClientStreamInner::Grpc { reader } => reader.next_event().await?,
        };
        if next.is_some() {
            self.emitted = self.emitted.saturating_add(1);
        }
        Ok(next)
    }

    /// Drain all remaining events into a `Vec` (bounded by `max_events`).
    pub async fn collect_all(mut self) -> Result<Vec<StreamResponse>, A2aError> {
        let mut events = Vec::new();
        while let Some(event) = self.next_event().await? {
            events.push(event);
        }
        Ok(events)
    }
}

const fn is_transport_fallback_eligible(err: &A2aError) -> bool {
    matches!(err, A2aError::Internal { .. })
}
