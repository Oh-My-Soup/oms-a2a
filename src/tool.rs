//! OMS Slot 3 [`oms_sdk::Tool`] implementation (`name: "a2a"`) giving OMS agents safe,
//! capability-mediated access to external A2A agents across all 13 operations with fail-closed
//! SSRF protection and secret redaction.

mod helpers;

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use helpers::{
    A2aToolInput, build_list_tasks_request, build_send_request, parse_binding_arg,
    required_config_id, required_task_id, scrub_tool_details_json, to_json_value, truncate_utf8,
    url_to_network_protocol,
};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode,
    RedirectPolicy as ContractRedirectPolicy, SchedulingClass, SecretHandleId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use crate::{
    auth::OutboundAuth,
    client::{
        A2aClient, A2aClientConfig, SelectedInterface,
        discovery::{CardVerificationConfig, CardVerificationMode, fetch_jwks},
    },
    compat::{ProtocolVersion, parse_agent_card_any_version},
    error::A2aError,
    model::{
        AuthenticationInfo, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, PushConfigId, SecretString, SubscribeToTaskRequest,
        TaskPushNotificationConfig, TenantId, ids::redact_url_for_debug, redact_secrets_in_text,
    },
    net_policy::{RedirectMode, UrlPurpose, canonical_origin},
    signing::{Jwks, KeyStore, VerificationMode, VerificationPolicy, verify_agent_card_json},
};

/// Canonical OMS tool identifier (`"a2a"`).
pub const A2A_TOOL_NAME: &str = "a2a";

/// Default maximum formatted JSON output bytes returned to the OMS model (256 KiB).
pub const DEFAULT_MAX_TOOL_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum streaming events collected in a single `stream` or `subscribe` tool invocation.
pub const DEFAULT_MAX_TOOL_STREAM_EVENTS: usize = 256;

const PUSH_TOKEN_OPERATION: &str = "a2a.push_config.token";
const PUSH_AUTH_OPERATION: &str = "a2a.push_config.auth_credentials";

/// Host-owned secret resolver for payload credentials that cannot be injected as HTTP headers.
#[async_trait]
pub trait A2aToolSecretBroker: Send + Sync + fmt::Debug {
    async fn resolve_secret(
        &self,
        handle: &SecretHandleId,
        destination_origin: &str,
        operation: &str,
    ) -> Result<SecretString, A2aError>;
}

/// Default resolver used by [`A2aClientTool`]; every secret handle fails closed.
#[derive(Debug, Default)]
pub struct DenyAllA2aToolSecretBroker;

#[async_trait]
impl A2aToolSecretBroker for DenyAllA2aToolSecretBroker {
    async fn resolve_secret(
        &self,
        _handle: &SecretHandleId,
        _destination_origin: &str,
        _operation: &str,
    ) -> Result<SecretString, A2aError> {
        Err(A2aError::PermissionDenied {
            message: "A2A tool secret handle has no configured host broker".to_owned(),
            required_scope: None,
        })
    }
}

#[derive(Default)]
struct ResolvedToolSecrets {
    webhook_token: Option<SecretString>,
    webhook_auth_credentials: Option<SecretString>,
}

/// OMS Slot 3 [`Tool`] (`name: "a2a"`) bridging OMS agents to external A2A servers across
/// JSON-RPC 2.0, HTTP+JSON/REST, and gRPC/HTTP2 under fail-closed [`crate::net_policy::NetPolicy`]
/// SSRF checks and secret redaction.
#[derive(Clone)]
pub struct A2aClientTool {
    client: A2aClient,
    max_output_bytes: usize,
    max_stream_events: usize,
    secret_broker: Arc<dyn A2aToolSecretBroker>,
}

impl fmt::Debug for A2aClientTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aClientTool")
            .field("client", &self.client)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("max_stream_events", &self.max_stream_events)
            .field("secret_broker", &"<host-owned>")
            .finish()
    }
}

impl A2aClientTool {
    /// Construct an [`A2aClientTool`] with strict production SSRF defaults (HTTPS-only, all
    /// private/loopback/metadata IPs blocked, fail-closed redirects).
    pub fn strict() -> Result<Self, A2aError> {
        Self::new(A2aClientConfig::default())
    }

    /// Construct an [`A2aClientTool`] from a custom [`A2aClientConfig`].
    ///
    /// Fails closed if `config.redirect_mode` uses [`RedirectMode::PolicyChecked`], because OMS
    /// Slot 3 [`ContractRedirectPolicy`] cannot represent unbounded cross-origin redirects.
    pub fn new(config: A2aClientConfig) -> Result<Self, A2aError> {
        if matches!(config.redirect_mode, RedirectMode::PolicyChecked { .. }) {
            return Err(A2aError::invalid_field(
                "redirectMode",
                "A2aClientTool does not allow RedirectMode::PolicyChecked under OMS Slot 3 capability mediation; use DenyAll or SameOriginOnly",
            ));
        }
        let client = A2aClient::new(config)?;
        Ok(Self {
            client,
            max_output_bytes: DEFAULT_MAX_TOOL_OUTPUT_BYTES,
            max_stream_events: DEFAULT_MAX_TOOL_STREAM_EVENTS,
            secret_broker: Arc::new(DenyAllA2aToolSecretBroker),
        })
    }

    /// Override maximum formatted output bytes returned in [`ToolOutput`].
    pub fn with_max_output_bytes(mut self, max_bytes: usize) -> Self {
        self.max_output_bytes = max_bytes.max(1_024);
        self
    }

    /// Override maximum events collected by `stream` / `subscribe`.
    pub fn with_max_stream_events(mut self, max_events: usize) -> Self {
        self.max_stream_events = max_events.max(1);
        self
    }

    /// Attach the host-owned broker used to resolve approved opaque secret handles.
    pub fn with_secret_broker(mut self, broker: Arc<dyn A2aToolSecretBroker>) -> Self {
        self.secret_broker = broker;
        self
    }

    /// Borrow the underlying [`A2aClient`].
    pub const fn client(&self) -> &A2aClient {
        &self.client
    }

    fn contract_redirect_policy(&self) -> ContractRedirectPolicy {
        match self.client.config().redirect_mode {
            RedirectMode::SameOriginOnly { .. } => ContractRedirectPolicy::SameOriginOnly,
            RedirectMode::DenyAll | RedirectMode::PolicyChecked { .. } => {
                ContractRedirectPolicy::DenyAll
            }
        }
    }

    fn has_secret_grant(
        granted: &[CapabilitySpec],
        handle: &SecretHandleId,
        destination_origin: &str,
        operation: &str,
    ) -> bool {
        granted.iter().any(|capability| {
            matches!(
                capability,
                CapabilitySpec::SecretUse {
                    secret_handle,
                    destination_origin: granted_origin,
                    operation: granted_operation,
                } if secret_handle == handle
                    && granted_origin == destination_origin
                    && granted_operation == operation
            )
        })
    }

    async fn resolve_invocation_secrets(
        &self,
        input: &A2aToolInput,
        granted: &[CapabilitySpec],
    ) -> Result<ResolvedToolSecrets, A2aError> {
        let has_handles =
            input.webhook_token_handle.is_some() || input.webhook_auth_credentials_handle.is_some();
        if !has_handles {
            return Ok(ResolvedToolSecrets::default());
        }
        if input.operation != "push_config_create" {
            return Err(A2aError::invalid_field(
                "operation",
                "webhook secret handles are valid only for push_config_create",
            ));
        }

        let parsed = self
            .client
            .config()
            .net_policy
            .validate_url_syntax(&input.url, UrlPurpose::A2aEndpoint)?;
        let destination_origin = canonical_origin(&parsed);
        let mut resolved = ResolvedToolSecrets::default();

        if let Some(handle) = &input.webhook_token_handle {
            if !Self::has_secret_grant(granted, handle, &destination_origin, PUSH_TOKEN_OPERATION) {
                return Err(A2aError::PermissionDenied {
                    message: format!(
                        "SecretUse for webhook token handle `{handle}` was not granted"
                    ),
                    required_scope: None,
                });
            }
            resolved.webhook_token = Some(
                self.secret_broker
                    .resolve_secret(handle, &destination_origin, PUSH_TOKEN_OPERATION)
                    .await?,
            );
        }
        if let Some(handle) = &input.webhook_auth_credentials_handle {
            if !Self::has_secret_grant(granted, handle, &destination_origin, PUSH_AUTH_OPERATION) {
                return Err(A2aError::PermissionDenied {
                    message: format!(
                        "SecretUse for webhook auth handle `{handle}` was not granted"
                    ),
                    required_scope: None,
                });
            }
            resolved.webhook_auth_credentials = Some(
                self.secret_broker
                    .resolve_secret(handle, &destination_origin, PUSH_AUTH_OPERATION)
                    .await?,
            );
        }

        Ok(resolved)
    }

    async fn resolve_interface(&self, input: &A2aToolInput) -> Result<SelectedInterface, A2aError> {
        let primary_url = self
            .client
            .config()
            .net_policy
            .validate_url_syntax(&input.url, UrlPurpose::A2aEndpoint)?;
        let declared_origin = canonical_origin(&primary_url);

        let tenant = match input.tenant.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(TenantId::new(raw.trim())?),
            _ => None,
        };
        let protocol_version = match input.protocol_version.as_deref() {
            Some("0.3") => ProtocolVersion::V0_3,
            None | Some("1.0") => ProtocolVersion::V1_0,
            Some(other) => {
                return Err(A2aError::version_not_supported(
                    other,
                    vec!["1.0".to_owned(), "0.3".to_owned()],
                ));
            }
        };
        if let Some(binding_str) = input.binding.as_deref() {
            let binding = parse_binding_arg(binding_str)?;
            return Ok(SelectedInterface {
                url: input.url.clone(),
                binding,
                tenant,
                protocol_version,
            });
        }
        let card = self.client.discover(&input.url).await?;
        let candidates = self.client.candidate_interfaces(&card)?;
        // Enforce OMS Slot 3 capability mediation: only select a discovered interface whose
        // canonical origin matches the `NetworkConnect` origin declared for `input.url`.
        let mut iface = candidates
            .into_iter()
            .find(|cand| {
                self.client
                    .config()
                    .net_policy
                    .validate_url_syntax(&cand.url, UrlPurpose::A2aEndpoint)
                    .is_ok_and(|parsed| canonical_origin(&parsed) == declared_origin)
            })
            .ok_or_else(|| A2aError::PermissionDenied {
                message: format!(
                    "discovered AgentCard contains no compatible interface matching declared capability origin `{declared_origin}`"
                ),
                required_scope: None,
            })?;
        if tenant.is_some() {
            iface.tenant = tenant;
        }
        Ok(iface)
    }

    async fn execute_operation(
        &self,
        input: A2aToolInput,
        ctx: &ToolExecutionContext,
        secrets: &ResolvedToolSecrets,
    ) -> Result<serde_json::Value, A2aError> {
        if input.allow_jku_fetch == Some(true) {
            return Err(A2aError::PermissionDenied {
                message: "model-controlled `allowJkuFetch` is disabled; configure pinned `allowed_jku_origins` on A2aClientConfig or pass an explicit `jwksUrl`".to_owned(),
                required_scope: None,
            });
        }
        match input.operation.as_str() {
            "discover" => {
                let res = self
                    .client
                    .discover_with_metadata(&input.url, input.force_refresh.unwrap_or(false))
                    .await?;
                Ok(serde_json::json!({
                    "card": res.card,
                    "detectedVersion": format!("{:?}", res.detected_version),
                    "discoveryUrl": redact_url_for_debug(&res.discovery_url),
                    "fromCache": res.from_cache,
                    "revalidated304": res.revalidated_304,
                    "etag": res.etag,
                }))
            }
            "verify_card" => self.execute_verify_card(&input).await,
            "send" => {
                let iface = self.resolve_interface(&input).await?;
                let req = build_send_request(&input)?;
                let resp = self.client.send_message(&iface, req).await?;
                to_json_value(&resp)
            }
            "stream" => {
                let iface = self.resolve_interface(&input).await?;
                let req = build_send_request(&input)?;
                let mut stream = self.client.send_streaming_message(&iface, req).await?;
                self.collect_tool_stream(&mut stream, ctx).await
            }
            "get_task" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let req = GetTaskRequest {
                    tenant: iface.tenant.clone(),
                    id: task_id,
                    history_length: input.history_length,
                };
                let task = self.client.get_task(&iface, req).await?;
                to_json_value(&task)
            }
            "list_tasks" => {
                let iface = self.resolve_interface(&input).await?;
                let req = build_list_tasks_request(&input, iface.tenant.clone())?;
                let resp = self.client.list_tasks(&iface, req).await?;
                to_json_value(&resp)
            }
            "cancel_task" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let req = CancelTaskRequest {
                    tenant: iface.tenant.clone(),
                    id: task_id,
                    metadata: input.metadata,
                };
                let task = self.client.cancel_task(&iface, req).await?;
                to_json_value(&task)
            }
            "subscribe" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let req = SubscribeToTaskRequest {
                    tenant: iface.tenant.clone(),
                    id: task_id,
                };
                let mut stream = self.client.subscribe_to_task(&iface, req).await?;
                self.collect_tool_stream(&mut stream, ctx).await
            }
            "push_config_create" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let webhook_url = input.webhook_url.as_deref().ok_or_else(|| {
                    A2aError::invalid_field(
                        "webhookUrl",
                        "webhookUrl is required for push_config_create",
                    )
                })?;
                let _valid = self
                    .client
                    .config()
                    .net_policy
                    .validate_url_syntax(webhook_url, UrlPurpose::PushWebhook)?;
                let authentication =
                    input
                        .webhook_auth_scheme
                        .as_ref()
                        .map(|scheme| AuthenticationInfo {
                            scheme: scheme.clone(),
                            credentials: secrets.webhook_auth_credentials.clone(),
                        });
                let cfg = TaskPushNotificationConfig {
                    tenant: iface.tenant.clone(),
                    id: input
                        .config_id
                        .as_deref()
                        .map(PushConfigId::new)
                        .transpose()?,
                    task_id: Some(task_id),
                    url: webhook_url.to_owned(),
                    token: secrets.webhook_token.clone(),
                    authentication,
                };
                let created = self
                    .client
                    .create_push_notification_config(&iface, cfg)
                    .await?;
                to_json_value(&created)
            }
            "push_config_get" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let config_id = required_config_id(&input)?;
                let req = GetTaskPushNotificationConfigRequest {
                    tenant: iface.tenant.clone(),
                    task_id,
                    id: config_id,
                };
                let cfg = self
                    .client
                    .get_push_notification_config(&iface, req)
                    .await?;
                to_json_value(&cfg)
            }
            "push_config_list" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let req = ListTaskPushNotificationConfigsRequest {
                    tenant: iface.tenant.clone(),
                    task_id,
                    page_size: input.page_size,
                    page_token: input.page_token,
                };
                let resp = self
                    .client
                    .list_push_notification_configs(&iface, req)
                    .await?;
                to_json_value(&resp)
            }
            "push_config_delete" => {
                let iface = self.resolve_interface(&input).await?;
                let task_id = required_task_id(&input)?;
                let config_id = required_config_id(&input)?;
                let req = DeleteTaskPushNotificationConfigRequest {
                    tenant: iface.tenant.clone(),
                    task_id,
                    id: config_id,
                };
                self.client
                    .delete_push_notification_config(&iface, req)
                    .await?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            "extended_card" => {
                let iface = self.resolve_interface(&input).await?;
                let req = GetExtendedAgentCardRequest {
                    tenant: iface.tenant.clone(),
                };
                let card = self.client.get_extended_agent_card(&iface, req).await?;
                to_json_value(&card)
            }
            other => Err(A2aError::invalid_field(
                "operation",
                format!("unsupported a2a tool operation `{other}`"),
            )),
        }
    }

    async fn execute_verify_card(
        &self,
        input: &A2aToolInput,
    ) -> Result<serde_json::Value, A2aError> {
        // Model-supplied `allowJkuFetch` is unconditionally rejected so untrusted LLM prompts
        // cannot trigger unpinned remote JWKS fetches or undeclared outbound origins.
        if input.allow_jku_fetch == Some(true) {
            return Err(A2aError::PermissionDenied {
                message: "model-controlled `allowJkuFetch` is disabled; configure pinned `allowed_jku_origins` on A2aClientConfig or pass an explicit `jwksUrl`".to_owned(),
                required_scope: None,
            });
        }

        let mut key_store = self.client.config().card_verification.trusted_keys.clone();
        if let Some(jwks_json) = &input.jwks_json {
            let jwks = Jwks::from_json(jwks_json)?;
            let parsed_store = KeyStore::from_jwks(&jwks)?;
            for jwk in &jwks.keys {
                if let Some(kid) = &jwk.kid {
                    if let Some(entry) = parsed_store.get(kid) {
                        // Never overwrite pinned or revoked host keys.
                        let _inserted = key_store.insert_if_absent(entry.clone());
                    }
                }
            }
        }
        if let Some(jwks_url) = &input.jwks_url {
            let jwks = fetch_jwks(self.client.http_client(), jwks_url).await?;
            let parsed_store = KeyStore::from_jwks(&jwks)?;
            for jwk in &jwks.keys {
                if let Some(kid) = &jwk.kid {
                    if let Some(entry) = parsed_store.get(kid) {
                        // Never overwrite pinned or revoked host keys.
                        let _inserted = key_store.insert_if_absent(entry.clone());
                    }
                }
            }
        }

        let mode = match input.verify_mode.as_deref() {
            Some("all") => VerificationMode::AllValid,
            None | Some("any") => VerificationMode::AnyValid,
            Some(other) => {
                return Err(A2aError::invalid_field(
                    "verifyMode",
                    format!("verifyMode must be `any` or `all`, got `{other}`"),
                ));
            }
        };
        let policy = VerificationPolicy {
            mode,
            ..VerificationPolicy::default()
        };

        if let Some(card_json) = &input.card_json {
            let raw_val: serde_json::Value = serde_json::from_str(card_json).map_err(|err| {
                A2aError::invalid_field("cardJson", format!("invalid AgentCard JSON: {err}"))
            })?;
            let (_card, _ver) = parse_agent_card_any_version(card_json)?;
            let report = verify_agent_card_json(&raw_val, &key_store, &policy)?;
            return Ok(serde_json::json!({
                "verified": true,
                "verifiedCount": report.verified.len(),
                "failedCount": report.failed.len(),
                "kids": report.verified.iter().map(|sig| sig.kid.clone()).collect::<Vec<_>>(),
            }));
        }

        let mut cfg = self.client.config().clone();
        // Restrict any host-configured `jku` fetch to explicitly declared invocation origins.
        let declared_origin = canonical_origin(
            &cfg.net_policy
                .validate_url_syntax(&input.url, UrlPurpose::A2aEndpoint)?,
        );
        let declared_jwks_origin = input
            .jwks_url
            .as_deref()
            .map(|url| {
                cfg.net_policy
                    .validate_url_syntax(url, UrlPurpose::Jwks)
                    .map(|parsed| canonical_origin(&parsed))
            })
            .transpose()?;
        let allowed_jku_origins: Vec<String> = cfg
            .card_verification
            .allowed_jku_origins
            .iter()
            .filter(|origin| {
                let norm =
                    url::Url::parse(origin).map_or_default(|parsed| canonical_origin(&parsed));
                norm == declared_origin || declared_jwks_origin.as_deref() == Some(norm.as_str())
            })
            .cloned()
            .collect();
        let allow_jku_fetch =
            cfg.card_verification.allow_jku_fetch && !allowed_jku_origins.is_empty();
        cfg.card_verification = CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: key_store,
            policy,
            allow_jku_fetch,
            allowed_jku_origins,
        };
        let temp_client = A2aClient::new(cfg)?;
        let res = temp_client.discover_with_metadata(&input.url, true).await?;
        let report = res.verification_report.ok_or_else(|| {
            A2aError::signature("AgentCard signature verification did not produce a report")
        })?;
        Ok(serde_json::json!({
            "verified": true,
            "agentName": res.card.name,
            "verifiedCount": report.verified.len(),
            "failedCount": report.failed.len(),
            "kids": report.verified.iter().map(|sig| sig.kid.clone()).collect::<Vec<_>>(),
        }))
    }

    async fn collect_tool_stream(
        &self,
        stream: &mut crate::client::ClientEventStream,
        ctx: &ToolExecutionContext,
    ) -> Result<serde_json::Value, A2aError> {
        let mut events = Vec::new();
        let mut cancel = ctx.cancel.clone();
        while events.len() < self.max_stream_events {
            let next = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Ok(serde_json::json!({
                        "events": events,
                        "cancelled": true,
                    }));
                }
                item = stream.next_event() => item?,
            };
            let Some(event) = next else {
                break;
            };
            let count = events.len().saturating_add(1);
            let _emitted: bool = ctx
                .progress
                .emit(format!("received A2A stream event #{count}"), None, None)
                .await
                .is_ok();
            events.push(event);
        }
        Ok(serde_json::json!({
            "events": events,
            "cancelled": false,
        }))
    }
}

#[async_trait]
impl Tool for A2aClientTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: A2A_TOOL_NAME.to_owned(),
            description: "Interact with external Agent2Agent (A2A) v1.0.1 / v0.3.0 servers over JSON-RPC, HTTP+JSON, or gRPC with SSRF protection and JWS verification.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "operation": {
                        "type": "string",
                        "enum": [
                            "discover",
                            "send",
                            "stream",
                            "get_task",
                            "list_tasks",
                            "cancel_task",
                            "subscribe",
                            "push_config_create",
                            "push_config_get",
                            "push_config_list",
                            "push_config_delete",
                            "extended_card",
                            "verify_card"
                        ]
                    },
                    "url": { "type": "string", "minLength": 1 },
                    "binding": { "type": "string", "enum": ["JSONRPC", "HTTP+JSON", "GRPC"] },
                    "protocolVersion": { "type": "string", "enum": ["1.0", "0.3"] },
                    "tenant": { "type": "string" },
                    "text": { "type": "string" },
                    "data": {},
                    "taskId": { "type": "string" },
                    "contextId": { "type": "string" },
                    "returnImmediately": { "type": "boolean" },
                    "historyLength": { "type": "integer", "minimum": 0 },
                    "status": { "type": "string" },
                    "pageSize": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "pageToken": { "type": "string" },
                    "statusTimestampAfter": { "type": "string" },
                    "includeArtifacts": { "type": "boolean" },
                    "configId": { "type": "string" },
                    "webhookUrl": { "type": "string" },
                    "webhookTokenHandle": { "type": "string", "minLength": 1 },
                    "webhookAuthScheme": { "type": "string" },
                    "webhookAuthCredentialsHandle": { "type": "string", "minLength": 1 },
                    "metadata": { "type": "object" },
                    "forceRefresh": { "type": "boolean" },
                    "cardJson": { "type": "string" },
                    "jwksJson": { "type": "string" },
                    "jwksUrl": { "type": "string" },
                    "verifyMode": { "type": "string", "enum": ["any", "all"] }
                },
                "required": ["operation", "url"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: A2aToolInput = serde_json::from_value(arguments.clone()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid a2a tool arguments: {err}"))
        })?;
        if input.allow_jku_fetch == Some(true) {
            return Err(SdkError::CapabilityDenied(
                "model-controlled `allowJkuFetch` is forbidden".to_owned(),
            ));
        }
        let policy = &self.client.config().net_policy;
        let redirect_policy = self.contract_redirect_policy();
        let mut caps = Vec::new();

        let primary_url = policy
            .validate_url_syntax(&input.url, UrlPurpose::A2aEndpoint)
            .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
        let primary_origin = canonical_origin(&primary_url);
        caps.push(CapabilitySpec::NetworkConnect {
            origin: primary_origin.clone(),
            protocol: url_to_network_protocol(&primary_url),
            redirect_policy,
        });

        let mut declared_origins = vec![primary_origin.clone()];
        if let Some(jwks_url) = &input.jwks_url {
            let parsed_jwks = policy
                .validate_url_syntax(jwks_url, UrlPurpose::Jwks)
                .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
            let jwks_origin = canonical_origin(&parsed_jwks);
            if !declared_origins.contains(&jwks_origin) {
                declared_origins.push(jwks_origin.clone());
                caps.push(CapabilitySpec::NetworkConnect {
                    origin: jwks_origin,
                    protocol: url_to_network_protocol(&parsed_jwks),
                    redirect_policy: ContractRedirectPolicy::DenyAll,
                });
            }
        }

        // Also declare any host-pinned `allowed_jku_origins` whenever card discovery may run
        // (`discover`, `verify_card`, or any operation relying on discovery because `binding` is
        // omitted) and host-level `allow_jku_fetch` is enabled.
        if self.client.config().card_verification.allow_jku_fetch
            && (matches!(input.operation.as_str(), "discover" | "verify_card")
                || input.binding.is_none())
        {
            for raw_origin in &self.client.config().card_verification.allowed_jku_origins {
                let parsed_jku = policy
                    .validate_url_syntax(raw_origin, UrlPurpose::Jwks)
                    .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
                let origin = canonical_origin(&parsed_jku);
                if !declared_origins.contains(&origin) {
                    declared_origins.push(origin.clone());
                    caps.push(CapabilitySpec::NetworkConnect {
                        origin,
                        protocol: url_to_network_protocol(&parsed_jku),
                        redirect_policy: ContractRedirectPolicy::DenyAll,
                    });
                }
            }
        }

        if !matches!(input.operation.as_str(), "discover" | "verify_card") {
            if let OutboundAuth::OAuth2ClientCredentials(provider) = &self.client.config().auth {
                let parsed_token_url = policy
                    .validate_url_syntax(provider.token_url(), UrlPurpose::OAuthMetadata)
                    .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
                let token_origin = canonical_origin(&parsed_token_url);
                if !declared_origins.contains(&token_origin) {
                    declared_origins.push(token_origin.clone());
                    caps.push(CapabilitySpec::NetworkConnect {
                        origin: token_origin,
                        protocol: url_to_network_protocol(&parsed_token_url),
                        redirect_policy: ContractRedirectPolicy::DenyAll,
                    });
                }
            }
        }

        if input.operation == "push_config_create" {
            if let Some(webhook_url) = &input.webhook_url {
                let _parsed_wh = policy
                    .validate_url_syntax(webhook_url, UrlPurpose::PushWebhook)
                    .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
            }
            if let Some(handle) = &input.webhook_token_handle {
                caps.push(CapabilitySpec::SecretUse {
                    secret_handle: handle.clone(),
                    destination_origin: primary_origin.clone(),
                    operation: PUSH_TOKEN_OPERATION.to_owned(),
                });
            }
            if let Some(handle) = &input.webhook_auth_credentials_handle {
                caps.push(CapabilitySpec::SecretUse {
                    secret_handle: handle.clone(),
                    destination_origin: primary_origin,
                    operation: PUSH_AUTH_OPERATION.to_owned(),
                });
            }
        }

        Ok(caps)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "a2a tool invocation cancelled before execution".to_owned(),
            ));
        }

        let ToolInvocation {
            arguments_json,
            granted_capabilities,
            ..
        } = invocation;
        let input: A2aToolInput = serde_json::from_value(arguments_json).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid a2a tool arguments: {err}"))
        })?;
        let resolved_secrets = self
            .resolve_invocation_secrets(&input, &granted_capabilities)
            .await
            .map_err(|err| {
                let message = err.public_message();
                if matches!(err, A2aError::PermissionDenied { .. }) {
                    SdkError::CapabilityDenied(message)
                } else {
                    SdkError::InvalidArgument(message)
                }
            })?;
        let secret_refs: Vec<&SecretString> = [
            resolved_secrets.webhook_token.as_ref(),
            resolved_secrets.webhook_auth_credentials.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect();

        let safe_url = redact_url_for_debug(&input.url);
        let op_name = input.operation.clone();
        ctx.progress
            .emit(
                format!("executing A2A `{op_name}` against {safe_url}"),
                None,
                None,
            )
            .await?;

        match self.execute_operation(input, &ctx, &resolved_secrets).await {
            Ok(mut details) => {
                scrub_tool_details_json(&mut details, &secret_refs);
                let rendered = serde_json::to_string_pretty(&details).unwrap_or_default();
                let scrubbed = redact_secrets_in_text(&rendered, &secret_refs);
                let bounded_text = truncate_utf8(&scrubbed, self.max_output_bytes);
                let compact_len =
                    serde_json::to_vec(&details).map_or(usize::MAX, |bytes| bytes.len());
                let bounded_details = if compact_len > self.max_output_bytes {
                    let preview_budget = self.max_output_bytes.saturating_sub(128) / 2;
                    let preview = truncate_utf8(&scrubbed, preview_budget);
                    let candidate = serde_json::json!({
                        "truncated": true,
                        "maxOutputBytes": self.max_output_bytes,
                        "preview": preview,
                    });
                    if serde_json::to_vec(&candidate)
                        .is_ok_and(|bytes| bytes.len() <= self.max_output_bytes)
                    {
                        candidate
                    } else {
                        serde_json::json!({
                            "truncated": true,
                            "maxOutputBytes": self.max_output_bytes,
                        })
                    }
                } else {
                    details
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: bounded_text }],
                    details_json: bounded_details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            Err(err) => {
                let safe_msg = truncate_utf8(
                    &redact_secrets_in_text(&err.public_message(), &secret_refs),
                    self.max_output_bytes,
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: safe_msg.clone(),
                    }],
                    details_json: serde_json::json!({
                        "error": safe_msg,
                        "jsonrpcCode": err.jsonrpc_code(),
                    }),
                    is_error: true,
                    artifacts: Vec::new(),
                })
            }
        }
    }
}
