//! OMS Slot 3 [`oms_sdk::Tool`] implementation (`name: "a2a"`) giving OMS agents safe,
//! capability-mediated access to external A2A agents across all 13 operations with fail-closed
//! SSRF protection and secret redaction.

use std::fmt;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy as ContractRedirectPolicy, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;

use crate::{
    client::{
        A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface,
        discovery::{CardVerificationConfig, CardVerificationMode, fetch_jwks},
    },
    compat::{ProtocolVersion, parse_agent_card_any_version},
    error::A2aError,
    model::{
        AuthenticationInfo, CancelTaskRequest, ContextId, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTasksRequest, Message, MetadataMap, Part,
        PushConfigId, Role, SecretString, SendMessageConfiguration, SendMessageRequest,
        SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TaskState, TenantId, Timestamp,
        ids::redact_url_for_debug, redact_secrets_in_text,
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

/// OMS Slot 3 [`Tool`] (`name: "a2a"`) bridging OMS agents to external A2A servers across
/// JSON-RPC 2.0, HTTP+JSON/REST, and gRPC/HTTP2 under fail-closed [`crate::net_policy::NetPolicy`]
/// SSRF checks and secret redaction.
#[derive(Clone)]
pub struct A2aClientTool {
    client: A2aClient,
    max_output_bytes: usize,
    max_stream_events: usize,
}

impl fmt::Debug for A2aClientTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aClientTool")
            .field("client", &self.client)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("max_stream_events", &self.max_stream_events)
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
    pub fn new(config: A2aClientConfig) -> Result<Self, A2aError> {
        let client = A2aClient::new(config)?;
        Ok(Self {
            client,
            max_output_bytes: DEFAULT_MAX_TOOL_OUTPUT_BYTES,
            max_stream_events: DEFAULT_MAX_TOOL_STREAM_EVENTS,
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

    /// Borrow the underlying [`A2aClient`].
    pub const fn client(&self) -> &A2aClient {
        &self.client
    }

    fn contract_redirect_policy(&self) -> ContractRedirectPolicy {
        match self.client.config().redirect_mode {
            RedirectMode::DenyAll => ContractRedirectPolicy::DenyAll,
            RedirectMode::SameOriginOnly { .. } | RedirectMode::PolicyChecked { .. } => {
                ContractRedirectPolicy::SameOriginOnly
            }
        }
    }

    async fn resolve_interface(&self, input: &A2aToolInput) -> Result<SelectedInterface, A2aError> {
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
        let mut iface = self.client.select_interface(&card)?;
        if tenant.is_some() {
            iface.tenant = tenant;
        }
        Ok(iface)
    }

    async fn execute_operation(
        &self,
        input: A2aToolInput,
        ctx: &ToolExecutionContext,
    ) -> Result<serde_json::Value, A2aError> {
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
                            credentials: input
                                .webhook_auth_credentials
                                .clone()
                                .map(SecretString::new),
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
                    token: input.webhook_token.clone().map(SecretString::new),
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
        let mut key_store = self.client.config().card_verification.trusted_keys.clone();
        if let Some(jwks_json) = &input.jwks_json {
            let jwks = Jwks::from_json(jwks_json)?;
            let parsed_store = KeyStore::from_jwks(&jwks)?;
            for jwk in &jwks.keys {
                if let Some(kid) = &jwk.kid {
                    if let Some(entry) = parsed_store.get(kid) {
                        key_store.insert(entry.clone());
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
                        key_store.insert(entry.clone());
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
        cfg.card_verification = CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: key_store,
            policy,
            allow_jku_fetch: input.allow_jku_fetch.unwrap_or(false),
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct A2aToolInput {
    operation: String,
    url: String,
    #[serde(default)]
    binding: Option<String>,
    #[serde(default)]
    protocol_version: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    data: Option<serde_json::Value>,
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    context_id: Option<String>,
    #[serde(default)]
    return_immediately: Option<bool>,
    #[serde(default)]
    history_length: Option<i32>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    page_size: Option<i32>,
    #[serde(default)]
    page_token: Option<String>,
    #[serde(default)]
    status_timestamp_after: Option<String>,
    #[serde(default)]
    include_artifacts: Option<bool>,
    #[serde(default)]
    config_id: Option<String>,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    webhook_token: Option<String>,
    #[serde(default)]
    webhook_auth_scheme: Option<String>,
    #[serde(default)]
    webhook_auth_credentials: Option<String>,
    #[serde(default)]
    metadata: Option<MetadataMap>,
    #[serde(default)]
    force_refresh: Option<bool>,
    #[serde(default)]
    card_json: Option<String>,
    #[serde(default)]
    jwks_json: Option<String>,
    #[serde(default)]
    jwks_url: Option<String>,
    #[serde(default)]
    verify_mode: Option<String>,
    #[serde(default)]
    allow_jku_fetch: Option<bool>,
}

#[async_trait]
impl Tool for A2aClientTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: A2A_TOOL_NAME.to_owned(),
            description: "Interact with external Agent2Agent (A2A) v1.0.1 / v0.3.0 servers over JSON-RPC, HTTP+JSON, or gRPC with SSRF protection and JWS verification.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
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
                    "webhookToken": { "type": "string" },
                    "webhookAuthScheme": { "type": "string" },
                    "webhookAuthCredentials": { "type": "string" },
                    "metadata": { "type": "object" },
                    "forceRefresh": { "type": "boolean" },
                    "cardJson": { "type": "string" },
                    "jwksJson": { "type": "string" },
                    "jwksUrl": { "type": "string" },
                    "verifyMode": { "type": "string", "enum": ["any", "all"] },
                    "allowJkuFetch": { "type": "boolean" }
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
        let policy = &self.client.config().net_policy;
        let redirect_policy = self.contract_redirect_policy();
        let mut caps = Vec::new();

        let primary_url = policy
            .validate_url_syntax(&input.url, UrlPurpose::A2aEndpoint)
            .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
        caps.push(CapabilitySpec::NetworkConnect {
            origin: canonical_origin(&primary_url),
            protocol: url_to_network_protocol(&primary_url),
            redirect_policy: redirect_policy.clone(),
        });

        if let Some(jwks_url) = &input.jwks_url {
            let parsed_jwks = policy
                .validate_url_syntax(jwks_url, UrlPurpose::Jwks)
                .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
            caps.push(CapabilitySpec::NetworkConnect {
                origin: canonical_origin(&parsed_jwks),
                protocol: url_to_network_protocol(&parsed_jwks),
                redirect_policy: ContractRedirectPolicy::DenyAll,
            });
        }

        if input.operation == "push_config_create" {
            if let Some(webhook_url) = &input.webhook_url {
                let _parsed_wh = policy
                    .validate_url_syntax(webhook_url, UrlPurpose::PushWebhook)
                    .map_err(|err| SdkError::CapabilityDenied(err.public_message()))?;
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

        let input: A2aToolInput =
            serde_json::from_value(invocation.arguments_json).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid a2a tool arguments: {err}"))
            })?;

        let mut secrets_owned: Vec<SecretString> = Vec::new();
        if let Some(tok) = &input.webhook_token {
            secrets_owned.push(SecretString::new(tok.clone()));
        }
        if let Some(creds) = &input.webhook_auth_credentials {
            secrets_owned.push(SecretString::new(creds.clone()));
        }
        let secret_refs: Vec<&SecretString> = secrets_owned.iter().collect();

        let safe_url = redact_url_for_debug(&input.url);
        let op_name = input.operation.clone();
        ctx.progress
            .emit(
                format!("executing A2A `{op_name}` against {safe_url}"),
                None,
                None,
            )
            .await?;

        match self.execute_operation(input, &ctx).await {
            Ok(details) => {
                let rendered = serde_json::to_string_pretty(&details).unwrap_or_default();
                let scrubbed = redact_secrets_in_text(&rendered, &secret_refs);
                let bounded_text = truncate_utf8(&scrubbed, self.max_output_bytes);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: bounded_text }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            Err(err) => {
                let safe_msg = redact_secrets_in_text(&err.public_message(), &secret_refs);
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

fn build_send_request(input: &A2aToolInput) -> Result<SendMessageRequest, A2aError> {
    let mut parts = Vec::new();
    if let Some(text) = &input.text {
        parts.push(Part::text(text.clone()));
    }
    if let Some(data) = &input.data {
        parts.push(Part::data(data.clone()).with_media_type("application/json"));
    }
    if parts.is_empty() {
        return Err(A2aError::invalid_field(
            "text",
            "send/stream requires at least one of `text` or `data`",
        ));
    }

    let task_id = input
        .task_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(TaskId::new)
        .transpose()?;
    let context_id = input
        .context_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(ContextId::new)
        .transpose()?;
    let tenant = input
        .tenant
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(TenantId::new)
        .transpose()?;

    let mut msg = Message {
        message_id: crate::model::MessageId::generate(),
        context_id,
        task_id,
        role: Role::User,
        parts,
        metadata: input.metadata.clone(),
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    };
    if msg.metadata.as_ref().is_some_and(MetadataMap::is_empty) {
        msg.metadata = None;
    }

    let configuration = if input.return_immediately.is_some() || input.history_length.is_some() {
        Some(SendMessageConfiguration {
            accepted_output_modes: Vec::new(),
            task_push_notification_config: None,
            history_length: input.history_length,
            return_immediately: input.return_immediately.unwrap_or(false),
        })
    } else {
        None
    };

    Ok(SendMessageRequest {
        tenant,
        message: msg,
        configuration,
        metadata: None,
    })
}

fn build_list_tasks_request(
    input: &A2aToolInput,
    tenant: Option<TenantId>,
) -> Result<ListTasksRequest, A2aError> {
    let context_id = input
        .context_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(ContextId::new)
        .transpose()?;
    let status = match input.status.as_deref() {
        Some(raw) if !raw.is_empty() => Some(TaskState::from_proto_name(raw).ok_or_else(|| {
            A2aError::invalid_field("status", format!("invalid TaskState `{raw}`"))
        })?),
        _ => None,
    };
    let status_timestamp_after = input
        .status_timestamp_after
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(Timestamp::parse_iso8601_utc)
        .transpose()?;
    Ok(ListTasksRequest {
        tenant,
        context_id,
        status,
        page_size: input.page_size,
        page_token: input.page_token.clone(),
        history_length: input.history_length,
        status_timestamp_after,
        include_artifacts: input.include_artifacts,
    })
}

fn required_task_id(input: &A2aToolInput) -> Result<TaskId, A2aError> {
    let raw = input
        .task_id
        .as_deref()
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            A2aError::invalid_field("taskId", "taskId is required for this operation")
        })?;
    Ok(TaskId::new(raw.trim())?)
}

fn required_config_id(input: &A2aToolInput) -> Result<PushConfigId, A2aError> {
    let raw = input
        .config_id
        .as_deref()
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            A2aError::invalid_field("configId", "configId is required for this operation")
        })?;
    Ok(PushConfigId::new(raw.trim())?)
}

fn parse_binding_arg(raw: &str) -> Result<ProtocolBinding, A2aError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "JSONRPC" | "JSON-RPC" => Ok(ProtocolBinding::JsonRpc),
        "HTTP+JSON" | "REST" => Ok(ProtocolBinding::HttpJson),
        "GRPC" => Ok(ProtocolBinding::Grpc),
        other => Err(A2aError::invalid_field(
            "binding",
            format!("unsupported binding `{other}` (expected JSONRPC, HTTP+JSON, or GRPC)"),
        )),
    }
}

fn url_to_network_protocol(url: &url::Url) -> NetworkProtocol {
    if url.scheme() == "https" {
        NetworkProtocol::Https
    } else {
        NetworkProtocol::Http
    }
}

fn to_json_value<T: serde::Serialize>(val: &T) -> Result<serde_json::Value, A2aError> {
    serde_json::to_value(val)
        .map_err(|err| A2aError::codec(format!("failed serializing tool result JSON: {err}")))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = input.get(..end).unwrap_or("");
    format!("{prefix}\n...<truncated>")
}
