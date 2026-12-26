//! Standalone `oms-a2a` CLI parser and command dispatcher covering all 12 subcommands:
//! `discover`, `verify-card`, `send`, `stream`, `get`, `list`, `cancel`, `subscribe`,
//! `extended-card`, `push-config`, `serve`, and `bridge`.

pub mod server_cmd;

use std::{fmt, io::Write, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
pub use server_cmd::{BridgeArgs, ServeArgs};
use server_cmd::{run_bridge_command, run_serve_command};

use crate::{
    auth::{ApiKeyLocation, OutboundAuth, TlsClientConfig},
    client::{
        A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface,
        discovery::{CardVerificationConfig, CardVerificationMode, fetch_jwks},
    },
    compat::ProtocolVersion,
    error::A2aError,
    model::{
        AuthenticationInfo, CancelTaskRequest, ContextId, DeleteTaskPushNotificationConfigRequest,
        ExtensionUri, GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest,
        GetTaskRequest, ListTaskPushNotificationConfigsRequest, ListTasksRequest, Message,
        MessageId, Part, PushConfigId, Role, SecretString, SendMessageConfiguration,
        SendMessageRequest, SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TaskState,
        TenantId,
    },
    net_policy::NetPolicy,
    signing::{Jwks, KeyStore, VerificationMode, VerificationPolicy, verify_agent_card_json},
};

/// Standalone `Agent2Agent` (A2A) v1.0.1 + v0.3.0 client, server, and OMS mesh gateway CLI.
#[derive(Debug, Parser)]
#[command(name = "oms-a2a", version, about)]
pub struct Cli {
    /// Global client transport, auth, and security options.
    #[command(flatten)]
    pub global: GlobalClientArgs,

    /// Operation to execute.
    #[command(subcommand)]
    pub command: CliCommand,
}

/// Binding selection flag for CLI client commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliBinding {
    /// JSON-RPC 2.0 over HTTP(S).
    #[value(name = "jsonrpc")]
    JsonRpc,
    /// HTTP+JSON/REST (`application/a2a+json`).
    #[value(name = "http+json", alias = "rest")]
    HttpJson,
    /// gRPC over HTTP/2 (`lf.a2a.v1.A2AService`).
    #[value(name = "grpc")]
    Grpc,
}

impl From<CliBinding> for ProtocolBinding {
    fn from(value: CliBinding) -> Self {
        match value {
            CliBinding::JsonRpc => Self::JsonRpc,
            CliBinding::HttpJson => Self::HttpJson,
            CliBinding::Grpc => Self::Grpc,
        }
    }
}

/// Maximum UTF-8 text file size read by the CLI (4 MiB; prevents unbounded OOM on large files
/// or special devices).
pub const MAX_CLI_TEXT_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Global authentication, TLS, version, and network policy flags for client subcommands.
#[derive(Clone, Default, Args)]
pub struct GlobalClientArgs {
    /// Explicit protocol binding override (defaults to Agent Card preference order).
    #[arg(long, global = true)]
    pub binding: Option<CliBinding>,

    /// Explicit `A2A-Version` (`1.0` or `0.3`).
    #[arg(long, global = true, default_value = "1.0")]
    pub protocol_version: String,

    /// Optional tenant routing identifier (`AgentInterface.tenant`).
    #[arg(long, global = true)]
    pub tenant: Option<String>,

    /// Extension URIs declared via `A2A-Extensions` header (repeatable).
    #[arg(long = "extension", global = true)]
    pub extensions: Vec<String>,

    /// HTTP Bearer token (prefer `OMS_A2A_BEARER_TOKEN` env var over CLI argv).
    #[arg(long, global = true, env = "OMS_A2A_BEARER_TOKEN")]
    pub bearer_token: Option<String>,

    /// API key secret (prefer `OMS_A2A_API_KEY` env var over CLI argv).
    #[arg(long, global = true, env = "OMS_A2A_API_KEY")]
    pub api_key: Option<String>,

    /// API key header/query/cookie parameter name.
    #[arg(long, global = true, default_value = "X-API-Key")]
    pub api_key_name: String,

    /// API key injection location (`header`, `query`, or `cookie`).
    #[arg(long, global = true, default_value = "header")]
    pub api_key_location: String,

    /// HTTP Basic auth username.
    #[arg(long, global = true)]
    pub basic_user: Option<String>,

    /// HTTP Basic auth password (prefer `OMS_A2A_BASIC_PASS` env var).
    #[arg(long, global = true, env = "OMS_A2A_BASIC_PASS")]
    pub basic_pass: Option<String>,

    /// Additional PEM root CA bundle path for TLS server verification.
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    /// PEM client certificate chain path for mTLS.
    #[arg(long, global = true)]
    pub client_cert: Option<PathBuf>,

    /// PEM client private key path for mTLS.
    #[arg(long, global = true)]
    pub client_key: Option<PathBuf>,

    /// Explicitly allow plaintext `http://` on loopback (`127.0.0.1`/`::1`/`localhost`) for local
    /// development and testing only (default `false`).
    #[arg(long, global = true, default_value_t = false)]
    pub allow_insecure_loopback: bool,
}

impl fmt::Debug for GlobalClientArgs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GlobalClientArgs")
            .field("binding", &self.binding)
            .field("protocol_version", &self.protocol_version)
            .field("tenant", &self.tenant)
            .field("extensions", &self.extensions)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("api_key", &self.api_key.as_ref().map(|_| "<REDACTED>"))
            .field("api_key_name", &self.api_key_name)
            .field("api_key_location", &self.api_key_location)
            .field("basic_user", &self.basic_user)
            .field(
                "basic_pass",
                &self.basic_pass.as_ref().map(|_| "<REDACTED>"),
            )
            .field("ca_cert", &self.ca_cert)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .finish()
    }
}

/// Top-level `oms-a2a` CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Discover an A2A Agent Card via `/.well-known/agent-card.json` (with v0.3 fallback).
    Discover {
        /// Base server URL or direct Agent Card URL.
        #[arg(long)]
        url: String,
        /// Optional JWKS file path to strictly verify JWS signatures on the discovered card.
        #[arg(long)]
        jwks_file: Option<PathBuf>,
        /// Allow fetching JWKS from protected header `jku` URLs pinned to `--allowed-jku-origin`.
        #[arg(long, default_value_t = false)]
        allow_jku_fetch: bool,
        /// Explicit trusted `scheme://host[:port]` origins allowed for remote `jku` fetches
        /// (repeatable; required when `--allow-jku-fetch` is set).
        #[arg(long = "allowed-jku-origin")]
        allowed_jku_origins: Vec<String>,
    },
    /// Verify JWS signatures on a local or remote Agent Card.
    VerifyCard {
        /// Local Agent Card JSON file path (mutually exclusive with `--url`).
        #[arg(long)]
        card_file: Option<PathBuf>,
        /// Remote Agent Card or server base URL.
        #[arg(long)]
        url: Option<String>,
        /// Local JWKS JSON file path.
        #[arg(long)]
        jwks_file: Option<PathBuf>,
        /// Remote JWKS URL (SSRF-checked).
        #[arg(long)]
        jwks_url: Option<String>,
        /// Allow fetching `jku` headers from the card pinned to `--allowed-jku-origin`.
        #[arg(long, default_value_t = false)]
        allow_jku_fetch: bool,
        /// Explicit trusted `scheme://host[:port]` origins allowed for remote `jku` fetches
        /// (repeatable; required when `--allow-jku-fetch` is set).
        #[arg(long = "allowed-jku-origin")]
        allowed_jku_origins: Vec<String>,
        /// Require all signatures (`all`) or at least one (`any`).
        #[arg(long, default_value = "any")]
        mode: String,
    },
    /// Send a message (`SendMessage`).
    Send {
        /// Agent base URL or explicit interface URL (with `--binding`).
        #[arg(long)]
        url: String,
        /// Plain text prompt to send.
        #[arg(long)]
        text: String,
        /// Optional existing task ID for multi-turn continuation.
        #[arg(long)]
        task_id: Option<String>,
        /// Optional context ID.
        #[arg(long)]
        context_id: Option<String>,
        /// Return immediately without waiting for terminal/interrupted state.
        #[arg(long, default_value_t = false)]
        return_immediately: bool,
        /// Optional maximum history messages to return.
        #[arg(long)]
        history_length: Option<i32>,
    },
    /// Send a streaming message (`SendStreamingMessage`) and print NDJSON events.
    Stream {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
        /// Plain text prompt to send.
        #[arg(long)]
        text: String,
        /// Optional existing task ID for continuation.
        #[arg(long)]
        task_id: Option<String>,
        /// Optional context ID.
        #[arg(long)]
        context_id: Option<String>,
    },
    /// Fetch a task snapshot (`GetTask`).
    Get {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
        /// Task identifier.
        #[arg(long)]
        task_id: String,
        /// Optional maximum history messages to include.
        #[arg(long)]
        history_length: Option<i32>,
    },
    /// List authorized tasks (`ListTasks`).
    List {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
        /// Optional context ID filter.
        #[arg(long)]
        context_id: Option<String>,
        /// Optional canonical `TASK_STATE_*` filter.
        #[arg(long)]
        status: Option<String>,
        /// Page size (`1..=100`).
        #[arg(long)]
        page_size: Option<i32>,
        /// Pagination cursor token.
        #[arg(long)]
        page_token: Option<String>,
        /// Include artifacts in returned tasks.
        #[arg(long, default_value_t = false)]
        include_artifacts: bool,
    },
    /// Cancel an active task (`CancelTask`).
    Cancel {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
        /// Task identifier to cancel.
        #[arg(long)]
        task_id: String,
    },
    /// Subscribe to live task updates (`SubscribeToTask`) and print NDJSON events.
    Subscribe {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
        /// Task identifier to subscribe to.
        #[arg(long)]
        task_id: String,
    },
    /// Fetch the authenticated extended Agent Card (`GetExtendedAgentCard`).
    ExtendedCard {
        /// Agent base URL or explicit interface URL.
        #[arg(long)]
        url: String,
    },
    /// Manage task push notification webhook configurations.
    PushConfig {
        /// Push notification CRUD subcommand.
        #[command(subcommand)]
        action: PushConfigCommand,
    },
    /// Run a standalone multi-binding A2A server (Discovery + JSON-RPC + HTTP+JSON + gRPC).
    Serve(ServeArgs),
    /// Run a fail-closed External-Network <-> OMS Mesh gateway bridge server.
    Bridge(BridgeArgs),
}

/// Nested subcommands for `oms-a2a push-config`.
#[derive(Subcommand)]
pub enum PushConfigCommand {
    /// Create a push notification config (`CreateTaskPushNotificationConfig`).
    Create {
        /// Agent base URL or interface URL.
        #[arg(long)]
        url: String,
        /// Target task ID.
        #[arg(long)]
        task_id: String,
        /// Webhook callback URL.
        #[arg(long)]
        webhook_url: String,
        /// Optional verification token (`X-A2A-Notification-Token`).
        #[arg(long, env = "OMS_A2A_WEBHOOK_TOKEN")]
        token: Option<String>,
        /// Optional auth scheme (e.g. `Bearer`).
        #[arg(long)]
        auth_scheme: Option<String>,
        /// Optional auth credentials.
        #[arg(long, env = "OMS_A2A_WEBHOOK_CREDENTIALS")]
        auth_credentials: Option<String>,
    },
    /// Fetch a push notification config (`GetTaskPushNotificationConfig`).
    Get {
        /// Agent base URL or interface URL.
        #[arg(long)]
        url: String,
        /// Target task ID.
        #[arg(long)]
        task_id: String,
        /// Push config ID.
        #[arg(long)]
        config_id: String,
    },
    /// List push notification configs for a task (`ListTaskPushNotificationConfigs`).
    List {
        /// Agent base URL or interface URL.
        #[arg(long)]
        url: String,
        /// Target task ID.
        #[arg(long)]
        task_id: String,
    },
    /// Delete a push notification config (`DeleteTaskPushNotificationConfig`).
    Delete {
        /// Agent base URL or interface URL.
        #[arg(long)]
        url: String,
        /// Target task ID.
        #[arg(long)]
        task_id: String,
        /// Push config ID.
        #[arg(long)]
        config_id: String,
    },
}

impl fmt::Debug for PushConfigCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create {
                url,
                task_id,
                webhook_url,
                token,
                auth_scheme,
                auth_credentials,
            } => formatter
                .debug_struct("Create")
                .field("url", &crate::model::ids::redact_url_for_debug(url))
                .field("task_id", task_id)
                .field(
                    "webhook_url",
                    &crate::model::ids::redact_url_for_debug(webhook_url),
                )
                .field("token", &token.as_ref().map(|_| "<REDACTED>"))
                .field("auth_scheme", auth_scheme)
                .field(
                    "auth_credentials",
                    &auth_credentials.as_ref().map(|_| "<REDACTED>"),
                )
                .finish(),
            Self::Get {
                url,
                task_id,
                config_id,
            } => formatter
                .debug_struct("Get")
                .field("url", &crate::model::ids::redact_url_for_debug(url))
                .field("task_id", task_id)
                .field("config_id", config_id)
                .finish(),
            Self::List { url, task_id } => formatter
                .debug_struct("List")
                .field("url", &crate::model::ids::redact_url_for_debug(url))
                .field("task_id", task_id)
                .finish(),
            Self::Delete {
                url,
                task_id,
                config_id,
            } => formatter
                .debug_struct("Delete")
                .field("url", &crate::model::ids::redact_url_for_debug(url))
                .field("task_id", task_id)
                .field("config_id", config_id)
                .finish(),
        }
    }
}

/// Execute a parsed [`Cli`] command, writing JSON/NDJSON output into `out`.
pub async fn execute_cli<W: Write>(cli: Cli, out: &mut W) -> Result<(), A2aError> {
    Box::pin(execute_cli_inner(cli, out)).await
}

async fn execute_cli_inner<W: Write>(cli: Cli, out: &mut W) -> Result<(), A2aError> {
    match cli.command {
        CliCommand::Discover {
            url,
            jwks_file,
            allow_jku_fetch,
            allowed_jku_origins,
        } => {
            let mut cfg = build_client_config(&cli.global)?;
            if let Some(path) = jwks_file {
                let text = read_text_file(&path)?;
                let jwks = Jwks::from_json(&text)?;
                cfg.card_verification = CardVerificationConfig {
                    mode: CardVerificationMode::Required,
                    trusted_keys: KeyStore::from_jwks(&jwks)?,
                    policy: VerificationPolicy::default(),
                    allow_jku_fetch,
                    allowed_jku_origins,
                };
            } else if allow_jku_fetch {
                cfg.card_verification = CardVerificationConfig {
                    mode: CardVerificationMode::VerifyIfPresent,
                    trusted_keys: KeyStore::new(),
                    policy: VerificationPolicy::default(),
                    allow_jku_fetch: true,
                    allowed_jku_origins,
                };
            }
            let client = A2aClient::new(cfg)?;
            let res = client.discover_with_metadata(&url, false).await?;
            write_json_line(out, &res.card)
        }
        CliCommand::VerifyCard {
            card_file,
            url,
            jwks_file,
            jwks_url,
            allow_jku_fetch,
            allowed_jku_origins,
            mode,
        } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let mut key_store = KeyStore::new();
            if let Some(path) = jwks_file {
                let jwks = Jwks::from_json(&read_text_file(&path)?)?;
                key_store = KeyStore::from_jwks(&jwks)?;
            }
            if let Some(j_url) = jwks_url {
                let jwks = fetch_jwks(client.http_client(), &j_url).await?;
                let remote_store = KeyStore::from_jwks(&jwks)?;
                for jwk in &jwks.keys {
                    if let Some(kid) = &jwk.kid {
                        if let Some(entry) = remote_store.get(kid) {
                            key_store.insert_if_absent(entry.clone());
                        }
                    }
                }
            }
            let verify_mode = match mode.as_str() {
                "all" => VerificationMode::AllValid,
                "any" => VerificationMode::AnyValid,
                other => {
                    return Err(A2aError::invalid_field(
                        "mode",
                        format!("invalid verify mode `{other}` (expected `any` or `all`)"),
                    ));
                }
            };
            let policy = VerificationPolicy {
                mode: verify_mode,
                ..VerificationPolicy::default()
            };

            if let Some(path) = card_file {
                let text = read_text_file(&path)?;
                let raw: serde_json::Value = serde_json::from_str(&text).map_err(|err| {
                    A2aError::invalid_field("cardFile", format!("invalid JSON: {err}"))
                })?;
                let report = verify_agent_card_json(&raw, &key_store, &policy)?;
                return write_json_line(
                    out,
                    &serde_json::json!({
                        "verified": true,
                        "verifiedCount": report.verified.len(),
                        "failedCount": report.failed.len(),
                    }),
                );
            }
            let remote_url = url.ok_or_else(|| {
                A2aError::invalid_field(
                    "url",
                    "verify-card requires either `--card-file` or `--url`",
                )
            })?;
            let mut cfg = build_client_config(&cli.global)?;
            cfg.card_verification = CardVerificationConfig {
                mode: CardVerificationMode::Required,
                trusted_keys: key_store,
                policy,
                allow_jku_fetch,
                allowed_jku_origins,
            };
            let verify_client = A2aClient::new(cfg)?;
            let res = verify_client
                .discover_with_metadata(&remote_url, true)
                .await?;
            let verified_count = res
                .verification_report
                .as_ref()
                .map_or(0, |rep| rep.verified.len());
            write_json_line(
                out,
                &serde_json::json!({
                    "verified": true,
                    "agentName": res.card.name,
                    "verifiedCount": verified_count,
                }),
            )
        }
        CliCommand::Send {
            url,
            text,
            task_id,
            context_id,
            return_immediately,
            history_length,
        } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let req = SendMessageRequest {
                tenant: iface.tenant.clone(),
                message: Message {
                    message_id: MessageId::generate(),
                    context_id: context_id.as_deref().map(ContextId::new).transpose()?,
                    task_id: task_id.as_deref().map(TaskId::new).transpose()?,
                    role: Role::User,
                    parts: vec![Part::text(text)],
                    metadata: None,
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                },
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length,
                    return_immediately,
                }),
                metadata: None,
            };
            let resp = client.send_message(&iface, req).await?;
            write_json_line(out, &resp)
        }
        CliCommand::Stream {
            url,
            text,
            task_id,
            context_id,
        } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let req = SendMessageRequest {
                tenant: iface.tenant.clone(),
                message: Message {
                    message_id: MessageId::generate(),
                    context_id: context_id.as_deref().map(ContextId::new).transpose()?,
                    task_id: task_id.as_deref().map(TaskId::new).transpose()?,
                    role: Role::User,
                    parts: vec![Part::text(text)],
                    metadata: None,
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                },
                configuration: None,
                metadata: None,
            };
            let mut stream = client.send_streaming_message(&iface, req).await?;
            while let Some(event) = stream.next_event().await? {
                write_json_line(out, &event)?;
            }
            Ok(())
        }
        CliCommand::Get {
            url,
            task_id,
            history_length,
        } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let task = client
                .get_task(
                    &iface,
                    GetTaskRequest {
                        tenant: iface.tenant.clone(),
                        id: TaskId::new(task_id)?,
                        history_length,
                    },
                )
                .await?;
            write_json_line(out, &task)
        }
        CliCommand::List {
            url,
            context_id,
            status,
            page_size,
            page_token,
            include_artifacts,
        } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let status_enum = match status.as_deref() {
                Some(raw) => Some(TaskState::from_proto_name(raw).ok_or_else(|| {
                    A2aError::invalid_field("status", format!("invalid TaskState `{raw}`"))
                })?),
                None => None,
            };
            let resp = client
                .list_tasks(
                    &iface,
                    ListTasksRequest {
                        tenant: iface.tenant.clone(),
                        context_id: context_id.as_deref().map(ContextId::new).transpose()?,
                        status: status_enum,
                        page_size,
                        page_token,
                        history_length: None,
                        status_timestamp_after: None,
                        include_artifacts: Some(include_artifacts),
                    },
                )
                .await?;
            write_json_line(out, &resp)
        }
        CliCommand::Cancel { url, task_id } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let task = client
                .cancel_task(
                    &iface,
                    CancelTaskRequest {
                        tenant: iface.tenant.clone(),
                        id: TaskId::new(task_id)?,
                        metadata: None,
                    },
                )
                .await?;
            write_json_line(out, &task)
        }
        CliCommand::Subscribe { url, task_id } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let mut stream = client
                .subscribe_to_task(
                    &iface,
                    SubscribeToTaskRequest {
                        tenant: iface.tenant.clone(),
                        id: TaskId::new(task_id)?,
                    },
                )
                .await?;
            while let Some(event) = stream.next_event().await? {
                write_json_line(out, &event)?;
            }
            Ok(())
        }
        CliCommand::ExtendedCard { url } => {
            let client = A2aClient::new(build_client_config(&cli.global)?)?;
            let iface = resolve_cli_interface(&client, &cli.global, &url).await?;
            let card = client
                .get_extended_agent_card(
                    &iface,
                    GetExtendedAgentCardRequest {
                        tenant: iface.tenant.clone(),
                    },
                )
                .await?;
            write_json_line(out, &card)
        }
        CliCommand::PushConfig { action } => {
            Box::pin(execute_push_config_command(&cli.global, action, out)).await
        }
        CliCommand::Serve(args) => {
            Box::pin(run_serve_command(
                args,
                cli.global.allow_insecure_loopback,
                out,
            ))
            .await
        }
        CliCommand::Bridge(args) => {
            Box::pin(run_bridge_command(
                args,
                cli.global.allow_insecure_loopback,
                out,
            ))
            .await
        }
    }
}

async fn execute_push_config_command<W: Write>(
    global: &GlobalClientArgs,
    action: PushConfigCommand,
    out: &mut W,
) -> Result<(), A2aError> {
    let client = A2aClient::new(build_client_config(global)?)?;
    match action {
        PushConfigCommand::Create {
            url,
            task_id,
            webhook_url,
            token,
            auth_scheme,
            auth_credentials,
        } => {
            let iface = resolve_cli_interface(&client, global, &url).await?;
            let authentication = auth_scheme.map(|scheme| AuthenticationInfo {
                scheme,
                credentials: auth_credentials.map(SecretString::new),
            });
            let created = client
                .create_push_notification_config(
                    &iface,
                    TaskPushNotificationConfig {
                        tenant: iface.tenant.clone(),
                        id: None,
                        task_id: Some(TaskId::new(task_id)?),
                        url: webhook_url,
                        token: token.map(SecretString::new),
                        authentication,
                    },
                )
                .await?;
            write_json_line(out, &created)
        }
        PushConfigCommand::Get {
            url,
            task_id,
            config_id,
        } => {
            let iface = resolve_cli_interface(&client, global, &url).await?;
            let cfg = client
                .get_push_notification_config(
                    &iface,
                    GetTaskPushNotificationConfigRequest {
                        tenant: iface.tenant.clone(),
                        task_id: TaskId::new(task_id)?,
                        id: PushConfigId::new(config_id)?,
                    },
                )
                .await?;
            write_json_line(out, &cfg)
        }
        PushConfigCommand::List { url, task_id } => {
            let iface = resolve_cli_interface(&client, global, &url).await?;
            let resp = client
                .list_push_notification_configs(
                    &iface,
                    ListTaskPushNotificationConfigsRequest {
                        tenant: iface.tenant.clone(),
                        task_id: TaskId::new(task_id)?,
                        page_size: None,
                        page_token: None,
                    },
                )
                .await?;
            write_json_line(out, &resp)
        }
        PushConfigCommand::Delete {
            url,
            task_id,
            config_id,
        } => {
            let iface = resolve_cli_interface(&client, global, &url).await?;
            client
                .delete_push_notification_config(
                    &iface,
                    DeleteTaskPushNotificationConfigRequest {
                        tenant: iface.tenant.clone(),
                        task_id: TaskId::new(task_id)?,
                        id: PushConfigId::new(config_id)?,
                    },
                )
                .await?;
            write_json_line(out, &serde_json::json!({ "deleted": true }))
        }
    }
}

/// Build an [`A2aClientConfig`] from parsed [`GlobalClientArgs`].
pub fn build_client_config(global: &GlobalClientArgs) -> Result<A2aClientConfig, A2aError> {
    let net_policy = if global.allow_insecure_loopback {
        NetPolicy::insecure_loopback_for_tests()
    } else {
        NetPolicy::strict()
    };

    let mut tls = TlsClientConfig::default();
    if let Some(ca_path) = &global.ca_cert {
        tls = tls.with_extra_root_ca_pem(read_text_file(ca_path)?);
    }
    if let (Some(cert_path), Some(key_path)) = (&global.client_cert, &global.client_key) {
        tls = tls.with_client_identity(
            read_text_file(cert_path)?,
            SecretString::new(read_text_file(key_path)?),
        );
    }

    let auth = if let Some(tok) = &global.bearer_token {
        OutboundAuth::HttpBearer {
            token: SecretString::new(tok.clone()),
        }
    } else if let Some(key) = &global.api_key {
        OutboundAuth::ApiKey {
            location: ApiKeyLocation::parse(&global.api_key_location)?,
            name: global.api_key_name.clone(),
            value: SecretString::new(key.clone()),
        }
    } else if let (Some(user), Some(pass)) = (&global.basic_user, &global.basic_pass) {
        OutboundAuth::HttpBasic {
            username: user.clone(),
            password: SecretString::new(pass.clone()),
        }
    } else {
        OutboundAuth::None
    };

    let enabled_extensions = global
        .extensions
        .iter()
        .map(ExtensionUri::new)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(A2aClientConfig {
        net_policy,
        tls,
        auth,
        enabled_extensions,
        ..A2aClientConfig::default()
    })
}

async fn resolve_cli_interface(
    client: &A2aClient,
    global: &GlobalClientArgs,
    url: &str,
) -> Result<SelectedInterface, A2aError> {
    let tenant = global
        .tenant
        .as_deref()
        .filter(|val| !val.trim().is_empty())
        .map(TenantId::new)
        .transpose()?;
    let protocol_version = ProtocolVersion::negotiate(
        Some(&global.protocol_version),
        &[ProtocolVersion::V1_0, ProtocolVersion::V0_3],
    )?;

    if let Some(cli_binding) = global.binding {
        return Ok(SelectedInterface {
            url: url.to_owned(),
            binding: ProtocolBinding::from(cli_binding),
            tenant,
            protocol_version,
        });
    }

    let card = client.discover(url).await?;
    let mut iface = client.select_interface(&card)?;
    if tenant.is_some() {
        iface.tenant = tenant;
    }
    Ok(iface)
}

pub(crate) fn read_text_file(path: &PathBuf) -> Result<String, A2aError> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|err| {
        A2aError::invalid_field(
            "file",
            format!("failed opening `{}`: {err}", path.display()),
        )
    })?;
    let limit = u64::try_from(MAX_CLI_TEXT_FILE_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            A2aError::invalid_field(
                "file",
                format!("failed reading `{}`: {err}", path.display()),
            )
        })?;
    if buf.len() > MAX_CLI_TEXT_FILE_BYTES {
        return Err(A2aError::payload_too_large(
            format!(
                "file `{}` exceeds maximum permitted size of {MAX_CLI_TEXT_FILE_BYTES} bytes",
                path.display()
            ),
            MAX_CLI_TEXT_FILE_BYTES,
        ));
    }
    String::from_utf8(buf).map_err(|err| {
        A2aError::invalid_field(
            "file",
            format!("file `{}` is not valid UTF-8: {err}", path.display()),
        )
    })
}

pub(crate) fn write_json_line<W: Write, T: serde::Serialize>(
    out: &mut W,
    value: &T,
) -> Result<(), A2aError> {
    let serialized = serde_json::to_string(value)
        .map_err(|err| A2aError::codec(format!("failed serializing CLI JSON output: {err}")))?;
    writeln!(out, "{serialized}").map_err(|err| A2aError::Internal {
        message: format!("failed writing CLI output: {err}"),
    })
}
