//! `oms-a2a serve` and `oms-a2a bridge` CLI command runners.

use std::{collections::BTreeMap, fmt, io::Write, net::SocketAddr, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use clap::Args;

use crate::{
    auth::{
        AnonymousAuthenticator, ApiKeyAuthenticator, ApiKeyLocation, BearerTokenAuthenticator,
        ClientAuthMode, CompositeAuthenticator, InboundAuthenticator, OutboundAuth,
        TlsClientConfig, TlsServerConfig,
    },
    bridge::{
        A2aMeshBridge, BridgePolicy, ExternalA2aPeerRegistry, ExternalPeerRegistration,
        MeshBridgeBackend, MeshSkillDispatch, MeshSkillOutput, PublishedSkillRule,
    },
    cli::{read_text_file, write_json_line},
    client::discovery::CardVerificationConfig,
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, AgentSkill, Message, PROTOCOL_BINDING_GRPC,
        PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, SecretString, TaskState,
    },
    net_policy::NetPolicy,
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{Jwks, PrivateSigningKey, SigningOptions, sign_agent_card_in_place},
};

/// Configuration flags for `oms-a2a serve`.
#[derive(Clone, Args)]
pub struct ServeArgs {
    /// Listen socket address (defaults to `127.0.0.1:8080`).
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// Public agent name.
    #[arg(long, default_value = "OMS A2A Agent")]
    pub name: String,
    /// Public agent description.
    #[arg(long, default_value = "OMS multi-binding A2A v1.0.1 agent server")]
    pub description: String,
    /// Optional TLS server certificate chain PEM file.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// Optional TLS server private key PEM file.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// Optional mTLS client CA PEM file.
    #[arg(long)]
    pub mtls_ca: Option<PathBuf>,
    /// Static Bearer token required for authentication (prefer env var).
    #[arg(long, env = "OMS_A2A_SERVER_BEARER")]
    pub server_bearer: Option<String>,
    /// Static API key required for authentication (prefer env var).
    #[arg(long, env = "OMS_A2A_SERVER_API_KEY")]
    pub server_api_key: Option<String>,
    /// Allow anonymous requests (explicit opt-in; never enabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_anonymous: bool,
    /// Sign the public Agent Card with an ephemeral Ed25519 key and expose `/.well-known/jwks.json`.
    #[arg(long, default_value_t = false)]
    pub sign_card: bool,
}

impl fmt::Debug for ServeArgs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServeArgs")
            .field("bind", &self.bind)
            .field("name", &self.name)
            .field("description", &self.description)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("mtls_ca", &self.mtls_ca)
            .field(
                "server_bearer",
                &self.server_bearer.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "server_api_key",
                &self.server_api_key.as_ref().map(|_| "<REDACTED>"),
            )
            .field("allow_anonymous", &self.allow_anonymous)
            .field("sign_card", &self.sign_card)
            .finish()
    }
}

/// Configuration flags for `oms-a2a bridge`.
#[derive(Clone, Args)]
pub struct BridgeArgs {
    /// Listen socket address (defaults to `127.0.0.1:8090`).
    #[arg(long, default_value = "127.0.0.1:8090")]
    pub bind: SocketAddr,
    /// Published allowlist entries formatted as `skill_id=svc://target:operation` (repeatable).
    #[arg(long = "skill")]
    pub skills: Vec<String>,
    /// Outbound federated external peer specs formatted as `peer_id=https://...` (repeatable).
    #[arg(long = "peer")]
    pub peers: Vec<String>,
    /// Static Bearer token required for external callers.
    #[arg(long, env = "OMS_A2A_BRIDGE_BEARER")]
    pub bridge_bearer: Option<String>,
    /// Optional TLS certificate chain PEM path.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// Optional TLS private key PEM path.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
}

impl fmt::Debug for BridgeArgs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeArgs")
            .field("bind", &self.bind)
            .field("skills", &self.skills)
            .field("peers", &self.peers)
            .field(
                "bridge_bearer",
                &self.bridge_bearer.as_ref().map(|_| "<REDACTED>"),
            )
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .finish()
    }
}

struct EchoCliExecutor;

#[async_trait]
impl A2aExecutor for EchoCliExecutor {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(TaskState::Working, None, None)?;
        let reply = format!("processed task {}", ctx.task_id);
        sink.update_status(TaskState::Completed, Some(Message::agent_text(reply)), None)?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

pub(crate) async fn run_serve_command<W: Write>(
    args: ServeArgs,
    allow_insecure_loopback: bool,
    out: &mut W,
) -> Result<(), A2aError> {
    let tls = build_server_tls(
        args.tls_cert.as_ref(),
        args.tls_key.as_ref(),
        args.mtls_ca.as_ref(),
    )?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let base = format!("{scheme}://{}", args.bind);
    let mut card = AgentCard {
        name: args.name,
        description: args.description,
        supported_interfaces: vec![
            AgentInterface {
                url: format!("{base}/rpc"),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base.clone(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base,
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        default_output_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        skills: vec![AgentSkill {
            id: "default".to_owned(),
            name: "Default Skill".to_owned(),
            description: "Handles general A2A messages".to_owned(),
            tags: vec!["oms".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    };

    let jwks = if args.sign_card {
        let mut seed = [0_u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        let signer = PrivateSigningKey::from_ed25519_seed("cli-ephemeral-ed25519", seed)?;
        let _sig = sign_agent_card_in_place(&mut card, &signer, &SigningOptions::default())?;
        Some(Jwks {
            keys: vec![signer.to_public_jwk()?],
        })
    } else {
        None
    };

    let authenticator = build_server_authenticator(
        args.server_bearer,
        args.server_api_key,
        args.allow_anonymous,
    )?;

    let net_policy = if allow_insecure_loopback {
        NetPolicy::insecure_loopback_for_tests()
    } else {
        NetPolicy::strict()
    };
    let runtime = Arc::new(
        TaskRuntime::new(
            card,
            None,
            Arc::new(EchoCliExecutor),
            RuntimeLimits::default(),
        )
        .with_net_policy(net_policy.clone()),
    );
    let config = A2aServerConfig {
        bind_addr: args.bind,
        tls,
        jwks,
        net_policy,
        ..A2aServerConfig::default()
    };

    let server = A2aServer::new(runtime, authenticator, None, config)?
        .bind_and_spawn()
        .await?;
    write_json_line(
        out,
        &serde_json::json!({
            "listening": server.local_addr().to_string(),
            "baseUrl": server.base_url(),
        }),
    )?;
    if tokio::signal::ctrl_c().await.is_ok() {
        server.shutdown();
    }
    Ok(())
}

struct CliEchoMeshBackend;

#[async_trait]
impl MeshBridgeBackend for CliEchoMeshBackend {
    async fn invoke_skill(&self, dispatch: MeshSkillDispatch) -> Result<MeshSkillOutput, A2aError> {
        Ok(MeshSkillOutput::completed_text(format!(
            "[{}] {}",
            dispatch.skill_id, dispatch.prompt_text
        )))
    }
}

pub(crate) async fn run_bridge_command<W: Write>(
    args: BridgeArgs,
    allow_insecure_loopback: bool,
    out: &mut W,
) -> Result<(), A2aError> {
    let mut policy = BridgePolicy::new();
    for spec in &args.skills {
        let (skill_id, target_and_op) = spec.split_once('=').ok_or_else(|| {
            A2aError::invalid_field(
                "skill",
                "skill spec must follow `skill_id=svc://target:operation`",
            )
        })?;
        let (target_service, operation) = target_and_op.rsplit_once(':').ok_or_else(|| {
            A2aError::invalid_field(
                "skill",
                "skill spec must include `:operation` after target service",
            )
        })?;
        let rule = PublishedSkillRule::new(
            skill_id.trim(),
            skill_id.trim(),
            format!("Bridged OMS skill `{}`", skill_id.trim()),
            target_service.trim(),
            operation.trim(),
        )?;
        policy = policy.allow_skill(rule)?;
    }

    let net_policy = if allow_insecure_loopback {
        NetPolicy::insecure_loopback_for_tests()
    } else {
        NetPolicy::strict()
    };
    let registry = ExternalA2aPeerRegistry::new(net_policy.clone(), TlsClientConfig::default());
    for peer_spec in &args.peers {
        let (peer_id, base_url) = peer_spec.split_once('=').ok_or_else(|| {
            A2aError::invalid_field("peer", "peer spec must follow `peer_id=https://...`")
        })?;
        registry.register_peer(ExternalPeerRegistration {
            peer_id: peer_id.trim().to_owned(),
            base_url: base_url.trim().to_owned(),
            auth: OutboundAuth::None,
            allowed_skills: None,
            card_verification: CardVerificationConfig::default(),
        })?;
    }

    let tls = build_server_tls(args.tls_cert.as_ref(), args.tls_key.as_ref(), None)?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let base = format!("{scheme}://{}", args.bind);
    let bridge = Arc::new(A2aMeshBridge::new(policy, Arc::new(CliEchoMeshBackend)));
    let card = bridge.build_public_agent_card(
        "OMS Mesh A2A Bridge",
        "Fail-closed External-Network <-> OMS Mesh gateway bridge",
        env!("CARGO_PKG_VERSION"),
        vec![
            AgentInterface {
                url: format!("{base}/rpc"),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base,
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
    );

    let authenticator = build_server_authenticator(args.bridge_bearer, None, false)?;
    let runtime = Arc::new(
        TaskRuntime::new(card, None, bridge, RuntimeLimits::default())
            .with_net_policy(net_policy.clone()),
    );
    let server = A2aServer::new(
        runtime,
        authenticator,
        None,
        A2aServerConfig {
            bind_addr: args.bind,
            tls,
            net_policy,
            ..A2aServerConfig::default()
        },
    )?
    .bind_and_spawn()
    .await?;

    write_json_line(
        out,
        &serde_json::json!({
            "bridgeListening": server.local_addr().to_string(),
            "federatedPeers": registry.list_peers(),
        }),
    )?;
    if tokio::signal::ctrl_c().await.is_ok() {
        server.shutdown();
    }
    Ok(())
}

fn build_server_tls(
    cert_path: Option<&PathBuf>,
    key_path: Option<&PathBuf>,
    mtls_ca_path: Option<&PathBuf>,
) -> Result<Option<TlsServerConfig>, A2aError> {
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let mut cfg = TlsServerConfig::new(
                read_text_file(cert)?,
                SecretString::new(read_text_file(key)?),
            );
            if let Some(ca) = mtls_ca_path {
                cfg = cfg.with_client_ca(read_text_file(ca)?, ClientAuthMode::Required);
            }
            Ok(Some(cfg))
        }
        (None, None) => Ok(None),
        _ => Err(A2aError::invalid_field(
            "tls",
            "both --tls-cert and --tls-key must be supplied together",
        )),
    }
}

fn build_server_authenticator(
    bearer: Option<String>,
    api_key: Option<String>,
    allow_anonymous: bool,
) -> Result<Arc<dyn InboundAuthenticator>, A2aError> {
    let mut auths: Vec<Arc<dyn InboundAuthenticator>> = Vec::new();
    if let Some(tok) = bearer {
        let caller = CallerIdentity::new("cli-bearer-client", None, ["a2a:*"], "Bearer")?;
        auths.push(Arc::new(
            BearerTokenAuthenticator::default().with_token(SecretString::new(tok), caller),
        ));
    }
    if let Some(key) = api_key {
        let caller = CallerIdentity::new("cli-apikey-client", None, ["a2a:*"], "ApiKey")?;
        auths.push(Arc::new(
            ApiKeyAuthenticator::new(ApiKeyLocation::Header, "X-API-Key")?
                .with_key(SecretString::new(key), caller),
        ));
    }
    if auths.is_empty() {
        if allow_anonymous {
            return Ok(Arc::new(AnonymousAuthenticator::default()));
        }
        return Err(A2aError::invalid_field(
            "auth",
            "server requires authentication (--server-bearer / --server-api-key) unless --allow-anonymous is explicitly set",
        ));
    }
    Ok(Arc::new(CompositeAuthenticator::new(auths)))
}
