//! Outbound federation registry (`ExternalA2aPeerRegistry`) enabling OMS mesh members to discover
//! and invoke remote external A2A agents/meshes safely under [`NetPolicy`] SSRF enforcement.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::RwLock,
};

use crate::{
    auth::{OutboundAuth, TlsClientConfig},
    client::{A2aClient, A2aClientConfig, discovery::CardVerificationConfig},
    error::A2aError,
    model::{
        AgentCard, ContextId, Message, MetadataMap, SendMessageRequest, SendMessageResponse,
        ids::redact_url_for_debug,
    },
    net_policy::{NetPolicy, UrlPurpose},
};

/// Maximum number of external A2A peers registered in a single [`ExternalA2aPeerRegistry`].
pub const MAX_EXTERNAL_A2A_PEERS: usize = 256;

/// Registration descriptor for a remote external A2A agent or bridged mesh.
#[derive(Clone)]
pub struct ExternalPeerRegistration {
    /// Logical peer identifier used by OMS mesh members (e.g. `"partner-research"`).
    pub peer_id: String,
    /// Base URL or Agent Card URL of the remote A2A server.
    pub base_url: String,
    /// Outbound credentials used when contacting this external peer.
    pub auth: OutboundAuth,
    /// Optional explicit allowlist of skill IDs permitted to be invoked on this peer.
    pub allowed_skills: Option<BTreeSet<String>>,
    /// Optional JWS verification policy for this peer's Agent Card.
    pub card_verification: CardVerificationConfig,
}

impl fmt::Debug for ExternalPeerRegistration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalPeerRegistration")
            .field("peer_id", &self.peer_id)
            .field("base_url", &redact_url_for_debug(&self.base_url))
            .field("auth", &self.auth)
            .field("allowed_skills", &self.allowed_skills)
            .field("card_verification_mode", &self.card_verification.mode)
            .finish()
    }
}

struct RegisteredPeerEntry {
    registration: ExternalPeerRegistration,
    client: A2aClient,
}

/// Thread-safe, SSRF-guarded outbound federation registry of remote external A2A peers.
pub struct ExternalA2aPeerRegistry {
    net_policy: NetPolicy,
    tls: TlsClientConfig,
    peers: RwLock<BTreeMap<String, RegisteredPeerEntry>>,
}

impl fmt::Debug for ExternalA2aPeerRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.peers.read().map_or(0, |guard| guard.len());
        formatter
            .debug_struct("ExternalA2aPeerRegistry")
            .field("net_policy", &self.net_policy)
            .field("registered_peer_count", &count)
            .finish_non_exhaustive()
    }
}

impl ExternalA2aPeerRegistry {
    /// Create an empty outbound peer registry enforcing `net_policy` and `tls` on all peers.
    pub fn new(net_policy: NetPolicy, tls: TlsClientConfig) -> Self {
        Self {
            net_policy,
            tls,
            peers: RwLock::new(BTreeMap::new()),
        }
    }

    /// Validate and register a remote A2A peer.
    pub fn register_peer(&self, registration: ExternalPeerRegistration) -> Result<(), A2aError> {
        let peer_id = registration.peer_id.trim();
        if peer_id.is_empty()
            || peer_id.len() > 128
            || peer_id
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == '\\')
        {
            return Err(A2aError::invalid_field(
                "peerId",
                "external peerId must be non-empty, <= 128 bytes, and contain no whitespace or separators",
            ));
        }
        let _valid = self
            .net_policy
            .validate_url_syntax(&registration.base_url, UrlPurpose::A2aEndpoint)?;

        let client_cfg = A2aClientConfig {
            net_policy: self.net_policy.clone(),
            tls: self.tls.clone(),
            auth: registration.auth.clone(),
            card_verification: registration.card_verification.clone(),
            ..A2aClientConfig::default()
        };
        let client = A2aClient::new(client_cfg)?;

        let mut guard = self.peers.write().map_err(|_| A2aError::Internal {
            message: "external peer registry lock poisoned".to_owned(),
        })?;
        if !guard.contains_key(peer_id) && guard.len() >= MAX_EXTERNAL_A2A_PEERS {
            return Err(A2aError::RateLimited {
                message: format!(
                    "external A2A peer registry reached maximum capacity of {MAX_EXTERNAL_A2A_PEERS} peers"
                ),
                retry_after_secs: None,
            });
        }
        guard.insert(
            peer_id.to_owned(),
            RegisteredPeerEntry {
                registration,
                client,
            },
        );
        Ok(())
    }

    /// Remove a registered peer by ID, returning `true` if it existed.
    pub fn remove_peer(&self, peer_id: &str) -> bool {
        self.peers
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(peer_id))
            .is_some()
    }

    /// List all registered external peer identifiers.
    pub fn list_peers(&self) -> Vec<String> {
        self.peers
            .read()
            .map_or_else(|_| Vec::new(), |guard| guard.keys().cloned().collect())
    }

    /// Discover the [`AgentCard`] of registered peer `peer_id`.
    pub async fn discover_peer(&self, peer_id: &str) -> Result<AgentCard, A2aError> {
        let (client, base_url) = self.peer_client_and_url(peer_id)?;
        client.discover(&base_url).await
    }

    /// Send a prompt message to registered external peer `peer_id` (discovering its card and
    /// selecting an interface with automatic binding fallback per Section 8.3.2).
    pub async fn invoke_peer_text(
        &self,
        peer_id: &str,
        prompt: impl Into<String>,
        skill_id: Option<&str>,
        context_id: Option<ContextId>,
    ) -> Result<SendMessageResponse, A2aError> {
        let (client, base_url, allowed_skills) = self.peer_entry_snapshot(peer_id)?;
        if let Some(allowed) = &allowed_skills {
            let Some(requested) = skill_id else {
                return Err(A2aError::PermissionDenied {
                    message: format!(
                        "peer `{peer_id}` restricts invocation to allowlisted skills; specify `skillId`"
                    ),
                    required_scope: None,
                });
            };
            if !allowed.contains(requested) {
                return Err(A2aError::PermissionDenied {
                    message: format!("skill `{requested}` is not allowlisted for peer `{peer_id}`"),
                    required_scope: None,
                });
            }
        }

        let card = client.discover(&base_url).await?;
        let mut msg = Message::user_text(prompt);
        msg.context_id = context_id;
        if let Some(skill) = skill_id {
            let mut meta = MetadataMap::new();
            meta.insert(
                "skillId".to_owned(),
                serde_json::Value::String(skill.to_owned()),
            );
            msg.metadata = Some(meta);
        }

        let req = SendMessageRequest {
            tenant: None,
            message: msg,
            configuration: None,
            metadata: None,
        };
        client.send_message_with_fallback(&card, req).await
    }

    fn peer_client_and_url(&self, peer_id: &str) -> Result<(A2aClient, String), A2aError> {
        let (client, url, _) = self.peer_entry_snapshot(peer_id)?;
        Ok((client, url))
    }

    fn peer_entry_snapshot(
        &self,
        peer_id: &str,
    ) -> Result<(A2aClient, String, Option<BTreeSet<String>>), A2aError> {
        let guard = self.peers.read().map_err(|_| A2aError::Internal {
            message: "external peer registry lock poisoned".to_owned(),
        })?;
        let entry = guard.get(peer_id).ok_or_else(|| {
            A2aError::invalid_field("peerId", format!("unknown external A2A peer `{peer_id}`"))
        })?;
        Ok((
            entry.client.clone(),
            entry.registration.base_url.clone(),
            entry.registration.allowed_skills.clone(),
        ))
    }
}
