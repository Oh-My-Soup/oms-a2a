//! Live `oms-mesh` backend wiring [`crate::bridge::MeshBridgeBackend`] directly into an active
//! `oms_mesh::node::MeshNode` under strict least-privilege guest capabilities, plus an
//! `oms_mesh::node::ServiceHandler` adapter exposing [`crate::bridge::ExternalA2aPeerRegistry`]
//! to OMS mesh members.

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use oms_mesh::{
    address::ServiceName,
    caps::MeshCap,
    channels::{MemberHandle, MemberSpec},
    node::{MeshNode, ServiceCall, ServiceHandler},
    one::MeshOne,
    protocol::ServiceResponse,
    text::Label,
};

use crate::{
    bridge::{
        federation::ExternalA2aPeerRegistry,
        gateway::{
            BridgeArtifact, MeshBridgeBackend, MeshSkillDispatch, MeshSkillOutput,
            validate_published_target,
        },
    },
    error::A2aError,
    model::{ContextId, Part, TaskState},
};

enum MeshNodeSource {
    Node(Arc<MeshNode>),
    MeshOne(Arc<MeshOne>),
}

impl MeshNodeSource {
    fn as_node(&self) -> &MeshNode {
        match self {
            Self::Node(node) => node.as_ref(),
            Self::MeshOne(mesh) => mesh.node(),
        }
    }
}

/// Live `oms-mesh` backend invoking explicitly allowlisted mesh services through a least-privilege
/// guest [`MemberHandle`] holding ONLY `MeshCap::INVOKE_TOOL | MeshCap::DISCOVER` (never admin,
/// policy, node-enrollment, expose-service, or relay capabilities).
pub struct LiveMeshBridgeBackend {
    source: MeshNodeSource,
    guest_member: MemberHandle,
}

impl fmt::Debug for LiveMeshBridgeBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveMeshBridgeBackend")
            .field("node", &self.source.as_node().node())
            .field("guest_member", &self.guest_member.id())
            .finish()
    }
}

impl LiveMeshBridgeBackend {
    /// Register an isolated least-privilege guest member on `node.bus()` and bind this backend.
    pub fn attach(node: Arc<MeshNode>, guest_name: &str) -> Result<Self, A2aError> {
        let guest_member = register_least_privilege_guest(&node, guest_name)?;
        Ok(Self {
            source: MeshNodeSource::Node(node),
            guest_member,
        })
    }

    /// Register an isolated least-privilege guest member on an in-process [`MeshOne`] instance.
    pub fn attach_mesh_one(mesh: Arc<MeshOne>, guest_name: &str) -> Result<Self, A2aError> {
        let guest_member = register_least_privilege_guest(mesh.node(), guest_name)?;
        Ok(Self {
            source: MeshNodeSource::MeshOne(mesh),
            guest_member,
        })
    }
}

fn register_least_privilege_guest(
    node: &MeshNode,
    guest_name: &str,
) -> Result<MemberHandle, A2aError> {
    let name = guest_name.parse().map_err(|err| {
        A2aError::invalid_field(
            "guestName",
            format!("invalid mesh guest member name: {err}"),
        )
    })?;
    let label: Label = "a2a-external-guest"
        .parse()
        .map_err(|err| A2aError::Internal {
            message: format!("failed constructing mesh guest label: {err}"),
        })?;
    let mut spec = MemberSpec::worker(name, label);
    // Least privilege: strictly invoke/discover only; NEVER admin, policy, relay, or expose.
    spec.capabilities = MeshCap::INVOKE_TOOL | MeshCap::DISCOVER;

    node.bus().register(spec).map_err(|err| A2aError::Internal {
        message: format!("failed registering least-privilege mesh guest member: {err}"),
    })
}

#[async_trait]
impl MeshBridgeBackend for LiveMeshBridgeBackend {
    async fn invoke_skill(&self, dispatch: MeshSkillDispatch) -> Result<MeshSkillOutput, A2aError> {
        validate_published_target(&dispatch.target_service)?;
        let service: ServiceName = dispatch.target_service.parse().map_err(|err| {
            A2aError::invalid_field(
                "targetService",
                format!("invalid oms-mesh service name: {err}"),
            )
        })?;
        let operation: Label = dispatch.operation.parse().map_err(|err| {
            A2aError::invalid_field(
                "operation",
                format!("invalid oms-mesh operation label: {err}"),
            )
        })?;

        let payload = serde_json::json!({
            "guestSessionId": dispatch.guest_session_id,
            "tenant": dispatch.tenant.as_ref().map(crate::model::TenantId::as_str),
            "callerPrincipal": dispatch.caller_principal,
            "skillId": dispatch.skill_id,
            "prompt": dispatch.prompt_text,
            "structuredInputs": dispatch.structured_inputs,
        });

        let response = self
            .source
            .as_node()
            .call(self.guest_member.id(), None, &service, operation, payload)
            .await
            .map_err(|err| A2aError::Internal {
                message: format!("mesh skill invocation failed: {err}"),
            })?;

        match response {
            ServiceResponse::Result(val) => {
                let text = match &val {
                    serde_json::Value::String(text) => text.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                Ok(MeshSkillOutput {
                    final_state: TaskState::Completed,
                    status_updates: Vec::new(),
                    reply_text: Some(text),
                    artifacts: vec![BridgeArtifact {
                        name: Some(dispatch.skill_id),
                        description: None,
                        parts: vec![Part::data(val).with_media_type("application/json")],
                    }],
                })
            }
            ServiceResponse::Failed(message) => Err(A2aError::PermissionDenied {
                message: format!("mesh service failed request: {message}"),
                required_scope: None,
            }),
        }
    }
}

/// `oms-mesh` [`ServiceHandler`] adapter allowing internal mesh members to invoke registered
/// external A2A peers via [`ExternalA2aPeerRegistry`].
///
/// Supported operations:
/// - `"list_peers"`: returns JSON array of registered external peer IDs
/// - `"discover"`: payload `{"peerId": "..."}` -> returns normalized `AgentCard`
/// - `"send"`: payload `{"peerId": "...", "prompt": "...", "skillId"?: "...", "contextId"?: "..."}`
pub struct ExternalPeerMeshService {
    registry: Arc<ExternalA2aPeerRegistry>,
}

impl fmt::Debug for ExternalPeerMeshService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalPeerMeshService")
            .field("registry", &self.registry)
            .finish()
    }
}

impl ExternalPeerMeshService {
    /// Wrap an [`ExternalA2aPeerRegistry`] as a mesh [`ServiceHandler`].
    pub const fn new(registry: Arc<ExternalA2aPeerRegistry>) -> Self {
        Self { registry }
    }
}

#[async_trait]
impl ServiceHandler for ExternalPeerMeshService {
    async fn call(&self, call: ServiceCall) -> ServiceResponse {
        match call.operation.as_str() {
            "list_peers" => ServiceResponse::Result(serde_json::json!({
                "peers": self.registry.list_peers(),
            })),
            "discover" => {
                let Some(peer_id) = call
                    .payload
                    .get("peerId")
                    .and_then(serde_json::Value::as_str)
                else {
                    return refused_mesh("missing string `peerId`");
                };
                match self.registry.discover_peer(peer_id).await {
                    Ok(card) => match serde_json::to_value(&card) {
                        Ok(val) => ServiceResponse::Result(val),
                        Err(err) => refused_mesh(&format!("failed serializing AgentCard: {err}")),
                    },
                    Err(err) => refused_mesh(&err.public_message()),
                }
            }
            "send" => {
                let Some(peer_id) = call
                    .payload
                    .get("peerId")
                    .and_then(serde_json::Value::as_str)
                else {
                    return refused_mesh("missing string `peerId`");
                };
                let Some(prompt) = call
                    .payload
                    .get("prompt")
                    .and_then(serde_json::Value::as_str)
                else {
                    return refused_mesh("missing string `prompt`");
                };
                let skill_id = call
                    .payload
                    .get("skillId")
                    .and_then(serde_json::Value::as_str);
                let context_id = match call
                    .payload
                    .get("contextId")
                    .and_then(serde_json::Value::as_str)
                {
                    Some(raw) if !raw.is_empty() => match ContextId::new(raw) {
                        Ok(cid) => Some(cid),
                        Err(err) => return refused_mesh(&err.to_string()),
                    },
                    _ => None,
                };
                match self
                    .registry
                    .invoke_peer_text(peer_id, prompt, skill_id, context_id)
                    .await
                {
                    Ok(resp) => match serde_json::to_value(&resp) {
                        Ok(val) => ServiceResponse::Result(val),
                        Err(err) => refused_mesh(&format!("failed serializing response: {err}")),
                    },
                    Err(err) => refused_mesh(&err.public_message()),
                }
            }
            other => refused_mesh(&format!("unsupported federation operation `{other}`")),
        }
    }
}

fn refused_mesh(message: &str) -> ServiceResponse {
    ServiceResponse::Failed(message.to_owned())
}
