//! External-Network <-> OMS Mesh gateway bridge and outbound external A2A peer federation
//! registry.
//!
//! - [`gateway`]: Transport-agnostic [`A2aMeshBridge`] (`A2aExecutor`) with fail-closed skill
//!   allowlisting, internal admin target blocking, guest session isolation, and secret redaction.
//! - [`federation`]: [`ExternalA2aPeerRegistry`] allowing OMS mesh members to discover and invoke
//!   remote external A2A peers under [`crate::net_policy::NetPolicy`] SSRF enforcement.
//! - [`mesh_backend`] *(feature `mesh-bridge`)*: Live `oms-mesh` [`LiveMeshBridgeBackend`] and
//!   [`ExternalPeerMeshService`] wiring directly into `oms_mesh::node::MeshNode`.

pub mod federation;
pub mod gateway;
#[cfg(feature = "mesh-bridge")]
pub mod mesh_backend;

pub use federation::{ExternalA2aPeerRegistry, ExternalPeerRegistration, MAX_EXTERNAL_A2A_PEERS};
pub use gateway::{
    A2aMeshBridge, BridgeArtifact, BridgeAttachment, BridgeAttachmentContent, BridgePolicy,
    DEFAULT_BRIDGE_MAX_PAYLOAD_BYTES, MAX_TRACKED_GUEST_SESSIONS, MeshBridgeBackend,
    MeshSkillDispatch, MeshSkillOutput, PublishedSkillRule, validate_published_target,
};
#[cfg(feature = "mesh-bridge")]
pub use mesh_backend::{ExternalPeerMeshService, LiveMeshBridgeBackend};
