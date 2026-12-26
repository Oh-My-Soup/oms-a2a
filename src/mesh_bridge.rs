//! Optional `oms-mesh` identity and caller-scoping bridge enabled by the `mesh-bridge` feature.

use oms_mesh::identity::NodeId;

use crate::{error::A2aError, model::TenantId, runtime::CallerIdentity};

/// Construct a validated A2A [`CallerIdentity`] bound to a verified `oms-mesh` [`NodeId`].
///
/// The mesh node's canonical hex identifier becomes the caller principal under the `"oms-mesh"`
/// authentication scheme, ensuring strict multi-tenant task isolation between mesh peers.
pub fn caller_identity_from_mesh_node(
    node_id: &NodeId,
    tenant: Option<TenantId>,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> Result<CallerIdentity, A2aError> {
    CallerIdentity::new(node_id.to_string(), tenant, scopes, "oms-mesh")
}
