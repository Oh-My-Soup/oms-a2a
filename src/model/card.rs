//! Agent Discovery data objects (`AgentCard`, `AgentInterface`, `AgentProvider`,
//! `AgentCapabilities`, `AgentExtension`, `AgentSkill`, and `AgentCardSignature`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{
    ids::{ExtensionUri, MetadataMap, TenantId},
    security::{SecurityRequirement, SecurityScheme},
    serde_helpers::{deserialize_null_default, deserialize_opt_id},
};

/// Well-known protocol binding identifier for JSON-RPC 2.0 over HTTP(S).
pub const PROTOCOL_BINDING_JSONRPC: &str = "JSONRPC";

/// Well-known protocol binding identifier for gRPC over HTTP/2.
pub const PROTOCOL_BINDING_GRPC: &str = "GRPC";

/// Well-known protocol binding identifier for HTTP+JSON/REST.
pub const PROTOCOL_BINDING_HTTP_JSON: &str = "HTTP+JSON";

/// Combination of target URL, transport binding, optional tenant, and protocol version
/// (`lf.a2a.v1.AgentInterface`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentInterface {
    /// Absolute URL where this interface is exposed.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub url: String,
    /// Protocol binding identifier (e.g. `"JSONRPC"`, `"GRPC"`, `"HTTP+JSON"`, or a custom URI).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub protocol_binding: String,
    /// Optional opaque tenant routing value that clients must echo on requests to this interface.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// `Major.Minor` A2A protocol version exposed by this interface (e.g. `"1.0"`, `"0.3"`).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub protocol_version: String,
}

/// Service provider metadata for an agent (`lf.a2a.v1.AgentProvider`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentProvider {
    /// URL of the provider's website or documentation.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub url: String,
    /// Organization name of the provider.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub organization: String,
}

/// Protocol extension supported or required by an agent (`lf.a2a.v1.AgentExtension`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentExtension {
    /// Unique URI identifying this extension.
    pub uri: ExtensionUri,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// If `true`, clients must declare support for this extension to interact with the agent.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub required: bool,
    /// Optional extension-specific configuration parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<MetadataMap>,
}

/// Optional capabilities declared by an agent (`lf.a2a.v1.AgentCapabilities`).
///
/// Boolean fields use `Option<bool>` to preserve proto3 `optional` explicit-presence semantics
/// required by Section 8.4.1 Agent Card canonicalization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCapabilities {
    /// Whether the agent supports streaming responses (`SendStreamingMessage`, `SubscribeToTask`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming: Option<bool>,
    /// Whether the agent supports asynchronous push notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_notifications: Option<bool>,
    /// Protocol extensions declared by the agent.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extensions: Vec<AgentExtension>,
    /// Whether the agent supports authenticated extended Agent Card retrieval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_agent_card: Option<bool>,
}

/// Distinct capability or function performed by an agent (`lf.a2a.v1.AgentSkill`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSkill {
    /// Unique identifier for the skill.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub id: String,
    /// Human-readable skill name.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    /// Detailed description of the skill.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub description: String,
    /// Keywords describing the skill.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    /// Example prompts or usage scenarios.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub examples: Vec<String>,
    /// Input MIME types overriding agent defaults.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub input_modes: Vec<String>,
    /// Output MIME types overriding agent defaults.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub output_modes: Vec<String>,
    /// Skill-specific security requirements.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub security_requirements: Vec<SecurityRequirement>,
}

/// RFC 7515 JSON Web Signature computed over an [`AgentCard`] (`lf.a2a.v1.AgentCardSignature`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCardSignature {
    /// Base64url-encoded JWS Protected Header JSON object.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub protected: String,
    /// Base64url-encoded signature value.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub signature: String,
    /// Optional unprotected JWS header object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<MetadataMap>,
}

/// Self-describing manifest published by an A2A Server (`lf.a2a.v1.AgentCard`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCard {
    /// Human-readable agent name (`REQUIRED`).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    /// Human-readable description of the agent (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub description: String,
    /// Preference-ordered list of supported interfaces (`REQUIRED`; first entry is preferred).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub supported_interfaces: Vec<AgentInterface>,
    /// Optional service provider metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<AgentProvider>,
    /// Provider-defined version string of the agent (`REQUIRED`).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub version: String,
    /// Optional URL providing additional documentation (`optional string`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation_url: Option<String>,
    /// Capability set declared by the agent (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub capabilities: AgentCapabilities,
    /// Named security schemes supported for authenticating with this agent.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub security_schemes: BTreeMap<String, SecurityScheme>,
    /// Security requirements applicable to all interactions.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub security_requirements: Vec<SecurityRequirement>,
    /// Default supported input MIME types (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_input_modes: Vec<String>,
    /// Default supported output MIME types (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_output_modes: Vec<String>,
    /// Skills advertised by the agent (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub skills: Vec<AgentSkill>,
    /// Detached JWS signatures covering the canonicalized card without `signatures`.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub signatures: Vec<AgentCardSignature>,
    /// Optional URL to an icon representing the agent (`optional string`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}
