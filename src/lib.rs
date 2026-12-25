//! Full-specification **`Agent2Agent` (A2A) Protocol v1.0.1 + v0.3.0** interoperability crate for
//! connecting OMS agents and meshes with external agent networks.
//!
//! # Architecture
//!
//! - [`model`]: Canonical A2A v1.0.1 domain model with exact `ProtoJSON` camelCase serialization,
//!   `SCREAMING_SNAKE_CASE` enums, strict `oneof` validation, typed bounded IDs, ISO 8601 UTC
//!   timestamps, and redacted `Debug` + zeroize-on-drop secrets.
//! - [`compat`]: Bidirectional A2A v0.3.0 <-> v1.0.1 compatibility layer for Agent Cards, `Part`
//!   discriminators, enums, streaming events, push configs, JSON-RPC methods, and `A2A-Version`
//!   negotiation.
//! - [`proto`]: Canonical `lf.a2a.v1` and `google.protobuf` / `google.rpc` `prost::Message` wire
//!   codec requiring zero external `protoc` binary.
//! - [`error`]: Unified A2A error model with canonical mappings to JSON-RPC 2.0, HTTP+JSON
//!   `google.rpc.Status`, and gRPC status codes + binary `grpc-status-details-bin`.
//! - [`signing`]: Spec-compliant RFC 8785 JCS canonicalization, A2A Section 8.4.1 Agent Card field
//!   presence filtering, RFC 7517 JWKS key management, and RFC 7515 JWS Agent Card signing &
//!   verification (`EdDSA`, `ES256`, `RS256`).
//! - [`runtime`]: Stateful multi-tenant task runtime with fail-closed `CallerIdentity` scoping,
//!   `A2aExecutor` async trait, bounded storage, `messageId` idempotency, cursor-paginated
//!   `ListTasks`, streaming broadcast fan-out, and cancellation propagation.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod compat;
pub mod error;
#[cfg(feature = "mesh-bridge")]
pub mod mesh_bridge;
pub mod model;
pub mod proto;
pub mod runtime;
pub mod signing;

/// Canonical A2A HTTP media type (`application/a2a+json`, Section 14.1.1).
pub const MEDIA_TYPE_A2A_JSON: &str = "application/a2a+json";

/// Well-known discovery URI suffix for public Agent Cards (`/.well-known/agent-card.json`,
/// Section 14.3).
pub const WELL_KNOWN_AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// HTTP / gRPC service parameter header name for protocol version negotiation (`A2A-Version`,
/// Section 14.2.1).
pub const HEADER_A2A_VERSION: &str = "A2A-Version";

/// HTTP / gRPC service parameter header name for requested extension URIs (`A2A-Extensions`,
/// Section 14.2.2).
pub const HEADER_A2A_EXTENSIONS: &str = "A2A-Extensions";
