//! Canonical A2A v1.0.1 domain data model with exact `ProtoJSON` serialization, typed validated
//! identifiers, and redacted credential storage.

pub mod card;
pub mod core;
pub mod ids;
pub mod requests;
pub mod security;
pub(crate) mod serde_helpers;

pub use core::{
    Artifact, MAX_RAW_PART_BYTES, Message, Part, PartContent, Role, Task, TaskArtifactUpdateEvent,
    TaskState, TaskStatus, TaskStatusUpdateEvent,
};

pub use card::{
    AgentCapabilities, AgentCard, AgentCardSignature, AgentExtension, AgentInterface,
    AgentProvider, AgentSkill, PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON,
    PROTOCOL_BINDING_JSONRPC,
};
pub use ids::{
    ArtifactId, ContextId, ExtensionUri, MAX_EXTENSION_URI_BYTES, MAX_IDENTIFIER_BYTES,
    MAX_TIMESTAMP_NANOS, MAX_TIMESTAMP_SECONDS, MIN_TIMESTAMP_SECONDS, MessageId, MetadataMap,
    PushConfigId, SecretString, TaskId, TenantId, Timestamp, ValidationError,
    redact_secrets_in_text,
};
pub use requests::{
    CancelTaskRequest, DeleteTaskPushNotificationConfigRequest, GetExtendedAgentCardRequest,
    GetTaskPushNotificationConfigRequest, GetTaskRequest, ListTaskPushNotificationConfigsRequest,
    ListTaskPushNotificationConfigsResponse, ListTasksRequest, ListTasksResponse,
    SendMessageConfiguration, SendMessageRequest, SendMessageResponse, StreamResponse,
    SubscribeToTaskRequest, TaskPushNotificationConfig,
};
pub use security::{
    ApiKeySecurityScheme, AuthenticationInfo, AuthorizationCodeOAuthFlow,
    ClientCredentialsOAuthFlow, DeviceCodeOAuthFlow, HttpAuthSecurityScheme, ImplicitOAuthFlow,
    MutualTlsSecurityScheme, OAuth2SecurityScheme, OAuthFlows, OpenIdConnectSecurityScheme,
    PasswordOAuthFlow, SecurityRequirement, SecurityScheme, StringList,
};
