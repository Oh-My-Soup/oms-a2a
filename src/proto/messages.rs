//! Canonical `prost::Message` wire definitions matching every message, enum, oneof, and field
//! number in `lf.a2a.v1` (`a2a_v1.0.1.proto`), requiring zero `protoc` binary.

use std::{collections::BTreeMap, fmt};

use zeroize::ZeroizeOnDrop;

use crate::{
    model::ids::redact_url_for_debug,
    proto::well_known::{ProtoStruct, ProtoTimestamp, ProtoValue},
};

/// Wire enum matching `lf.a2a.v1.TaskState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoTaskState {
    /// `TASK_STATE_UNSPECIFIED = 0`
    Unspecified = 0,
    /// `TASK_STATE_SUBMITTED = 1`
    Submitted = 1,
    /// `TASK_STATE_WORKING = 2`
    Working = 2,
    /// `TASK_STATE_COMPLETED = 3`
    Completed = 3,
    /// `TASK_STATE_FAILED = 4`
    Failed = 4,
    /// `TASK_STATE_CANCELED = 5`
    Canceled = 5,
    /// `TASK_STATE_INPUT_REQUIRED = 6`
    InputRequired = 6,
    /// `TASK_STATE_REJECTED = 7`
    Rejected = 7,
    /// `TASK_STATE_AUTH_REQUIRED = 8`
    AuthRequired = 8,
}

/// Wire enum matching `lf.a2a.v1.Role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoRole {
    /// `ROLE_UNSPECIFIED = 0`
    Unspecified = 0,
    /// `ROLE_USER = 1`
    User = 1,
    /// `ROLE_AGENT = 2`
    Agent = 2,
}

/// Wire message matching `lf.a2a.v1.SendMessageConfiguration`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoSendMessageConfiguration {
    /// Field 1: `repeated string accepted_output_modes`
    #[prost(string, repeated, tag = "1")]
    pub accepted_output_modes: Vec<String>,
    /// Field 2: `TaskPushNotificationConfig task_push_notification_config`
    #[prost(message, optional, tag = "2")]
    pub task_push_notification_config: Option<ProtoTaskPushNotificationConfig>,
    /// Field 3: `optional int32 history_length`
    #[prost(int32, optional, tag = "3")]
    pub history_length: Option<i32>,
    /// Field 4: `bool return_immediately`
    #[prost(bool, tag = "4")]
    pub return_immediately: bool,
}

/// Wire message matching `lf.a2a.v1.Task`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTask {
    /// Field 1: `string id`
    #[prost(string, tag = "1")]
    pub id: String,
    /// Field 2: `string context_id`
    #[prost(string, tag = "2")]
    pub context_id: String,
    /// Field 3: `TaskStatus status`
    #[prost(message, optional, tag = "3")]
    pub status: Option<ProtoTaskStatus>,
    /// Field 4: `repeated Artifact artifacts`
    #[prost(message, repeated, tag = "4")]
    pub artifacts: Vec<ProtoArtifact>,
    /// Field 5: `repeated Message history`
    #[prost(message, repeated, tag = "5")]
    pub history: Vec<ProtoMessage>,
    /// Field 6: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "6")]
    pub metadata: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.TaskStatus`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTaskStatus {
    /// Field 1: `TaskState state`
    #[prost(enumeration = "ProtoTaskState", tag = "1")]
    pub state: i32,
    /// Field 2: `Message message`
    #[prost(message, optional, tag = "2")]
    pub message: Option<ProtoMessage>,
    /// Field 3: `google.protobuf.Timestamp timestamp`
    #[prost(message, optional, tag = "3")]
    pub timestamp: Option<ProtoTimestamp>,
}

/// Wire oneof matching `lf.a2a.v1.Part.content`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoPartContent {
    /// Field 1: `string text`
    #[prost(string, tag = "1")]
    Text(String),
    /// Field 2: `bytes raw`
    #[prost(bytes, tag = "2")]
    Raw(Vec<u8>),
    /// Field 3: `string url`
    #[prost(string, tag = "3")]
    Url(String),
    /// Field 4: `google.protobuf.Value data`
    #[prost(message, tag = "4")]
    Data(ProtoValue),
}

/// Wire message matching `lf.a2a.v1.Part`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPart {
    /// Fields 1..=4: `oneof content`
    #[prost(oneof = "ProtoPartContent", tags = "1, 2, 3, 4")]
    pub content: Option<ProtoPartContent>,
    /// Field 5: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "5")]
    pub metadata: Option<ProtoStruct>,
    /// Field 6: `string filename`
    #[prost(string, tag = "6")]
    pub filename: String,
    /// Field 7: `string media_type`
    #[prost(string, tag = "7")]
    pub media_type: String,
}

/// Wire message matching `lf.a2a.v1.Message`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoMessage {
    /// Field 1: `string message_id`
    #[prost(string, tag = "1")]
    pub message_id: String,
    /// Field 2: `string context_id`
    #[prost(string, tag = "2")]
    pub context_id: String,
    /// Field 3: `string task_id`
    #[prost(string, tag = "3")]
    pub task_id: String,
    /// Field 4: `Role role`
    #[prost(enumeration = "ProtoRole", tag = "4")]
    pub role: i32,
    /// Field 5: `repeated Part parts`
    #[prost(message, repeated, tag = "5")]
    pub parts: Vec<ProtoPart>,
    /// Field 6: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "6")]
    pub metadata: Option<ProtoStruct>,
    /// Field 7: `repeated string extensions`
    #[prost(string, repeated, tag = "7")]
    pub extensions: Vec<String>,
    /// Field 8: `repeated string reference_task_ids`
    #[prost(string, repeated, tag = "8")]
    pub reference_task_ids: Vec<String>,
}

/// Wire message matching `lf.a2a.v1.Artifact`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoArtifact {
    /// Field 1: `string artifact_id`
    #[prost(string, tag = "1")]
    pub artifact_id: String,
    /// Field 2: `string name`
    #[prost(string, tag = "2")]
    pub name: String,
    /// Field 3: `string description`
    #[prost(string, tag = "3")]
    pub description: String,
    /// Field 4: `repeated Part parts`
    #[prost(message, repeated, tag = "4")]
    pub parts: Vec<ProtoPart>,
    /// Field 5: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "5")]
    pub metadata: Option<ProtoStruct>,
    /// Field 6: `repeated string extensions`
    #[prost(string, repeated, tag = "6")]
    pub extensions: Vec<String>,
}

/// Wire message matching `lf.a2a.v1.TaskStatusUpdateEvent`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTaskStatusUpdateEvent {
    /// Field 1: `string task_id`
    #[prost(string, tag = "1")]
    pub task_id: String,
    /// Field 2: `string context_id`
    #[prost(string, tag = "2")]
    pub context_id: String,
    /// Field 3: `TaskStatus status`
    #[prost(message, optional, tag = "3")]
    pub status: Option<ProtoTaskStatus>,
    /// Field 4: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "4")]
    pub metadata: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.TaskArtifactUpdateEvent`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTaskArtifactUpdateEvent {
    /// Field 1: `string task_id`
    #[prost(string, tag = "1")]
    pub task_id: String,
    /// Field 2: `string context_id`
    #[prost(string, tag = "2")]
    pub context_id: String,
    /// Field 3: `Artifact artifact`
    #[prost(message, optional, tag = "3")]
    pub artifact: Option<ProtoArtifact>,
    /// Field 4: `bool append`
    #[prost(bool, tag = "4")]
    pub append: bool,
    /// Field 5: `bool last_chunk`
    #[prost(bool, tag = "5")]
    pub last_chunk: bool,
    /// Field 6: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "6")]
    pub metadata: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.AuthenticationInfo` with redacted `Debug` and zeroize-on-drop.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop, prost::Message)]
#[prost(skip_debug)]
pub struct ProtoAuthenticationInfo {
    /// Field 1: `string scheme`
    #[prost(string, tag = "1")]
    #[zeroize(skip)]
    pub scheme: String,
    /// Field 2: `string credentials`
    #[prost(string, tag = "2")]
    pub credentials: String,
}

impl fmt::Debug for ProtoAuthenticationInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtoAuthenticationInfo")
            .field("scheme", &self.scheme)
            .field(
                "credentials",
                &if self.credentials.is_empty() {
                    ""
                } else {
                    "<REDACTED>"
                },
            )
            .finish()
    }
}

/// Wire message matching `lf.a2a.v1.AgentInterface`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAgentInterface {
    /// Field 1: `string url`
    #[prost(string, tag = "1")]
    pub url: String,
    /// Field 2: `string protocol_binding`
    #[prost(string, tag = "2")]
    pub protocol_binding: String,
    /// Field 3: `string tenant`
    #[prost(string, tag = "3")]
    pub tenant: String,
    /// Field 4: `string protocol_version`
    #[prost(string, tag = "4")]
    pub protocol_version: String,
}

/// Wire message matching `lf.a2a.v1.AgentCard`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAgentCard {
    /// Field 1: `string name`
    #[prost(string, tag = "1")]
    pub name: String,
    /// Field 2: `string description`
    #[prost(string, tag = "2")]
    pub description: String,
    /// Field 3: `repeated AgentInterface supported_interfaces`
    #[prost(message, repeated, tag = "3")]
    pub supported_interfaces: Vec<ProtoAgentInterface>,
    /// Field 4: `AgentProvider provider`
    #[prost(message, optional, tag = "4")]
    pub provider: Option<ProtoAgentProvider>,
    /// Field 5: `string version`
    #[prost(string, tag = "5")]
    pub version: String,
    /// Field 6: `optional string documentation_url`
    #[prost(string, optional, tag = "6")]
    pub documentation_url: Option<String>,
    /// Field 7: `AgentCapabilities capabilities`
    #[prost(message, optional, tag = "7")]
    pub capabilities: Option<ProtoAgentCapabilities>,
    /// Field 8: `map<string, SecurityScheme> security_schemes`
    #[prost(btree_map = "string, message", tag = "8")]
    pub security_schemes: BTreeMap<String, ProtoSecurityScheme>,
    /// Field 9: `repeated SecurityRequirement security_requirements`
    #[prost(message, repeated, tag = "9")]
    pub security_requirements: Vec<ProtoSecurityRequirement>,
    /// Field 10: `repeated string default_input_modes`
    #[prost(string, repeated, tag = "10")]
    pub default_input_modes: Vec<String>,
    /// Field 11: `repeated string default_output_modes`
    #[prost(string, repeated, tag = "11")]
    pub default_output_modes: Vec<String>,
    /// Field 12: `repeated AgentSkill skills`
    #[prost(message, repeated, tag = "12")]
    pub skills: Vec<ProtoAgentSkill>,
    /// Field 13: `repeated AgentCardSignature signatures`
    #[prost(message, repeated, tag = "13")]
    pub signatures: Vec<ProtoAgentCardSignature>,
    /// Field 14: `optional string icon_url`
    #[prost(string, optional, tag = "14")]
    pub icon_url: Option<String>,
}

/// Wire message matching `lf.a2a.v1.AgentProvider`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAgentProvider {
    /// Field 1: `string url`
    #[prost(string, tag = "1")]
    pub url: String,
    /// Field 2: `string organization`
    #[prost(string, tag = "2")]
    pub organization: String,
}

/// Wire message matching `lf.a2a.v1.AgentCapabilities`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAgentCapabilities {
    /// Field 1: `optional bool streaming`
    #[prost(bool, optional, tag = "1")]
    pub streaming: Option<bool>,
    /// Field 2: `optional bool push_notifications`
    #[prost(bool, optional, tag = "2")]
    pub push_notifications: Option<bool>,
    /// Field 3: `repeated AgentExtension extensions`
    #[prost(message, repeated, tag = "3")]
    pub extensions: Vec<ProtoAgentExtension>,
    /// Field 4: `optional bool extended_agent_card`
    #[prost(bool, optional, tag = "4")]
    pub extended_agent_card: Option<bool>,
}

/// Wire message matching `lf.a2a.v1.AgentExtension`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAgentExtension {
    /// Field 1: `string uri`
    #[prost(string, tag = "1")]
    pub uri: String,
    /// Field 2: `string description`
    #[prost(string, tag = "2")]
    pub description: String,
    /// Field 3: `bool required`
    #[prost(bool, tag = "3")]
    pub required: bool,
    /// Field 4: `google.protobuf.Struct params`
    #[prost(message, optional, tag = "4")]
    pub params: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.AgentSkill`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAgentSkill {
    /// Field 1: `string id`
    #[prost(string, tag = "1")]
    pub id: String,
    /// Field 2: `string name`
    #[prost(string, tag = "2")]
    pub name: String,
    /// Field 3: `string description`
    #[prost(string, tag = "3")]
    pub description: String,
    /// Field 4: `repeated string tags`
    #[prost(string, repeated, tag = "4")]
    pub tags: Vec<String>,
    /// Field 5: `repeated string examples`
    #[prost(string, repeated, tag = "5")]
    pub examples: Vec<String>,
    /// Field 6: `repeated string input_modes`
    #[prost(string, repeated, tag = "6")]
    pub input_modes: Vec<String>,
    /// Field 7: `repeated string output_modes`
    #[prost(string, repeated, tag = "7")]
    pub output_modes: Vec<String>,
    /// Field 8: `repeated SecurityRequirement security_requirements`
    #[prost(message, repeated, tag = "8")]
    pub security_requirements: Vec<ProtoSecurityRequirement>,
}

/// Wire message matching `lf.a2a.v1.AgentCardSignature`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAgentCardSignature {
    /// Field 1: `string protected`
    #[prost(string, tag = "1")]
    pub protected: String,
    /// Field 2: `string signature`
    #[prost(string, tag = "2")]
    pub signature: String,
    /// Field 3: `google.protobuf.Struct header`
    #[prost(message, optional, tag = "3")]
    pub header: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.TaskPushNotificationConfig` with redacted `Debug` and
/// zeroize-on-drop.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop, prost::Message)]
#[prost(skip_debug)]
pub struct ProtoTaskPushNotificationConfig {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    #[zeroize(skip)]
    pub tenant: String,
    /// Field 2: `string id`
    #[prost(string, tag = "2")]
    #[zeroize(skip)]
    pub id: String,
    /// Field 3: `string task_id`
    #[prost(string, tag = "3")]
    #[zeroize(skip)]
    pub task_id: String,
    /// Field 4: `string url`
    #[prost(string, tag = "4")]
    #[zeroize(skip)]
    pub url: String,
    /// Field 5: `string token`
    #[prost(string, tag = "5")]
    pub token: String,
    /// Field 6: `AuthenticationInfo authentication`
    #[prost(message, optional, tag = "6")]
    pub authentication: Option<ProtoAuthenticationInfo>,
}

impl fmt::Debug for ProtoTaskPushNotificationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtoTaskPushNotificationConfig")
            .field("tenant", &self.tenant)
            .field("id", &self.id)
            .field("task_id", &self.task_id)
            .field("url", &redact_url_for_debug(&self.url))
            .field(
                "token",
                &if self.token.is_empty() {
                    ""
                } else {
                    "<REDACTED>"
                },
            )
            .field("authentication", &self.authentication)
            .finish()
    }
}

/// Wire message matching `lf.a2a.v1.StringList`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoStringList {
    /// Field 1: `repeated string list`
    #[prost(string, repeated, tag = "1")]
    pub list: Vec<String>,
}

/// Wire message matching `lf.a2a.v1.SecurityRequirement`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoSecurityRequirement {
    /// Field 1: `map<string, StringList> schemes`
    #[prost(btree_map = "string, message", tag = "1")]
    pub schemes: BTreeMap<String, ProtoStringList>,
}

/// Wire oneof matching `lf.a2a.v1.SecurityScheme.scheme`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum ProtoSecuritySchemeKind {
    /// Field 1: `APIKeySecurityScheme api_key_security_scheme`
    #[prost(message, tag = "1")]
    ApiKey(ProtoApiKeySecurityScheme),
    /// Field 2: `HTTPAuthSecurityScheme http_auth_security_scheme`
    #[prost(message, tag = "2")]
    HttpAuth(ProtoHttpAuthSecurityScheme),
    /// Field 3: `OAuth2SecurityScheme oauth2_security_scheme`
    #[prost(message, tag = "3")]
    OAuth2(ProtoOAuth2SecurityScheme),
    /// Field 4: `OpenIdConnectSecurityScheme open_id_connect_security_scheme`
    #[prost(message, tag = "4")]
    OpenIdConnect(ProtoOpenIdConnectSecurityScheme),
    /// Field 5: `MutualTlsSecurityScheme mtls_security_scheme`
    #[prost(message, tag = "5")]
    MutualTls(ProtoMutualTlsSecurityScheme),
}

/// Wire message matching `lf.a2a.v1.SecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoSecurityScheme {
    /// Fields 1..=5: `oneof scheme`
    #[prost(oneof = "ProtoSecuritySchemeKind", tags = "1, 2, 3, 4, 5")]
    pub scheme: Option<ProtoSecuritySchemeKind>,
}

/// Wire message matching `lf.a2a.v1.APIKeySecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoApiKeySecurityScheme {
    /// Field 1: `string description`
    #[prost(string, tag = "1")]
    pub description: String,
    /// Field 2: `string location`
    #[prost(string, tag = "2")]
    pub location: String,
    /// Field 3: `string name`
    #[prost(string, tag = "3")]
    pub name: String,
}

/// Wire message matching `lf.a2a.v1.HTTPAuthSecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoHttpAuthSecurityScheme {
    /// Field 1: `string description`
    #[prost(string, tag = "1")]
    pub description: String,
    /// Field 2: `string scheme`
    #[prost(string, tag = "2")]
    pub scheme: String,
    /// Field 3: `string bearer_format`
    #[prost(string, tag = "3")]
    pub bearer_format: String,
}

/// Wire message matching `lf.a2a.v1.OAuth2SecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoOAuth2SecurityScheme {
    /// Field 1: `string description`
    #[prost(string, tag = "1")]
    pub description: String,
    /// Field 2: `OAuthFlows flows`
    #[prost(message, optional, tag = "2")]
    pub flows: Option<ProtoOAuthFlows>,
    /// Field 3: `string oauth2_metadata_url`
    #[prost(string, tag = "3")]
    pub oauth2_metadata_url: String,
}

/// Wire message matching `lf.a2a.v1.OpenIdConnectSecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoOpenIdConnectSecurityScheme {
    /// Field 1: `string description`
    #[prost(string, tag = "1")]
    pub description: String,
    /// Field 2: `string open_id_connect_url`
    #[prost(string, tag = "2")]
    pub open_id_connect_url: String,
}

/// Wire message matching `lf.a2a.v1.MutualTlsSecurityScheme`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoMutualTlsSecurityScheme {
    /// Field 1: `string description`
    #[prost(string, tag = "1")]
    pub description: String,
}

/// Wire oneof matching `lf.a2a.v1.OAuthFlows.flow`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum ProtoOAuthFlowKind {
    /// Field 1: `AuthorizationCodeOAuthFlow authorization_code`
    #[prost(message, tag = "1")]
    AuthorizationCode(ProtoAuthorizationCodeOAuthFlow),
    /// Field 2: `ClientCredentialsOAuthFlow client_credentials`
    #[prost(message, tag = "2")]
    ClientCredentials(ProtoClientCredentialsOAuthFlow),
    /// Field 3: `ImplicitOAuthFlow implicit`
    #[prost(message, tag = "3")]
    Implicit(ProtoImplicitOAuthFlow),
    /// Field 4: `PasswordOAuthFlow password`
    #[prost(message, tag = "4")]
    Password(ProtoPasswordOAuthFlow),
    /// Field 5: `DeviceCodeOAuthFlow device_code`
    #[prost(message, tag = "5")]
    DeviceCode(ProtoDeviceCodeOAuthFlow),
}

/// Wire message matching `lf.a2a.v1.OAuthFlows`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoOAuthFlows {
    /// Fields 1..=5: `oneof flow`
    #[prost(oneof = "ProtoOAuthFlowKind", tags = "1, 2, 3, 4, 5")]
    pub flow: Option<ProtoOAuthFlowKind>,
}

/// Wire message matching `lf.a2a.v1.AuthorizationCodeOAuthFlow`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAuthorizationCodeOAuthFlow {
    /// Field 1: `string authorization_url`
    #[prost(string, tag = "1")]
    pub authorization_url: String,
    /// Field 2: `string token_url`
    #[prost(string, tag = "2")]
    pub token_url: String,
    /// Field 3: `string refresh_url`
    #[prost(string, tag = "3")]
    pub refresh_url: String,
    /// Field 4: `map<string, string> scopes`
    #[prost(btree_map = "string, string", tag = "4")]
    pub scopes: BTreeMap<String, String>,
    /// Field 5: `bool pkce_required`
    #[prost(bool, tag = "5")]
    pub pkce_required: bool,
}

/// Wire message matching `lf.a2a.v1.ClientCredentialsOAuthFlow`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoClientCredentialsOAuthFlow {
    /// Field 1: `string token_url`
    #[prost(string, tag = "1")]
    pub token_url: String,
    /// Field 2: `string refresh_url`
    #[prost(string, tag = "2")]
    pub refresh_url: String,
    /// Field 3: `map<string, string> scopes`
    #[prost(btree_map = "string, string", tag = "3")]
    pub scopes: BTreeMap<String, String>,
}

/// Wire message matching `lf.a2a.v1.ImplicitOAuthFlow`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoImplicitOAuthFlow {
    /// Field 1: `string authorization_url`
    #[prost(string, tag = "1")]
    pub authorization_url: String,
    /// Field 2: `string refresh_url`
    #[prost(string, tag = "2")]
    pub refresh_url: String,
    /// Field 3: `map<string, string> scopes`
    #[prost(btree_map = "string, string", tag = "3")]
    pub scopes: BTreeMap<String, String>,
}

/// Wire message matching `lf.a2a.v1.PasswordOAuthFlow`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoPasswordOAuthFlow {
    /// Field 1: `string token_url`
    #[prost(string, tag = "1")]
    pub token_url: String,
    /// Field 2: `string refresh_url`
    #[prost(string, tag = "2")]
    pub refresh_url: String,
    /// Field 3: `map<string, string> scopes`
    #[prost(btree_map = "string, string", tag = "3")]
    pub scopes: BTreeMap<String, String>,
}

/// Wire message matching `lf.a2a.v1.DeviceCodeOAuthFlow`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoDeviceCodeOAuthFlow {
    /// Field 1: `string device_authorization_url`
    #[prost(string, tag = "1")]
    pub device_authorization_url: String,
    /// Field 2: `string token_url`
    #[prost(string, tag = "2")]
    pub token_url: String,
    /// Field 3: `string refresh_url`
    #[prost(string, tag = "3")]
    pub refresh_url: String,
    /// Field 4: `map<string, string> scopes`
    #[prost(btree_map = "string, string", tag = "4")]
    pub scopes: BTreeMap<String, String>,
}

/// Wire message matching `lf.a2a.v1.SendMessageRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoSendMessageRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `Message message`
    #[prost(message, optional, tag = "2")]
    pub message: Option<ProtoMessage>,
    /// Field 3: `SendMessageConfiguration configuration`
    #[prost(message, optional, tag = "3")]
    pub configuration: Option<ProtoSendMessageConfiguration>,
    /// Field 4: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "4")]
    pub metadata: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.GetTaskRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetTaskRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string id`
    #[prost(string, tag = "2")]
    pub id: String,
    /// Field 3: `optional int32 history_length`
    #[prost(int32, optional, tag = "3")]
    pub history_length: Option<i32>,
}

/// Wire message matching `lf.a2a.v1.ListTasksRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListTasksRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string context_id`
    #[prost(string, tag = "2")]
    pub context_id: String,
    /// Field 3: `TaskState status`
    #[prost(enumeration = "ProtoTaskState", tag = "3")]
    pub status: i32,
    /// Field 4: `optional int32 page_size`
    #[prost(int32, optional, tag = "4")]
    pub page_size: Option<i32>,
    /// Field 5: `string page_token`
    #[prost(string, tag = "5")]
    pub page_token: String,
    /// Field 6: `optional int32 history_length`
    #[prost(int32, optional, tag = "6")]
    pub history_length: Option<i32>,
    /// Field 7: `google.protobuf.Timestamp status_timestamp_after`
    #[prost(message, optional, tag = "7")]
    pub status_timestamp_after: Option<ProtoTimestamp>,
    /// Field 8: `optional bool include_artifacts`
    #[prost(bool, optional, tag = "8")]
    pub include_artifacts: Option<bool>,
}

/// Wire message matching `lf.a2a.v1.ListTasksResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoListTasksResponse {
    /// Field 1: `repeated Task tasks`
    #[prost(message, repeated, tag = "1")]
    pub tasks: Vec<ProtoTask>,
    /// Field 2: `string next_page_token`
    #[prost(string, tag = "2")]
    pub next_page_token: String,
    /// Field 3: `int32 page_size`
    #[prost(int32, tag = "3")]
    pub page_size: i32,
    /// Field 4: `int32 total_size`
    #[prost(int32, tag = "4")]
    pub total_size: i32,
}

/// Wire message matching `lf.a2a.v1.CancelTaskRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoCancelTaskRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string id`
    #[prost(string, tag = "2")]
    pub id: String,
    /// Field 3: `google.protobuf.Struct metadata`
    #[prost(message, optional, tag = "3")]
    pub metadata: Option<ProtoStruct>,
}

/// Wire message matching `lf.a2a.v1.GetTaskPushNotificationConfigRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetTaskPushNotificationConfigRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string task_id`
    #[prost(string, tag = "2")]
    pub task_id: String,
    /// Field 3: `string id`
    #[prost(string, tag = "3")]
    pub id: String,
}

/// Wire message matching `lf.a2a.v1.DeleteTaskPushNotificationConfigRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoDeleteTaskPushNotificationConfigRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string task_id`
    #[prost(string, tag = "2")]
    pub task_id: String,
    /// Field 3: `string id`
    #[prost(string, tag = "3")]
    pub id: String,
}

/// Wire message matching `lf.a2a.v1.SubscribeToTaskRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoSubscribeToTaskRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
    /// Field 2: `string id`
    #[prost(string, tag = "2")]
    pub id: String,
}

/// Wire message matching `lf.a2a.v1.ListTaskPushNotificationConfigsRequest`.
///
/// Note that per `a2a_v1.0.1.proto`, `task_id` is tag 1, `page_size` is tag 2,
/// `page_token` is tag 3, and `tenant` is tag 4.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListTaskPushNotificationConfigsRequest {
    /// Field 1: `string task_id`
    #[prost(string, tag = "1")]
    pub task_id: String,
    /// Field 2: `int32 page_size`
    #[prost(int32, tag = "2")]
    pub page_size: i32,
    /// Field 3: `string page_token`
    #[prost(string, tag = "3")]
    pub page_token: String,
    /// Field 4: `string tenant`
    #[prost(string, tag = "4")]
    pub tenant: String,
}

/// Wire message matching `lf.a2a.v1.ListTaskPushNotificationConfigsResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListTaskPushNotificationConfigsResponse {
    /// Field 1: `repeated TaskPushNotificationConfig configs`
    #[prost(message, repeated, tag = "1")]
    pub configs: Vec<ProtoTaskPushNotificationConfig>,
    /// Field 2: `string next_page_token`
    #[prost(string, tag = "2")]
    pub next_page_token: String,
}

/// Wire message matching `lf.a2a.v1.GetExtendedAgentCardRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetExtendedAgentCardRequest {
    /// Field 1: `string tenant`
    #[prost(string, tag = "1")]
    pub tenant: String,
}

/// Wire oneof matching `lf.a2a.v1.SendMessageResponse.payload`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoSendMessageResponsePayload {
    /// Field 1: `Task task`
    #[prost(message, tag = "1")]
    Task(ProtoTask),
    /// Field 2: `Message message`
    #[prost(message, tag = "2")]
    Message(ProtoMessage),
}

/// Wire message matching `lf.a2a.v1.SendMessageResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoSendMessageResponse {
    /// Fields 1..=2: `oneof payload`
    #[prost(oneof = "ProtoSendMessageResponsePayload", tags = "1, 2")]
    pub payload: Option<ProtoSendMessageResponsePayload>,
}

/// Wire oneof matching `lf.a2a.v1.StreamResponse.payload`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoStreamResponsePayload {
    /// Field 1: `Task task`
    #[prost(message, tag = "1")]
    Task(ProtoTask),
    /// Field 2: `Message message`
    #[prost(message, tag = "2")]
    Message(ProtoMessage),
    /// Field 3: `TaskStatusUpdateEvent status_update`
    #[prost(message, tag = "3")]
    StatusUpdate(ProtoTaskStatusUpdateEvent),
    /// Field 4: `TaskArtifactUpdateEvent artifact_update`
    #[prost(message, tag = "4")]
    ArtifactUpdate(ProtoTaskArtifactUpdateEvent),
}

/// Wire message matching `lf.a2a.v1.StreamResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoStreamResponse {
    /// Fields 1..=4: `oneof payload`
    #[prost(oneof = "ProtoStreamResponsePayload", tags = "1, 2, 3, 4")]
    pub payload: Option<ProtoStreamResponsePayload>,
}
