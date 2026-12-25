//! A2A v0.3.0 <-> v1.0.1 data model conversion for `Part`, `TaskState`, `Role`, `Message`,
//! `Artifact`, `Task`, streaming events, `SendMessage`, and `TaskPushNotificationConfig`.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::{
    error::A2aError,
    model::{
        Artifact, ArtifactId, AuthenticationInfo, ContextId, ExtensionUri, Message, MessageId,
        MetadataMap, Part, PartContent, PushConfigId, Role, SecretString, SendMessageConfiguration,
        SendMessageRequest, SendMessageResponse, StreamResponse, Task, TaskArtifactUpdateEvent,
        TaskId, TaskPushNotificationConfig, TaskState, TaskStatus, TaskStatusUpdateEvent,
        Timestamp, core::decode_protojson_bytes, ids::redact_url_for_debug,
    },
};

/// A2A v0.3.0 lowercase hyphenated `TaskState` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum V03TaskState {
    /// `"submitted"`
    #[serde(rename = "submitted")]
    Submitted,
    /// `"working"`
    #[serde(rename = "working")]
    Working,
    /// `"input-required"`
    #[serde(rename = "input-required")]
    InputRequired,
    /// `"completed"`
    #[serde(rename = "completed")]
    Completed,
    /// `"canceled"`
    #[serde(rename = "canceled")]
    Canceled,
    /// `"failed"`
    #[serde(rename = "failed")]
    Failed,
    /// `"rejected"`
    #[serde(rename = "rejected")]
    Rejected,
    /// `"auth-required"`
    #[serde(rename = "auth-required")]
    AuthRequired,
    /// `"unknown"`
    #[serde(rename = "unknown")]
    Unknown,
}

impl From<V03TaskState> for TaskState {
    fn from(value: V03TaskState) -> Self {
        match value {
            V03TaskState::Submitted => Self::Submitted,
            V03TaskState::Working => Self::Working,
            V03TaskState::InputRequired => Self::InputRequired,
            V03TaskState::Completed => Self::Completed,
            V03TaskState::Canceled => Self::Canceled,
            V03TaskState::Failed => Self::Failed,
            V03TaskState::Rejected => Self::Rejected,
            V03TaskState::AuthRequired => Self::AuthRequired,
            V03TaskState::Unknown => Self::Unspecified,
        }
    }
}

impl From<TaskState> for V03TaskState {
    fn from(value: TaskState) -> Self {
        match value {
            TaskState::Submitted => Self::Submitted,
            TaskState::Working => Self::Working,
            TaskState::InputRequired => Self::InputRequired,
            TaskState::Completed => Self::Completed,
            TaskState::Canceled => Self::Canceled,
            TaskState::Failed => Self::Failed,
            TaskState::Rejected => Self::Rejected,
            TaskState::AuthRequired => Self::AuthRequired,
            TaskState::Unspecified => Self::Unknown,
        }
    }
}

/// A2A v0.3.0 lowercase `Role` enum (`"user"` / `"agent"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum V03Role {
    /// `"user"`
    #[serde(rename = "user")]
    User,
    /// `"agent"`
    #[serde(rename = "agent")]
    Agent,
}

impl From<V03Role> for Role {
    fn from(value: V03Role) -> Self {
        match value {
            V03Role::User => Self::User,
            V03Role::Agent => Self::Agent,
        }
    }
}

impl TryFrom<Role> for V03Role {
    type Error = A2aError;

    fn try_from(value: Role) -> Result<Self, Self::Error> {
        match value {
            Role::User => Ok(Self::User),
            Role::Agent => Ok(Self::Agent),
            Role::Unspecified => Err(A2aError::codec(
                "ROLE_UNSPECIFIED cannot be represented in A2A v0.3.0",
            )),
        }
    }
}

/// A2A v0.3.0 `FileWithBytes` / `FileWithUri` container inside `FilePart.file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03FileContent {
    /// Base64-encoded bytes (also accepts Appendix A.2.1 `fileWithBytes` alias).
    #[serde(
        default,
        alias = "fileWithBytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub bytes: Option<String>,
    /// File URI reference (also accepts `fileWithUri` alias).
    #[serde(
        default,
        alias = "fileWithUri",
        skip_serializing_if = "Option::is_none"
    )]
    pub uri: Option<String>,
    /// Optional filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// A2A v0.3.0 `Part` discriminated by `"kind": "text" | "file" | "data"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum V03Part {
    /// Text part (`kind: "text"`).
    #[serde(rename = "text")]
    Text {
        /// Text content.
        text: String,
        /// Optional part metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
    /// File part (`kind: "file"`).
    #[serde(rename = "file")]
    File {
        /// File bytes or URI container.
        file: V03FileContent,
        /// Optional part metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
    /// Structured data part (`kind: "data"`).
    #[serde(rename = "data")]
    Data {
        /// Structured JSON payload.
        data: serde_json::Value,
        /// Optional part metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
}

impl TryFrom<V03Part> for Part {
    type Error = A2aError;

    fn try_from(part: V03Part) -> Result<Self, Self::Error> {
        match part {
            V03Part::Text { text, metadata } => Ok(Self {
                content: PartContent::Text(text),
                metadata,
                filename: None,
                media_type: None,
            }),
            V03Part::File { file, metadata } => match (file.bytes, file.uri) {
                (Some(encoded), None) => {
                    let raw = decode_protojson_bytes(&encoded).map_err(A2aError::codec)?;
                    Ok(Self {
                        content: PartContent::Raw(raw),
                        metadata,
                        filename: file.name,
                        media_type: file.mime_type,
                    })
                }
                (None, Some(uri)) => Ok(Self {
                    content: PartContent::Url(uri),
                    metadata,
                    filename: file.name,
                    media_type: file.mime_type,
                }),
                (Some(_), Some(_)) => Err(A2aError::codec(
                    "v0.3.0 FilePart.file must specify only one of `bytes` or `uri`",
                )),
                (None, None) => Err(A2aError::codec(
                    "v0.3.0 FilePart.file must specify either `bytes` or `uri`",
                )),
            },
            V03Part::Data { data, metadata } => Ok(Self {
                content: PartContent::Data(data),
                metadata,
                filename: None,
                media_type: Some("application/json".to_owned()),
            }),
        }
    }
}

impl From<&Part> for V03Part {
    fn from(part: &Part) -> Self {
        match &part.content {
            PartContent::Text(text) => Self::Text {
                text: text.clone(),
                metadata: part.metadata.clone(),
            },
            PartContent::Raw(bytes) => Self::File {
                file: V03FileContent {
                    bytes: Some(STANDARD.encode(bytes)),
                    uri: None,
                    name: part.filename.clone(),
                    mime_type: part.media_type.clone(),
                },
                metadata: part.metadata.clone(),
            },
            PartContent::Url(uri) => Self::File {
                file: V03FileContent {
                    bytes: None,
                    uri: Some(uri.clone()),
                    name: part.filename.clone(),
                    mime_type: part.media_type.clone(),
                },
                metadata: part.metadata.clone(),
            },
            PartContent::Data(data) => Self::Data {
                data: data.clone(),
                metadata: part.metadata.clone(),
            },
        }
    }
}

fn default_message_kind() -> String {
    "message".to_owned()
}

fn default_task_kind() -> String {
    "task".to_owned()
}

/// A2A v0.3.0 `Message` (`kind: "message"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03Message {
    /// Always `"message"`.
    #[serde(default = "default_message_kind")]
    pub kind: String,
    /// Message ID.
    pub message_id: MessageId,
    /// Optional context ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<ContextId>,
    /// Optional task ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// Lowercase sender role (`"user"` / `"agent"`).
    pub role: V03Role,
    /// v0.3.0 `kind`-tagged parts.
    pub parts: Vec<V03Part>,
    /// Optional metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
    /// Extension URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionUri>,
    /// Referenced task IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference_task_ids: Vec<TaskId>,
}

impl TryFrom<V03Message> for Message {
    type Error = A2aError;

    fn try_from(msg: V03Message) -> Result<Self, Self::Error> {
        let parts = msg
            .parts
            .into_iter()
            .map(Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            message_id: msg.message_id,
            context_id: msg.context_id,
            task_id: msg.task_id,
            role: Role::from(msg.role),
            parts,
            metadata: msg.metadata,
            extensions: msg.extensions,
            reference_task_ids: msg.reference_task_ids,
        })
    }
}

impl TryFrom<&Message> for V03Message {
    type Error = A2aError;

    fn try_from(msg: &Message) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: default_message_kind(),
            message_id: msg.message_id.clone(),
            context_id: msg.context_id.clone(),
            task_id: msg.task_id.clone(),
            role: V03Role::try_from(msg.role)?,
            parts: msg.parts.iter().map(V03Part::from).collect(),
            metadata: msg.metadata.clone(),
            extensions: msg.extensions.clone(),
            reference_task_ids: msg.reference_task_ids.clone(),
        })
    }
}

/// A2A v0.3.0 `Artifact`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03Artifact {
    /// Artifact identifier.
    pub artifact_id: ArtifactId,
    /// Optional human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// v0.3.0 `kind`-tagged parts.
    pub parts: Vec<V03Part>,
    /// Optional metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
    /// Extension URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionUri>,
}

impl TryFrom<V03Artifact> for Artifact {
    type Error = A2aError;

    fn try_from(artifact: V03Artifact) -> Result<Self, Self::Error> {
        let parts = artifact
            .parts
            .into_iter()
            .map(Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            artifact_id: artifact.artifact_id,
            name: artifact.name,
            description: artifact.description,
            parts,
            metadata: artifact.metadata,
            extensions: artifact.extensions,
        })
    }
}

impl From<&Artifact> for V03Artifact {
    fn from(artifact: &Artifact) -> Self {
        Self {
            artifact_id: artifact.artifact_id.clone(),
            name: artifact.name.clone(),
            description: artifact.description.clone(),
            parts: artifact.parts.iter().map(V03Part::from).collect(),
            metadata: artifact.metadata.clone(),
            extensions: artifact.extensions.clone(),
        }
    }
}

/// A2A v0.3.0 `TaskStatus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03TaskStatus {
    /// Lowercase hyphenated state.
    pub state: V03TaskState,
    /// Optional status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<V03Message>,
    /// Optional ISO 8601 UTC timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<Timestamp>,
}

impl TryFrom<V03TaskStatus> for TaskStatus {
    type Error = A2aError;

    fn try_from(status: V03TaskStatus) -> Result<Self, Self::Error> {
        Ok(Self {
            state: TaskState::from(status.state),
            message: status.message.map(Message::try_from).transpose()?,
            timestamp: status.timestamp,
        })
    }
}

impl TryFrom<&TaskStatus> for V03TaskStatus {
    type Error = A2aError;

    fn try_from(status: &TaskStatus) -> Result<Self, Self::Error> {
        Ok(Self {
            state: V03TaskState::from(status.state),
            message: status
                .message
                .as_ref()
                .map(V03Message::try_from)
                .transpose()?,
            timestamp: status.timestamp,
        })
    }
}

/// A2A v0.3.0 `Task` (`kind: "task"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03Task {
    /// Always `"task"`.
    #[serde(default = "default_task_kind")]
    pub kind: String,
    /// Task identifier.
    pub id: TaskId,
    /// Context identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<ContextId>,
    /// Current status.
    pub status: V03TaskStatus,
    /// Optional artifacts list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<V03Artifact>>,
    /// Optional message history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<V03Message>>,
    /// Optional metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

impl TryFrom<V03Task> for Task {
    type Error = A2aError;

    fn try_from(task: V03Task) -> Result<Self, Self::Error> {
        let artifacts = task
            .artifacts
            .map(|items| {
                items
                    .into_iter()
                    .map(Artifact::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let history = task
            .history
            .map(|items| {
                items
                    .into_iter()
                    .map(Message::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            id: task.id,
            context_id: task.context_id,
            status: TaskStatus::try_from(task.status)?,
            artifacts,
            history,
            metadata: task.metadata,
        })
    }
}

impl TryFrom<&Task> for V03Task {
    type Error = A2aError;

    fn try_from(task: &Task) -> Result<Self, Self::Error> {
        let artifacts = task
            .artifacts
            .as_ref()
            .map(|items| items.iter().map(V03Artifact::from).collect());
        let history = task
            .history
            .as_ref()
            .map(|items| {
                items
                    .iter()
                    .map(V03Message::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            kind: default_task_kind(),
            id: task.id.clone(),
            context_id: task.context_id.clone(),
            status: V03TaskStatus::try_from(&task.status)?,
            artifacts,
            history,
            metadata: task.metadata.clone(),
        })
    }
}

/// A2A v0.3.0 `PushNotificationAuthenticationInfo` with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03PushNotificationAuthenticationInfo {
    /// Supported authentication scheme names (e.g. `["Bearer"]`).
    pub schemes: Vec<String>,
    /// Optional secret credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretString>,
}

impl fmt::Debug for V03PushNotificationAuthenticationInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("V03PushNotificationAuthenticationInfo")
            .field("schemes", &self.schemes)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_secret| "<REDACTED>"),
            )
            .finish()
    }
}

/// A2A v0.3.0 inner `PushNotificationConfig` with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03PushNotificationConfig {
    /// Optional push config ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PushConfigId>,
    /// Webhook callback URL.
    pub url: String,
    /// Optional verification token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<SecretString>,
    /// Optional authentication details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<V03PushNotificationAuthenticationInfo>,
}

impl fmt::Debug for V03PushNotificationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("V03PushNotificationConfig")
            .field("id", &self.id)
            .field("url", &redact_url_for_debug(&self.url))
            .field("token", &self.token.as_ref().map(|_secret| "<REDACTED>"))
            .field("authentication", &self.authentication)
            .finish()
    }
}

/// A2A v0.3.0 `TaskPushNotificationConfig` wrapper (`{ taskId, pushNotificationConfig }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03TaskPushNotificationConfig {
    /// Parent task ID.
    pub task_id: TaskId,
    /// Nested push notification settings.
    pub push_notification_config: V03PushNotificationConfig,
}

fn v03_push_config_to_v1(
    task_id: Option<TaskId>,
    cfg: V03PushNotificationConfig,
) -> Result<TaskPushNotificationConfig, A2aError> {
    let authentication = cfg
        .authentication
        .map(|auth| {
            let scheme = auth.schemes.into_iter().next().ok_or_else(|| {
                A2aError::invalid_field(
                    "authentication.schemes",
                    "v0.3.0 PushNotificationAuthenticationInfo.schemes must contain at least one scheme",
                )
            })?;
            Ok::<_, A2aError>(AuthenticationInfo {
                scheme,
                credentials: auth.credentials,
            })
        })
        .transpose()?;
    Ok(TaskPushNotificationConfig {
        tenant: None,
        id: cfg.id,
        task_id,
        url: cfg.url,
        token: cfg.token,
        authentication,
    })
}

fn v1_push_config_to_v03_inner(cfg: &TaskPushNotificationConfig) -> V03PushNotificationConfig {
    V03PushNotificationConfig {
        id: cfg.id.clone(),
        url: cfg.url.clone(),
        token: cfg.token.clone(),
        authentication: cfg.authentication.as_ref().map(|auth| {
            V03PushNotificationAuthenticationInfo {
                schemes: vec![auth.scheme.clone()],
                credentials: auth.credentials.clone(),
            }
        }),
    }
}

impl TryFrom<V03TaskPushNotificationConfig> for TaskPushNotificationConfig {
    type Error = A2aError;

    fn try_from(cfg: V03TaskPushNotificationConfig) -> Result<Self, Self::Error> {
        v03_push_config_to_v1(Some(cfg.task_id), cfg.push_notification_config)
    }
}

impl TryFrom<&TaskPushNotificationConfig> for V03TaskPushNotificationConfig {
    type Error = A2aError;

    fn try_from(cfg: &TaskPushNotificationConfig) -> Result<Self, Self::Error> {
        let task_id = cfg.task_id.clone().ok_or_else(|| {
            A2aError::invalid_field(
                "taskId",
                "v0.3.0 TaskPushNotificationConfig requires `taskId`",
            )
        })?;
        Ok(Self {
            task_id,
            push_notification_config: v1_push_config_to_v03_inner(cfg),
        })
    }
}

/// A2A v0.3.0 `MessageSendConfiguration` (`blocking` instead of `returnImmediately`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03MessageSendConfiguration {
    /// Accepted response MIME types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_output_modes: Vec<String>,
    /// Legacy blocking flag (`true` = wait, `false` = return immediately).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<bool>,
    /// Maximum history messages to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_length: Option<i32>,
    /// Optional push notification configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_notification_config: Option<V03PushNotificationConfig>,
}

/// A2A v0.3.0 `MessageSendParams` (`message/send` and `message/stream` params).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03MessageSendParams {
    /// Message to send.
    pub message: V03Message,
    /// Optional send configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<V03MessageSendConfiguration>,
    /// Optional request metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

impl TryFrom<V03MessageSendParams> for SendMessageRequest {
    type Error = A2aError;

    fn try_from(params: V03MessageSendParams) -> Result<Self, Self::Error> {
        let configuration = params
            .configuration
            .map(|cfg| {
                let push = cfg
                    .push_notification_config
                    .map(|inner| v03_push_config_to_v1(None, inner))
                    .transpose()?;
                Ok::<_, A2aError>(SendMessageConfiguration {
                    accepted_output_modes: cfg.accepted_output_modes,
                    task_push_notification_config: push,
                    history_length: cfg.history_length,
                    // v0.3.0 `blocking: false` maps to v1.0.1 `returnImmediately: true`.
                    return_immediately: !cfg.blocking.unwrap_or(true),
                })
            })
            .transpose()?;
        Ok(Self {
            tenant: None,
            message: Message::try_from(params.message)?,
            configuration,
            metadata: params.metadata,
        })
    }
}

impl TryFrom<&SendMessageRequest> for V03MessageSendParams {
    type Error = A2aError;

    fn try_from(req: &SendMessageRequest) -> Result<Self, Self::Error> {
        let configuration = req
            .configuration
            .as_ref()
            .map(|cfg| V03MessageSendConfiguration {
                accepted_output_modes: cfg.accepted_output_modes.clone(),
                blocking: Some(!cfg.return_immediately),
                history_length: cfg.history_length,
                push_notification_config: cfg
                    .task_push_notification_config
                    .as_ref()
                    .map(v1_push_config_to_v03_inner),
            });
        Ok(Self {
            message: V03Message::try_from(&req.message)?,
            configuration,
            metadata: req.metadata.clone(),
        })
    }
}

/// A2A v0.3.0 streaming event / direct response union discriminated by `"kind"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum V03StreamEvent {
    /// Task snapshot (`kind: "task"`).
    #[serde(rename = "task", rename_all = "camelCase")]
    Task {
        /// Task identifier.
        id: TaskId,
        /// Context identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_id: Option<ContextId>,
        /// Task status.
        status: V03TaskStatus,
        /// Optional artifacts.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifacts: Option<Vec<V03Artifact>>,
        /// Optional history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history: Option<Vec<V03Message>>,
        /// Optional metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
    /// Message response (`kind: "message"`).
    #[serde(rename = "message", rename_all = "camelCase")]
    Message {
        /// Message identifier.
        message_id: MessageId,
        /// Optional context identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_id: Option<ContextId>,
        /// Optional task identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_id: Option<TaskId>,
        /// Sender role.
        role: V03Role,
        /// Content parts.
        parts: Vec<V03Part>,
        /// Optional metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
        /// Extension URIs.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extensions: Vec<ExtensionUri>,
        /// Referenced task IDs.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reference_task_ids: Vec<TaskId>,
    },
    /// Task status update (`kind: "status-update"`).
    #[serde(rename = "status-update", rename_all = "camelCase")]
    StatusUpdate {
        /// Task identifier.
        task_id: TaskId,
        /// Context identifier.
        context_id: ContextId,
        /// Updated status.
        status: V03TaskStatus,
        /// Legacy `final` boolean indicating terminal/interrupted end of stream turn.
        #[serde(rename = "final")]
        is_final: bool,
        /// Optional metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
    /// Task artifact update (`kind: "artifact-update"`).
    #[serde(rename = "artifact-update", rename_all = "camelCase")]
    ArtifactUpdate {
        /// Task identifier.
        task_id: TaskId,
        /// Context identifier.
        context_id: ContextId,
        /// Artifact chunk.
        artifact: V03Artifact,
        /// Whether to append to existing artifact.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        append: bool,
        /// Whether this is the final chunk.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        last_chunk: bool,
        /// Optional metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<MetadataMap>,
    },
}

impl TryFrom<V03StreamEvent> for StreamResponse {
    type Error = A2aError;

    fn try_from(event: V03StreamEvent) -> Result<Self, Self::Error> {
        match event {
            V03StreamEvent::Task {
                id,
                context_id,
                status,
                artifacts,
                history,
                metadata,
            } => {
                let task = Task::try_from(V03Task {
                    kind: default_task_kind(),
                    id,
                    context_id,
                    status,
                    artifacts,
                    history,
                    metadata,
                })?;
                Ok(Self::Task(task))
            }
            V03StreamEvent::Message {
                message_id,
                context_id,
                task_id,
                role,
                parts,
                metadata,
                extensions,
                reference_task_ids,
            } => {
                let msg = Message::try_from(V03Message {
                    kind: default_message_kind(),
                    message_id,
                    context_id,
                    task_id,
                    role,
                    parts,
                    metadata,
                    extensions,
                    reference_task_ids,
                })?;
                Ok(Self::Message(msg))
            }
            V03StreamEvent::StatusUpdate {
                task_id,
                context_id,
                status,
                is_final: _,
                metadata,
            } => Ok(Self::StatusUpdate(TaskStatusUpdateEvent {
                task_id,
                context_id,
                status: TaskStatus::try_from(status)?,
                metadata,
            })),
            V03StreamEvent::ArtifactUpdate {
                task_id,
                context_id,
                artifact,
                append,
                last_chunk,
                metadata,
            } => Ok(Self::ArtifactUpdate(TaskArtifactUpdateEvent {
                task_id,
                context_id,
                artifact: Artifact::try_from(artifact)?,
                append,
                last_chunk,
                metadata,
            })),
        }
    }
}

impl TryFrom<&StreamResponse> for V03StreamEvent {
    type Error = A2aError;

    fn try_from(resp: &StreamResponse) -> Result<Self, Self::Error> {
        match resp {
            StreamResponse::Task(task) => {
                let legacy = V03Task::try_from(task)?;
                Ok(Self::Task {
                    id: legacy.id,
                    context_id: legacy.context_id,
                    status: legacy.status,
                    artifacts: legacy.artifacts,
                    history: legacy.history,
                    metadata: legacy.metadata,
                })
            }
            StreamResponse::Message(msg) => {
                let legacy = V03Message::try_from(msg)?;
                Ok(Self::Message {
                    message_id: legacy.message_id,
                    context_id: legacy.context_id,
                    task_id: legacy.task_id,
                    role: legacy.role,
                    parts: legacy.parts,
                    metadata: legacy.metadata,
                    extensions: legacy.extensions,
                    reference_task_ids: legacy.reference_task_ids,
                })
            }
            StreamResponse::StatusUpdate(event) => {
                let is_final =
                    event.status.state.is_terminal() || event.status.state.is_interrupted();
                Ok(Self::StatusUpdate {
                    task_id: event.task_id.clone(),
                    context_id: event.context_id.clone(),
                    status: V03TaskStatus::try_from(&event.status)?,
                    is_final,
                    metadata: event.metadata.clone(),
                })
            }
            StreamResponse::ArtifactUpdate(event) => Ok(Self::ArtifactUpdate {
                task_id: event.task_id.clone(),
                context_id: event.context_id.clone(),
                artifact: V03Artifact::from(&event.artifact),
                append: event.append,
                last_chunk: event.last_chunk,
                metadata: event.metadata.clone(),
            }),
        }
    }
}

/// Convert a v1.0.1 [`SendMessageResponse`] into its v0.3.0 direct JSON-RPC result representation
/// (`V03StreamEvent::Task` or `V03StreamEvent::Message`, without the v1 wrapper key).
pub fn v1_send_response_to_v03(resp: &SendMessageResponse) -> Result<V03StreamEvent, A2aError> {
    match resp {
        SendMessageResponse::Task(task) => {
            V03StreamEvent::try_from(&StreamResponse::Task(task.clone()))
        }
        SendMessageResponse::Message(msg) => {
            V03StreamEvent::try_from(&StreamResponse::Message(msg.clone()))
        }
    }
}

/// Convert a v0.3.0 `message/send` result (`V03StreamEvent::Task` or `V03StreamEvent::Message`)
/// into a canonical v1.0.1 [`SendMessageResponse`].
pub fn v03_send_response_to_v1(event: V03StreamEvent) -> Result<SendMessageResponse, A2aError> {
    match StreamResponse::try_from(event)? {
        StreamResponse::Task(task) => Ok(SendMessageResponse::Task(task)),
        StreamResponse::Message(msg) => Ok(SendMessageResponse::Message(msg)),
        StreamResponse::StatusUpdate(_) | StreamResponse::ArtifactUpdate(_) => {
            Err(A2aError::invalid_agent_response(
                "v0.3.0 message/send response must be a Task or Message",
            ))
        }
    }
}
