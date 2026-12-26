//! A2A v0.3.0 <-> v1.0.1 data model conversion for `Part`, `TaskState`, `Role`, `Message`,
//! `Artifact`, `TaskStatus`, and `Task`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    error::A2aError,
    model::{
        Artifact, ArtifactId, ContextId, ExtensionUri, Message, MessageId, MetadataMap, Part,
        PartContent, Role, Task, TaskId, TaskState, TaskStatus, Timestamp,
        core::decode_protojson_bytes,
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
    /// Structured data part (`kind: "data"`, strictly requiring a JSON object per v0.3.0 schema).
    #[serde(rename = "data")]
    Data {
        /// Structured JSON object payload (`DataPart.data: {"type": "object"}`).
        data: serde_json::Map<String, serde_json::Value>,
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
                content: PartContent::Data(serde_json::Value::Object(data)),
                metadata,
                filename: None,
                media_type: Some("application/json".to_owned()),
            }),
        }
    }
}

impl TryFrom<&Part> for V03Part {
    type Error = A2aError;

    fn try_from(part: &Part) -> Result<Self, Self::Error> {
        Ok(match &part.content {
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
            PartContent::Data(serde_json::Value::Object(obj)) => Self::Data {
                data: obj.clone(),
                metadata: part.metadata.clone(),
            },
            PartContent::Data(_) => {
                return Err(A2aError::codec(
                    "v0.3.0 DataPart.data requires a JSON object; non-object JSON values cannot be encoded in v0.3.0",
                ));
            }
        })
    }
}

pub(crate) fn default_message_kind() -> String {
    "message".to_owned()
}

pub(crate) fn default_task_kind() -> String {
    "task".to_owned()
}

fn deserialize_message_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let kind = String::deserialize(deserializer)?;
    if kind != "message" {
        return Err(de::Error::custom(format!(
            "v0.3.0 Message.kind must be `\"message\"`, got `{kind}`"
        )));
    }
    Ok(kind)
}

fn deserialize_task_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let kind = String::deserialize(deserializer)?;
    if kind != "task" {
        return Err(de::Error::custom(format!(
            "v0.3.0 Task.kind must be `\"task\"`, got `{kind}`"
        )));
    }
    Ok(kind)
}

/// A2A v0.3.0 `Message` (`kind: "message"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03Message {
    /// Discriminator; must equal `"message"`.
    #[serde(deserialize_with = "deserialize_message_kind")]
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
        if msg.kind != "message" {
            return Err(A2aError::codec(format!(
                "v0.3.0 Message.kind must be `message`, got `{}`",
                msg.kind
            )));
        }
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
        let parts = msg
            .parts
            .iter()
            .map(V03Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            kind: default_message_kind(),
            message_id: msg.message_id.clone(),
            context_id: msg.context_id.clone(),
            task_id: msg.task_id.clone(),
            role: V03Role::try_from(msg.role)?,
            parts,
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

impl TryFrom<&Artifact> for V03Artifact {
    type Error = A2aError;

    fn try_from(artifact: &Artifact) -> Result<Self, Self::Error> {
        let parts = artifact
            .parts
            .iter()
            .map(V03Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            artifact_id: artifact.artifact_id.clone(),
            name: artifact.name.clone(),
            description: artifact.description.clone(),
            parts,
            metadata: artifact.metadata.clone(),
            extensions: artifact.extensions.clone(),
        })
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

/// A2A v0.3.0 `Task` (`kind: "task"`, required `contextId` per v0.3.0 JSON Schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03Task {
    /// Discriminator; must equal `"task"`.
    #[serde(deserialize_with = "deserialize_task_kind")]
    pub kind: String,
    /// Task identifier.
    pub id: TaskId,
    /// Required context identifier per v0.3.0 JSON Schema.
    pub context_id: ContextId,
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
        if task.kind != "task" {
            return Err(A2aError::codec(format!(
                "v0.3.0 Task.kind must be `task`, got `{}`",
                task.kind
            )));
        }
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
            context_id: Some(task.context_id),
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
        let context_id = task
            .context_id
            .clone()
            .ok_or_else(|| A2aError::codec("v0.3.0 Task requires a non-empty `contextId`"))?;
        let artifacts = task
            .artifacts
            .as_ref()
            .map(|items| {
                items
                    .iter()
                    .map(V03Artifact::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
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
            context_id,
            status: V03TaskStatus::try_from(&task.status)?,
            artifacts,
            history,
            metadata: task.metadata.clone(),
        })
    }
}
