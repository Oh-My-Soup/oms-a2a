//! Core canonical A2A v1.0.1 domain objects: `TaskState`, `Role`, `Part`, `Message`, `Artifact`,
//! `Task`, `TaskStatus`, `TaskStatusUpdateEvent`, and `TaskArtifactUpdateEvent`.

use std::fmt;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::model::{
    ids::{
        ArtifactId, ContextId, ExtensionUri, MessageId, MetadataMap, TaskId, Timestamp,
        redact_url_for_debug,
    },
    serde_helpers::{deserialize_null_default, deserialize_opt_id, deserialize_opt_timestamp},
};

/// Maximum permitted raw binary byte length for a single `Part::Raw` payload (16 MiB).
pub const MAX_RAW_PART_BYTES: usize = 16 * 1024 * 1024;

/// Lifecycle states of an A2A `Task` (`lf.a2a.v1.TaskState`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum TaskState {
    /// Unknown or indeterminate state (`TASK_STATE_UNSPECIFIED`).
    #[default]
    #[serde(rename = "TASK_STATE_UNSPECIFIED")]
    Unspecified,
    /// Task has been submitted and acknowledged (`TASK_STATE_SUBMITTED`).
    #[serde(rename = "TASK_STATE_SUBMITTED")]
    Submitted,
    /// Task is actively being processed (`TASK_STATE_WORKING`).
    #[serde(rename = "TASK_STATE_WORKING")]
    Working,
    /// Task finished successfully (terminal) (`TASK_STATE_COMPLETED`).
    #[serde(rename = "TASK_STATE_COMPLETED")]
    Completed,
    /// Task finished with an error (terminal) (`TASK_STATE_FAILED`).
    #[serde(rename = "TASK_STATE_FAILED")]
    Failed,
    /// Task was canceled before completion (terminal) (`TASK_STATE_CANCELED`).
    #[serde(rename = "TASK_STATE_CANCELED")]
    Canceled,
    /// Agent requires additional user input (interrupted) (`TASK_STATE_INPUT_REQUIRED`).
    #[serde(rename = "TASK_STATE_INPUT_REQUIRED")]
    InputRequired,
    /// Agent rejected the task (terminal) (`TASK_STATE_REJECTED`).
    #[serde(rename = "TASK_STATE_REJECTED")]
    Rejected,
    /// Agent requires in-task authorization (interrupted) (`TASK_STATE_AUTH_REQUIRED`).
    #[serde(rename = "TASK_STATE_AUTH_REQUIRED")]
    AuthRequired,
}

impl TaskState {
    /// Returns `true` if the task is in a terminal state where no further messages, updates,
    /// subscriptions, or cancellations are accepted.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Canceled | Self::Rejected
        )
    }

    /// Returns `true` if the task is in an interrupted state waiting on caller action.
    pub const fn is_interrupted(self) -> bool {
        matches!(self, Self::InputRequired | Self::AuthRequired)
    }

    /// Returns `true` if the task can be canceled in this state.
    pub const fn is_cancelable(self) -> bool {
        matches!(
            self,
            Self::Submitted | Self::Working | Self::InputRequired | Self::AuthRequired
        )
    }

    /// Canonical `ProtoJSON` `SCREAMING_SNAKE_CASE` string name.
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "TASK_STATE_UNSPECIFIED",
            Self::Submitted => "TASK_STATE_SUBMITTED",
            Self::Working => "TASK_STATE_WORKING",
            Self::Completed => "TASK_STATE_COMPLETED",
            Self::Failed => "TASK_STATE_FAILED",
            Self::Canceled => "TASK_STATE_CANCELED",
            Self::InputRequired => "TASK_STATE_INPUT_REQUIRED",
            Self::Rejected => "TASK_STATE_REJECTED",
            Self::AuthRequired => "TASK_STATE_AUTH_REQUIRED",
        }
    }

    /// Parse a canonical `ProtoJSON` `SCREAMING_SNAKE_CASE` enum string.
    pub fn from_proto_name(name: &str) -> Option<Self> {
        match name {
            "TASK_STATE_UNSPECIFIED" => Some(Self::Unspecified),
            "TASK_STATE_SUBMITTED" => Some(Self::Submitted),
            "TASK_STATE_WORKING" => Some(Self::Working),
            "TASK_STATE_COMPLETED" => Some(Self::Completed),
            "TASK_STATE_FAILED" => Some(Self::Failed),
            "TASK_STATE_CANCELED" => Some(Self::Canceled),
            "TASK_STATE_INPUT_REQUIRED" => Some(Self::InputRequired),
            "TASK_STATE_REJECTED" => Some(Self::Rejected),
            "TASK_STATE_AUTH_REQUIRED" => Some(Self::AuthRequired),
            _ => None,
        }
    }
}

impl fmt::Display for TaskState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_proto_name())
    }
}

/// Sender role in A2A communication (`lf.a2a.v1.Role`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum Role {
    /// Unspecified role (`ROLE_UNSPECIFIED`).
    #[default]
    #[serde(rename = "ROLE_UNSPECIFIED")]
    Unspecified,
    /// Message sent by the client/user (`ROLE_USER`).
    #[serde(rename = "ROLE_USER")]
    User,
    /// Message sent by the agent/server (`ROLE_AGENT`).
    #[serde(rename = "ROLE_AGENT")]
    Agent,
}

impl Role {
    /// Canonical `ProtoJSON` `SCREAMING_SNAKE_CASE` string name.
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "ROLE_UNSPECIFIED",
            Self::User => "ROLE_USER",
            Self::Agent => "ROLE_AGENT",
        }
    }

    /// Parse a canonical `ProtoJSON` `SCREAMING_SNAKE_CASE` enum string.
    pub fn from_proto_name(name: &str) -> Option<Self> {
        match name {
            "ROLE_UNSPECIFIED" => Some(Self::Unspecified),
            "ROLE_USER" => Some(Self::User),
            "ROLE_AGENT" => Some(Self::Agent),
            _ => None,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_proto_name())
    }
}

/// Exclusive content payload inside an A2A [`Part`] (`oneof content`).
///
/// Implements a redacting `Debug` formatter that masks raw binary bytes and URL credentials/query
/// parameters/opaque payloads.
#[derive(Clone, PartialEq)]
pub enum PartContent {
    /// UTF-8 textual content (`text`).
    Text(String),
    /// Raw file bytes (`raw`, base64-encoded in `ProtoJSON`).
    Raw(Vec<u8>),
    /// URI/URL reference to external file content (`url`).
    Url(String),
    /// Arbitrary structured JSON data (`data`, corresponding to `google.protobuf.Value`).
    Data(serde_json::Value),
}

impl fmt::Debug for PartContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => formatter.debug_tuple("Text").field(text).finish(),
            Self::Raw(bytes) => formatter
                .debug_tuple("Raw")
                .field(&format!("<REDACTED {} bytes>", bytes.len()))
                .finish(),
            Self::Url(uri) => formatter
                .debug_tuple("Url")
                .field(&redact_url_for_debug(uri))
                .finish(),
            Self::Data(value) => formatter.debug_tuple("Data").field(value).finish(),
        }
    }
}

/// Smallest unit of content within an A2A [`Message`] or [`Artifact`] (`lf.a2a.v1.Part`).
///
/// Enforces the `ProtoJSON` `oneof content` invariant: exactly one of `text`, `raw`, `url`, or
/// `data` must be set.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    /// Exactly one content variant.
    pub content: PartContent,
    /// Optional structured metadata associated with this part.
    pub metadata: Option<MetadataMap>,
    /// Optional filename (e.g. `"document.pdf"`).
    pub filename: Option<String>,
    /// Optional media/MIME type (e.g. `"text/plain"`, `"image/png"`, `"application/json"`).
    pub media_type: Option<String>,
}

impl Part {
    /// Create a plain text part.
    pub fn text(value: impl Into<String>) -> Self {
        Self {
            content: PartContent::Text(value.into()),
            metadata: None,
            filename: None,
            media_type: None,
        }
    }

    /// Create a raw-bytes part.
    pub fn raw(bytes: Vec<u8>) -> Self {
        Self {
            content: PartContent::Raw(bytes),
            metadata: None,
            filename: None,
            media_type: None,
        }
    }

    /// Create a URL-referenced file part.
    pub fn url(uri: impl Into<String>) -> Self {
        Self {
            content: PartContent::Url(uri.into()),
            metadata: None,
            filename: None,
            media_type: None,
        }
    }

    /// Create a structured JSON data part.
    pub fn data(value: serde_json::Value) -> Self {
        Self {
            content: PartContent::Data(value),
            metadata: None,
            filename: None,
            media_type: None,
        }
    }

    /// Attach a filename to this part.
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Attach a media type to this part.
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }

    /// Attach metadata to this part.
    pub fn with_metadata(mut self, metadata: MetadataMap) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Decode `ProtoJSON` `bytes` base64 (standard padded, unpadded, or URL-safe variants).
pub(crate) fn decode_protojson_bytes(encoded: &str) -> Result<Vec<u8>, String> {
    let max_encoded_len = MAX_RAW_PART_BYTES
        .checked_div(3)
        .and_then(|blocks| blocks.checked_add(2))
        .and_then(|blocks| blocks.checked_mul(4))
        .unwrap_or(usize::MAX);
    if encoded.len() > max_encoded_len {
        return Err(format!(
            "base64 raw payload exceeds maximum permitted size of {MAX_RAW_PART_BYTES} bytes"
        ));
    }
    let decoded = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .map_err(|err| format!("invalid base64 encoding in Part.raw: {err}"))?;
    if decoded.len() > MAX_RAW_PART_BYTES {
        return Err(format!(
            "decoded Part.raw exceeds maximum permitted size of {MAX_RAW_PART_BYTES} bytes"
        ));
    }
    Ok(decoded)
}

impl Serialize for Part {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;

        let mut field_count: usize = 1;
        if self.metadata.is_some() {
            field_count = field_count.saturating_add(1);
        }
        if self.filename.is_some() {
            field_count = field_count.saturating_add(1);
        }
        if self.media_type.is_some() {
            field_count = field_count.saturating_add(1);
        }

        let mut map = serializer.serialize_map(Some(field_count))?;
        match &self.content {
            PartContent::Text(text) => map.serialize_entry("text", text)?,
            PartContent::Raw(bytes) => {
                let encoded = STANDARD.encode(bytes);
                map.serialize_entry("raw", &encoded)?;
            }
            PartContent::Url(uri) => map.serialize_entry("url", uri)?,
            PartContent::Data(value) => map.serialize_entry("data", value)?,
        }
        if let Some(metadata) = &self.metadata {
            map.serialize_entry("metadata", metadata)?;
        }
        if let Some(filename) = &self.filename {
            map.serialize_entry("filename", filename)?;
        }
        if let Some(media_type) = &self.media_type {
            map.serialize_entry("mediaType", media_type)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Part {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PartVisitor;

        impl<'de> de::Visitor<'de> for PartVisitor {
            type Value = Part;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "an A2A v1.0.1 Part object with exactly one of text, raw, url, or data",
                )
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut content: Option<PartContent> = None;
                let mut metadata: Option<MetadataMap> = None;
                let mut filename: Option<String> = None;
                let mut media_type: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "text" => {
                            let val: Option<String> = map.next_value()?;
                            if let Some(text) = val {
                                if content.is_some() {
                                    return Err(de::Error::custom(
                                        "Part must contain at most one content field (text/raw/url/data)",
                                    ));
                                }
                                content = Some(PartContent::Text(text));
                            }
                        }
                        "raw" => {
                            let val: Option<String> = map.next_value()?;
                            if let Some(encoded) = val {
                                if content.is_some() {
                                    return Err(de::Error::custom(
                                        "Part must contain at most one content field (text/raw/url/data)",
                                    ));
                                }
                                let bytes =
                                    decode_protojson_bytes(&encoded).map_err(de::Error::custom)?;
                                content = Some(PartContent::Raw(bytes));
                            }
                        }
                        "url" => {
                            let val: Option<String> = map.next_value()?;
                            if let Some(uri) = val {
                                if content.is_some() {
                                    return Err(de::Error::custom(
                                        "Part must contain at most one content field (text/raw/url/data)",
                                    ));
                                }
                                content = Some(PartContent::Url(uri));
                            }
                        }
                        "data" => {
                            let val: serde_json::Value = map.next_value()?;
                            if content.is_some() {
                                return Err(de::Error::custom(
                                    "Part must contain at most one content field (text/raw/url/data)",
                                ));
                            }
                            content = Some(PartContent::Data(val));
                        }
                        "metadata" => {
                            metadata = map.next_value()?;
                        }
                        "filename" => {
                            filename = map.next_value()?;
                        }
                        "mediaType" => {
                            media_type = map.next_value()?;
                        }
                        _ => {
                            let _ignored: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                let resolved = content.ok_or_else(|| {
                    de::Error::custom(
                        "Part must contain exactly one content field (text, raw, url, or data)",
                    )
                })?;

                Ok(Part {
                    content: resolved,
                    metadata,
                    filename,
                    media_type,
                })
            }
        }

        deserializer.deserialize_map(PartVisitor)
    }
}

/// A single unit of communication between client and server (`lf.a2a.v1.Message`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// Unique identifier for this message created by its sender.
    pub message_id: MessageId,
    /// Optional conversation/session context identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub context_id: Option<ContextId>,
    /// Optional task identifier associating this message with an existing task.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub task_id: Option<TaskId>,
    /// Sender role (`ROLE_USER` or `ROLE_AGENT`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub role: Role,
    /// Ordered list of content parts making up this message.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub parts: Vec<Part>,
    /// Optional arbitrary metadata map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
    /// URIs of extensions present or contributing to this message.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extensions: Vec<ExtensionUri>,
    /// Task IDs referenced by this message for additional context.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reference_task_ids: Vec<TaskId>,
}

impl Message {
    /// Create a user message with a generated `MessageId` and text part.
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            message_id: MessageId::generate(),
            context_id: None,
            task_id: None,
            role: Role::User,
            parts: vec![Part::text(text)],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        }
    }

    /// Create an agent message with a generated `MessageId` and text part.
    pub fn agent_text(text: impl Into<String>) -> Self {
        Self {
            message_id: MessageId::generate(),
            context_id: None,
            task_id: None,
            role: Role::Agent,
            parts: vec![Part::text(text)],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        }
    }
}

/// Output artifact produced by an agent for a task (`lf.a2a.v1.Artifact`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    /// Unique identifier for this artifact within its task.
    pub artifact_id: ArtifactId,
    /// Optional human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Content parts making up the artifact (at least one required).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub parts: Vec<Part>,
    /// Optional metadata map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
    /// URIs of extensions relevant to this artifact.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extensions: Vec<ExtensionUri>,
}

/// Current status container of an A2A [`Task`] (`lf.a2a.v1.TaskStatus`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStatus {
    /// Current lifecycle state.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub state: TaskState,
    /// Optional status message from the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    /// ISO 8601 UTC timestamp when this status was recorded.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub timestamp: Option<Timestamp>,
}

impl TaskStatus {
    /// Create a status with the current UTC timestamp and optional status message.
    pub fn now(state: TaskState, message: Option<Message>) -> Self {
        Self {
            state,
            message,
            timestamp: Some(Timestamp::now_utc()),
        }
    }
}

/// Stateful unit of action managed by an A2A server (`lf.a2a.v1.Task`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    /// Server-generated unique identifier for the task.
    pub id: TaskId,
    /// Context identifier grouping related tasks and messages.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub context_id: Option<ContextId>,
    /// Current status of the task.
    pub status: TaskStatus,
    /// Output artifacts generated for this task.
    ///
    /// Uses `Option<Vec<Artifact>>` to preserve Section 3.1.4 `includeArtifacts` semantics:
    /// `None` omits the field entirely, while `Some(vec![])` emits `"artifacts": []`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<Artifact>>,
    /// Message interaction history for this task.
    ///
    /// Uses `Option<Vec<Message>>` to preserve Section 3.2.4 `historyLength = 0` omission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<Message>>,
    /// Optional custom task metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

/// Streaming event notifying clients of a task status transition
/// (`lf.a2a.v1.TaskStatusUpdateEvent`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStatusUpdateEvent {
    /// ID of the task that changed state.
    pub task_id: TaskId,
    /// Context ID to which the task belongs.
    pub context_id: ContextId,
    /// New status recorded for the task.
    pub status: TaskStatus,
    /// Optional event metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

/// Streaming event notifying clients of a generated or updated artifact chunk
/// (`lf.a2a.v1.TaskArtifactUpdateEvent`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskArtifactUpdateEvent {
    /// ID of the parent task.
    pub task_id: TaskId,
    /// Context ID to which the task belongs.
    pub context_id: ContextId,
    /// Artifact payload generated or appended.
    pub artifact: Artifact,
    /// If `true`, append parts to a previously transmitted artifact with the same `artifactId`.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub append: bool,
    /// If `true`, marks the final chunk of this artifact.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub last_chunk: bool,
    /// Optional event metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}
