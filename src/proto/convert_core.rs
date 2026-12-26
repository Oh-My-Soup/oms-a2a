//! Bidirectional protobuf wire conversions for core A2A v1.0.1 objects (`TaskState`, `Role`,
//! `Part`, `Message`, `Artifact`, `TaskStatus`, `Task`, streaming events, and push configs).

use crate::{
    error::A2aError,
    model::{
        Artifact, ArtifactId, AuthenticationInfo, ContextId, ExtensionUri, MAX_RAW_PART_BYTES,
        Message, MessageId, Part, PartContent, PushConfigId, Role, SecretString, Task,
        TaskArtifactUpdateEvent, TaskId, TaskPushNotificationConfig, TaskState, TaskStatus,
        TaskStatusUpdateEvent, TenantId, Timestamp,
    },
    proto::{
        messages::{
            ProtoArtifact, ProtoAuthenticationInfo, ProtoMessage, ProtoPart, ProtoPartContent,
            ProtoRole, ProtoTask, ProtoTaskArtifactUpdateEvent, ProtoTaskPushNotificationConfig,
            ProtoTaskState, ProtoTaskStatus, ProtoTaskStatusUpdateEvent,
        },
        well_known::{
            ProtoTimestamp, json_to_proto_value, metadata_to_proto_struct,
            proto_struct_to_metadata, proto_value_to_json,
        },
    },
};

pub(crate) fn codec_err(message: impl Into<String>) -> A2aError {
    A2aError::codec(message)
}

pub(crate) fn non_empty_opt(raw: String) -> Option<String> {
    if raw.is_empty() { None } else { Some(raw) }
}

pub(crate) fn parse_opt_tenant(raw: String) -> Result<Option<TenantId>, A2aError> {
    if raw.is_empty() {
        Ok(None)
    } else {
        TenantId::new(raw)
            .map(Some)
            .map_err(|err| codec_err(err.to_string()))
    }
}

pub(crate) fn opt_str_owned<T: AsRef<str>>(opt: Option<&T>) -> String {
    opt.map_or_else(String::new, |val| val.as_ref().to_owned())
}

impl From<TaskState> for ProtoTaskState {
    fn from(value: TaskState) -> Self {
        match value {
            TaskState::Unspecified => Self::Unspecified,
            TaskState::Submitted => Self::Submitted,
            TaskState::Working => Self::Working,
            TaskState::Completed => Self::Completed,
            TaskState::Failed => Self::Failed,
            TaskState::Canceled => Self::Canceled,
            TaskState::InputRequired => Self::InputRequired,
            TaskState::Rejected => Self::Rejected,
            TaskState::AuthRequired => Self::AuthRequired,
        }
    }
}

impl From<ProtoTaskState> for TaskState {
    fn from(value: ProtoTaskState) -> Self {
        match value {
            ProtoTaskState::Unspecified => Self::Unspecified,
            ProtoTaskState::Submitted => Self::Submitted,
            ProtoTaskState::Working => Self::Working,
            ProtoTaskState::Completed => Self::Completed,
            ProtoTaskState::Failed => Self::Failed,
            ProtoTaskState::Canceled => Self::Canceled,
            ProtoTaskState::InputRequired => Self::InputRequired,
            ProtoTaskState::Rejected => Self::Rejected,
            ProtoTaskState::AuthRequired => Self::AuthRequired,
        }
    }
}

pub(crate) fn task_state_from_i32(raw: i32) -> Result<TaskState, A2aError> {
    ProtoTaskState::try_from(raw)
        .map(TaskState::from)
        .map_err(|_err| codec_err(format!("unknown ProtoTaskState enum value {raw}")))
}

impl From<Role> for ProtoRole {
    fn from(value: Role) -> Self {
        match value {
            Role::Unspecified => Self::Unspecified,
            Role::User => Self::User,
            Role::Agent => Self::Agent,
        }
    }
}

impl From<ProtoRole> for Role {
    fn from(value: ProtoRole) -> Self {
        match value {
            ProtoRole::Unspecified => Self::Unspecified,
            ProtoRole::User => Self::User,
            ProtoRole::Agent => Self::Agent,
        }
    }
}

fn role_from_i32(raw: i32) -> Result<Role, A2aError> {
    ProtoRole::try_from(raw)
        .map(Role::from)
        .map_err(|_err| codec_err(format!("unknown ProtoRole enum value {raw}")))
}

impl TryFrom<&Part> for ProtoPart {
    type Error = A2aError;

    fn try_from(part: &Part) -> Result<Self, Self::Error> {
        let content = match &part.content {
            PartContent::Text(text) => ProtoPartContent::Text(text.clone()),
            PartContent::Raw(bytes) => ProtoPartContent::Raw(bytes.clone()),
            PartContent::Url(uri) => ProtoPartContent::Url(uri.clone()),
            PartContent::Data(val) => {
                ProtoPartContent::Data(json_to_proto_value(val).map_err(codec_err)?)
            }
        };
        let metadata = part
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            content: Some(content),
            metadata,
            filename: part.filename.clone().unwrap_or_default(),
            media_type: part.media_type.clone().unwrap_or_default(),
        })
    }
}

impl TryFrom<ProtoPart> for Part {
    type Error = A2aError;

    fn try_from(proto: ProtoPart) -> Result<Self, Self::Error> {
        let content = match proto
            .content
            .ok_or_else(|| codec_err("ProtoPart.content oneof must be set"))?
        {
            ProtoPartContent::Text(text) => PartContent::Text(text),
            ProtoPartContent::Raw(bytes) => {
                if bytes.len() > MAX_RAW_PART_BYTES {
                    return Err(A2aError::payload_too_large(
                        "ProtoPart.raw exceeds maximum permitted byte size",
                        MAX_RAW_PART_BYTES,
                    ));
                }
                PartContent::Raw(bytes)
            }
            ProtoPartContent::Url(uri) => PartContent::Url(uri),
            ProtoPartContent::Data(val) => {
                PartContent::Data(proto_value_to_json(&val).map_err(codec_err)?)
            }
        };
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            content,
            metadata,
            filename: non_empty_opt(proto.filename),
            media_type: non_empty_opt(proto.media_type),
        })
    }
}

impl TryFrom<&Message> for ProtoMessage {
    type Error = A2aError;

    fn try_from(message: &Message) -> Result<Self, Self::Error> {
        let parts = message
            .parts
            .iter()
            .map(ProtoPart::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = message
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            message_id: message.message_id.as_str().to_owned(),
            context_id: opt_str_owned(message.context_id.as_ref()),
            task_id: opt_str_owned(message.task_id.as_ref()),
            role: ProtoRole::from(message.role) as i32,
            parts,
            metadata,
            extensions: message
                .extensions
                .iter()
                .map(|ext| ext.as_str().to_owned())
                .collect(),
            reference_task_ids: message
                .reference_task_ids
                .iter()
                .map(|tid| tid.as_str().to_owned())
                .collect(),
        })
    }
}

impl TryFrom<ProtoMessage> for Message {
    type Error = A2aError;

    fn try_from(proto: ProtoMessage) -> Result<Self, Self::Error> {
        let message_id =
            MessageId::new(proto.message_id).map_err(|err| codec_err(err.to_string()))?;
        let context_id = if proto.context_id.is_empty() {
            None
        } else {
            Some(ContextId::new(proto.context_id).map_err(|err| codec_err(err.to_string()))?)
        };
        let task_id = if proto.task_id.is_empty() {
            None
        } else {
            Some(TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?)
        };
        let role = role_from_i32(proto.role)?;
        let parts = proto
            .parts
            .into_iter()
            .map(Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        let extensions = proto
            .extensions
            .into_iter()
            .map(|uri| ExtensionUri::new(uri).map_err(|err| codec_err(err.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        let reference_task_ids = proto
            .reference_task_ids
            .into_iter()
            .map(|tid| TaskId::new(tid).map_err(|err| codec_err(err.to_string())))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            message_id,
            context_id,
            task_id,
            role,
            parts,
            metadata,
            extensions,
            reference_task_ids,
        })
    }
}

impl TryFrom<&Artifact> for ProtoArtifact {
    type Error = A2aError;

    fn try_from(artifact: &Artifact) -> Result<Self, Self::Error> {
        let parts = artifact
            .parts
            .iter()
            .map(ProtoPart::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = artifact
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            artifact_id: artifact.artifact_id.as_str().to_owned(),
            name: artifact.name.clone().unwrap_or_default(),
            description: artifact.description.clone().unwrap_or_default(),
            parts,
            metadata,
            extensions: artifact
                .extensions
                .iter()
                .map(|ext| ext.as_str().to_owned())
                .collect(),
        })
    }
}

impl TryFrom<ProtoArtifact> for Artifact {
    type Error = A2aError;

    fn try_from(proto: ProtoArtifact) -> Result<Self, Self::Error> {
        let artifact_id =
            ArtifactId::new(proto.artifact_id).map_err(|err| codec_err(err.to_string()))?;
        let parts = proto
            .parts
            .into_iter()
            .map(Part::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        let extensions = proto
            .extensions
            .into_iter()
            .map(|uri| ExtensionUri::new(uri).map_err(|err| codec_err(err.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            artifact_id,
            name: non_empty_opt(proto.name),
            description: non_empty_opt(proto.description),
            parts,
            metadata,
            extensions,
        })
    }
}

impl TryFrom<&TaskStatus> for ProtoTaskStatus {
    type Error = A2aError;

    fn try_from(status: &TaskStatus) -> Result<Self, Self::Error> {
        let message = status
            .message
            .as_ref()
            .map(ProtoMessage::try_from)
            .transpose()?;
        Ok(Self {
            state: ProtoTaskState::from(status.state) as i32,
            message,
            timestamp: status.timestamp.map(ProtoTimestamp::from),
        })
    }
}

impl TryFrom<ProtoTaskStatus> for TaskStatus {
    type Error = A2aError;

    fn try_from(proto: ProtoTaskStatus) -> Result<Self, Self::Error> {
        let state = task_state_from_i32(proto.state)?;
        let message = proto.message.map(Message::try_from).transpose()?;
        let timestamp = proto
            .timestamp
            .map(|ts| Timestamp::try_from(ts).map_err(|err| codec_err(err.to_string())))
            .transpose()?;
        Ok(Self {
            state,
            message,
            timestamp,
        })
    }
}

impl TryFrom<&Task> for ProtoTask {
    type Error = A2aError;

    fn try_from(task: &Task) -> Result<Self, Self::Error> {
        let artifacts = match &task.artifacts {
            Some(items) => items
                .iter()
                .map(ProtoArtifact::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let history = match &task.history {
            Some(items) => items
                .iter()
                .map(ProtoMessage::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let metadata = task
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            id: task.id.as_str().to_owned(),
            context_id: opt_str_owned(task.context_id.as_ref()),
            status: Some(ProtoTaskStatus::try_from(&task.status)?),
            artifacts,
            history,
            metadata,
        })
    }
}

impl TryFrom<ProtoTask> for Task {
    type Error = A2aError;

    fn try_from(proto: ProtoTask) -> Result<Self, Self::Error> {
        let id = TaskId::new(proto.id).map_err(|err| codec_err(err.to_string()))?;
        let context_id = if proto.context_id.is_empty() {
            None
        } else {
            Some(ContextId::new(proto.context_id).map_err(|err| codec_err(err.to_string()))?)
        };
        let status = proto
            .status
            .ok_or_else(|| codec_err("ProtoTask.status is required"))
            .and_then(TaskStatus::try_from)?;
        let artifacts = if proto.artifacts.is_empty() {
            None
        } else {
            Some(
                proto
                    .artifacts
                    .into_iter()
                    .map(Artifact::try_from)
                    .collect::<Result<Vec<_>, _>>()?,
            )
        };
        let history = if proto.history.is_empty() {
            None
        } else {
            Some(
                proto
                    .history
                    .into_iter()
                    .map(Message::try_from)
                    .collect::<Result<Vec<_>, _>>()?,
            )
        };
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            id,
            context_id,
            status,
            artifacts,
            history,
            metadata,
        })
    }
}

impl TryFrom<&TaskStatusUpdateEvent> for ProtoTaskStatusUpdateEvent {
    type Error = A2aError;

    fn try_from(event: &TaskStatusUpdateEvent) -> Result<Self, Self::Error> {
        let metadata = event
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            task_id: event.task_id.as_str().to_owned(),
            context_id: event.context_id.as_str().to_owned(),
            status: Some(ProtoTaskStatus::try_from(&event.status)?),
            metadata,
        })
    }
}

impl TryFrom<ProtoTaskStatusUpdateEvent> for TaskStatusUpdateEvent {
    type Error = A2aError;

    fn try_from(proto: ProtoTaskStatusUpdateEvent) -> Result<Self, Self::Error> {
        let task_id = TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?;
        let context_id =
            ContextId::new(proto.context_id).map_err(|err| codec_err(err.to_string()))?;
        let status = proto
            .status
            .ok_or_else(|| codec_err("ProtoTaskStatusUpdateEvent.status is required"))
            .and_then(TaskStatus::try_from)?;
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            task_id,
            context_id,
            status,
            metadata,
        })
    }
}

impl TryFrom<&TaskArtifactUpdateEvent> for ProtoTaskArtifactUpdateEvent {
    type Error = A2aError;

    fn try_from(event: &TaskArtifactUpdateEvent) -> Result<Self, Self::Error> {
        let metadata = event
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            task_id: event.task_id.as_str().to_owned(),
            context_id: event.context_id.as_str().to_owned(),
            artifact: Some(ProtoArtifact::try_from(&event.artifact)?),
            append: event.append,
            last_chunk: event.last_chunk,
            metadata,
        })
    }
}

impl TryFrom<ProtoTaskArtifactUpdateEvent> for TaskArtifactUpdateEvent {
    type Error = A2aError;

    fn try_from(proto: ProtoTaskArtifactUpdateEvent) -> Result<Self, Self::Error> {
        let task_id = TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?;
        let context_id =
            ContextId::new(proto.context_id).map_err(|err| codec_err(err.to_string()))?;
        let artifact = proto
            .artifact
            .ok_or_else(|| codec_err("ProtoTaskArtifactUpdateEvent.artifact is required"))
            .and_then(Artifact::try_from)?;
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            task_id,
            context_id,
            artifact,
            append: proto.append,
            last_chunk: proto.last_chunk,
            metadata,
        })
    }
}

impl From<&AuthenticationInfo> for ProtoAuthenticationInfo {
    fn from(auth: &AuthenticationInfo) -> Self {
        Self {
            scheme: auth.scheme.clone(),
            credentials: auth
                .credentials
                .as_ref()
                .map_or_else(String::new, |secret| secret.expose_secret().to_owned()),
        }
    }
}

impl From<ProtoAuthenticationInfo> for AuthenticationInfo {
    fn from(proto: ProtoAuthenticationInfo) -> Self {
        let credentials = if proto.credentials.is_empty() {
            None
        } else {
            Some(SecretString::new(proto.credentials.clone()))
        };
        Self {
            scheme: proto.scheme.clone(),
            credentials,
        }
    }
}

impl From<&TaskPushNotificationConfig> for ProtoTaskPushNotificationConfig {
    fn from(config: &TaskPushNotificationConfig) -> Self {
        Self {
            tenant: opt_str_owned(config.tenant.as_ref()),
            id: opt_str_owned(config.id.as_ref()),
            task_id: opt_str_owned(config.task_id.as_ref()),
            url: config.url.clone(),
            token: config
                .token
                .as_ref()
                .map_or_else(String::new, |secret| secret.expose_secret().to_owned()),
            authentication: config
                .authentication
                .as_ref()
                .map(ProtoAuthenticationInfo::from),
        }
    }
}

impl TryFrom<ProtoTaskPushNotificationConfig> for TaskPushNotificationConfig {
    type Error = A2aError;

    fn try_from(proto: ProtoTaskPushNotificationConfig) -> Result<Self, Self::Error> {
        let tenant = parse_opt_tenant(proto.tenant.clone())?;
        let id = if proto.id.is_empty() {
            None
        } else {
            Some(PushConfigId::new(proto.id.clone()).map_err(|err| codec_err(err.to_string()))?)
        };
        let task_id = if proto.task_id.is_empty() {
            None
        } else {
            Some(TaskId::new(proto.task_id.clone()).map_err(|err| codec_err(err.to_string()))?)
        };
        let token = if proto.token.is_empty() {
            None
        } else {
            Some(SecretString::new(proto.token.clone()))
        };
        Ok(Self {
            tenant,
            id,
            task_id,
            url: proto.url.clone(),
            token,
            authentication: proto.authentication.clone().map(AuthenticationInfo::from),
        })
    }
}
