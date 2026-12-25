//! Request, response, streaming envelope, and push-notification configuration types for all
//! A2A v1.0.1 operations.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::model::{
    core::{Message, Task, TaskArtifactUpdateEvent, TaskState, TaskStatusUpdateEvent},
    ids::{
        ContextId, MetadataMap, PushConfigId, SecretString, TaskId, TenantId, Timestamp,
        redact_url_for_debug,
    },
    security::AuthenticationInfo,
    serde_helpers::{deserialize_null_default, deserialize_opt_id, deserialize_opt_timestamp},
};

/// Push notification webhook configuration associated with a task
/// (`lf.a2a.v1.TaskPushNotificationConfig`).
///
/// Implements a redacting `Debug` formatter that masks `token`, `authentication`, and any
/// credentials/query parameters embedded in `url`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskPushNotificationConfig {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Unique identifier for this push notification config (server-generated if omitted).
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<PushConfigId>,
    /// Parent task ID (empty when supplied inline in `SendMessageConfiguration`).
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub task_id: Option<TaskId>,
    /// Webhook callback URL where `StreamResponse` notifications are delivered via HTTP POST.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub url: String,
    /// Optional secret verification token unique for this task/session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<SecretString>,
    /// Optional HTTP authentication credentials for webhook delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<AuthenticationInfo>,
}

impl fmt::Debug for TaskPushNotificationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TaskPushNotificationConfig")
            .field("tenant", &self.tenant)
            .field("id", &self.id)
            .field("task_id", &self.task_id)
            .field("url", &redact_url_for_debug(&self.url))
            .field("token", &self.token.as_ref().map(|_secret| "<REDACTED>"))
            .field("authentication", &self.authentication)
            .finish()
    }
}

/// Configuration options for a `SendMessage` or `SendStreamingMessage` request
/// (`lf.a2a.v1.SendMessageConfiguration`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageConfiguration {
    /// Media types the client accepts for response parts.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub accepted_output_modes: Vec<String>,
    /// Optional push notification configuration to attach upon task creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_push_notification_config: Option<TaskPushNotificationConfig>,
    /// Maximum number of recent history messages to return (`0` omits history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_length: Option<i32>,
    /// If `true`, return immediately after creating the task instead of waiting for a terminal or
    /// interrupted state.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub return_immediately: bool,
}

/// Request payload for `SendMessage` and `SendStreamingMessage` (`lf.a2a.v1.SendMessageRequest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Message being sent to the agent.
    pub message: Message,
    /// Optional configuration controlling execution mode, history length, and push notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<SendMessageConfiguration>,
    /// Optional request metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

/// Union response returned by `SendMessage` (`lf.a2a.v1.SendMessageResponse`).
#[derive(Debug, Clone, PartialEq)]
pub enum SendMessageResponse {
    /// Task created or updated by the message.
    Task(Task),
    /// Direct agent message response without creating a tracked task.
    Message(Message),
}

impl Serialize for SendMessageResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Task(task) => map.serialize_entry("task", task)?,
            Self::Message(message) => map.serialize_entry("message", message)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SendMessageResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawSendMessageResponse {
            task: Option<Task>,
            message: Option<Message>,
        }

        let raw = RawSendMessageResponse::deserialize(deserializer)?;
        match (raw.task, raw.message) {
            (Some(task), None) => Ok(Self::Task(task)),
            (None, Some(message)) => Ok(Self::Message(message)),
            (Some(_), Some(_)) => Err(de::Error::custom(
                "SendMessageResponse must contain only one of 'task' or 'message'",
            )),
            (None, None) => Err(de::Error::custom(
                "SendMessageResponse must contain either 'task' or 'message'",
            )),
        }
    }
}

/// Streaming event union emitted by `SendStreamingMessage`, `SubscribeToTask`, and webhooks
/// (`lf.a2a.v1.StreamResponse`).
#[derive(Debug, Clone, PartialEq)]
pub enum StreamResponse {
    /// Full task snapshot.
    Task(Task),
    /// Direct message response.
    Message(Message),
    /// Incremental task status update event.
    StatusUpdate(TaskStatusUpdateEvent),
    /// Incremental artifact chunk event.
    ArtifactUpdate(TaskArtifactUpdateEvent),
}

impl Serialize for StreamResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Task(task) => map.serialize_entry("task", task)?,
            Self::Message(message) => map.serialize_entry("message", message)?,
            Self::StatusUpdate(event) => map.serialize_entry("statusUpdate", event)?,
            Self::ArtifactUpdate(event) => map.serialize_entry("artifactUpdate", event)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for StreamResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawStreamResponse {
            task: Option<Task>,
            message: Option<Message>,
            status_update: Option<TaskStatusUpdateEvent>,
            artifact_update: Option<TaskArtifactUpdateEvent>,
        }

        let raw = RawStreamResponse::deserialize(deserializer)?;
        let mut found: Option<Self> = None;

        let mut set_variant = |candidate: Self| -> Result<(), D::Error> {
            if found.is_some() {
                return Err(de::Error::custom(
                    "StreamResponse must contain exactly one payload variant",
                ));
            }
            found = Some(candidate);
            Ok(())
        };

        if let Some(val) = raw.task {
            set_variant(Self::Task(val))?;
        }
        if let Some(val) = raw.message {
            set_variant(Self::Message(val))?;
        }
        if let Some(val) = raw.status_update {
            set_variant(Self::StatusUpdate(val))?;
        }
        if let Some(val) = raw.artifact_update {
            set_variant(Self::ArtifactUpdate(val))?;
        }

        found.ok_or_else(|| {
            de::Error::custom(
                "StreamResponse must contain one of task, message, statusUpdate, or artifactUpdate",
            )
        })
    }
}

/// Request payload for `GetTask` (`lf.a2a.v1.GetTaskRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTaskRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Resource ID of the task to retrieve.
    pub id: TaskId,
    /// Maximum number of recent history messages to return (`0` omits history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_length: Option<i32>,
}

/// Request payload for `ListTasks` (`lf.a2a.v1.ListTasksRequest`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTasksRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Optional context ID filter.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub context_id: Option<ContextId>,
    /// Optional current status state filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskState>,
    /// Maximum number of tasks to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<i32>,
    /// Opaque cursor returned as `nextPageToken` by a previous `ListTasks` call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    /// Maximum number of recent history messages per returned task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_length: Option<i32>,
    /// Return only tasks whose status timestamp is greater than or equal to this value.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub status_timestamp_after: Option<Timestamp>,
    /// Whether to include task artifacts in the response (defaults to `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_artifacts: Option<bool>,
}

/// Response payload for `ListTasks` (`lf.a2a.v1.ListTasksResponse`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTasksResponse {
    /// Matching tasks sorted by status timestamp descending.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tasks: Vec<Task>,
    /// Cursor token for the next page, or `""` on the final page (always present per Section 3.1.4).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub next_page_token: String,
    /// Effective page size used for this response.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub page_size: i32,
    /// Total matching tasks accessible to the caller prior to pagination.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub total_size: i32,
}

/// Request payload for `CancelTask` (`lf.a2a.v1.CancelTaskRequest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelTaskRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Resource ID of the task to cancel.
    pub id: TaskId,
    /// Optional request metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataMap>,
}

/// Request payload for `SubscribeToTask` (`lf.a2a.v1.SubscribeToTaskRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeToTaskRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Resource ID of the task to subscribe to.
    pub id: TaskId,
}

/// Request payload for `GetTaskPushNotificationConfig`
/// (`lf.a2a.v1.GetTaskPushNotificationConfigRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTaskPushNotificationConfigRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Parent task resource ID.
    pub task_id: TaskId,
    /// Resource ID of the push notification configuration.
    pub id: PushConfigId,
}

/// Request payload for `ListTaskPushNotificationConfigs`
/// (`lf.a2a.v1.ListTaskPushNotificationConfigsRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTaskPushNotificationConfigsRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Parent task resource ID.
    pub task_id: TaskId,
    /// Optional maximum number of configurations to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<i32>,
    /// Optional cursor token from a prior response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
}

/// Response payload for `ListTaskPushNotificationConfigs`
/// (`lf.a2a.v1.ListTaskPushNotificationConfigsResponse`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTaskPushNotificationConfigsResponse {
    /// Push notification configurations registered for the task.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub configs: Vec<TaskPushNotificationConfig>,
    /// Next page token, or empty string when exhausted.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub next_page_token: String,
}

/// Request payload for `DeleteTaskPushNotificationConfig`
/// (`lf.a2a.v1.DeleteTaskPushNotificationConfigRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteTaskPushNotificationConfigRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
    /// Parent task resource ID.
    pub task_id: TaskId,
    /// Resource ID of the push notification configuration to delete.
    pub id: PushConfigId,
}

/// Request payload for `GetExtendedAgentCard` (`lf.a2a.v1.GetExtendedAgentCardRequest`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetExtendedAgentCardRequest {
    /// Optional opaque tenant routing identifier.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<TenantId>,
}
