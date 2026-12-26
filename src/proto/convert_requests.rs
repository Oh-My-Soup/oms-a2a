//! Bidirectional protobuf wire conversions for A2A v1.0.1 operation request and response types.

use crate::{
    error::A2aError,
    model::{
        CancelTaskRequest, ContextId, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, Message, PushConfigId, SendMessageConfiguration,
        SendMessageRequest, SendMessageResponse, StreamResponse, SubscribeToTaskRequest, Task,
        TaskArtifactUpdateEvent, TaskId, TaskPushNotificationConfig, TaskState,
        TaskStatusUpdateEvent, Timestamp,
    },
    proto::{
        convert_core::{
            codec_err, non_empty_opt, opt_str_owned, parse_opt_tenant, task_state_from_i32,
        },
        messages::{
            ProtoCancelTaskRequest, ProtoDeleteTaskPushNotificationConfigRequest,
            ProtoGetExtendedAgentCardRequest, ProtoGetTaskPushNotificationConfigRequest,
            ProtoGetTaskRequest, ProtoListTaskPushNotificationConfigsRequest,
            ProtoListTaskPushNotificationConfigsResponse, ProtoListTasksRequest,
            ProtoListTasksResponse, ProtoMessage, ProtoSendMessageConfiguration,
            ProtoSendMessageRequest, ProtoSendMessageResponse, ProtoSendMessageResponsePayload,
            ProtoStreamResponse, ProtoStreamResponsePayload, ProtoSubscribeToTaskRequest,
            ProtoTask, ProtoTaskArtifactUpdateEvent, ProtoTaskPushNotificationConfig,
            ProtoTaskState, ProtoTaskStatusUpdateEvent,
        },
        well_known::{ProtoTimestamp, metadata_to_proto_struct, proto_struct_to_metadata},
    },
};

impl TryFrom<&SendMessageRequest> for ProtoSendMessageRequest {
    type Error = A2aError;

    fn try_from(req: &SendMessageRequest) -> Result<Self, Self::Error> {
        let configuration = req
            .configuration
            .as_ref()
            .map(|cfg| ProtoSendMessageConfiguration {
                accepted_output_modes: cfg.accepted_output_modes.clone(),
                task_push_notification_config: cfg
                    .task_push_notification_config
                    .as_ref()
                    .map(ProtoTaskPushNotificationConfig::from),
                history_length: cfg.history_length,
                return_immediately: cfg.return_immediately,
            });
        let metadata = req
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            message: Some(ProtoMessage::try_from(&req.message)?),
            configuration,
            metadata,
        })
    }
}

impl TryFrom<ProtoSendMessageRequest> for SendMessageRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoSendMessageRequest) -> Result<Self, Self::Error> {
        let tenant = parse_opt_tenant(proto.tenant)?;
        let message = proto
            .message
            .ok_or_else(|| codec_err("ProtoSendMessageRequest.message is required"))
            .and_then(Message::try_from)?;
        let configuration = proto
            .configuration
            .map(|cfg| {
                Ok::<_, A2aError>(SendMessageConfiguration {
                    accepted_output_modes: cfg.accepted_output_modes,
                    task_push_notification_config: cfg
                        .task_push_notification_config
                        .map(TaskPushNotificationConfig::try_from)
                        .transpose()?,
                    history_length: cfg.history_length,
                    return_immediately: cfg.return_immediately,
                })
            })
            .transpose()?;
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            tenant,
            message,
            configuration,
            metadata,
        })
    }
}

impl TryFrom<&SendMessageResponse> for ProtoSendMessageResponse {
    type Error = A2aError;

    fn try_from(resp: &SendMessageResponse) -> Result<Self, Self::Error> {
        let payload = match resp {
            SendMessageResponse::Task(task) => {
                ProtoSendMessageResponsePayload::Task(ProtoTask::try_from(task)?)
            }
            SendMessageResponse::Message(msg) => {
                ProtoSendMessageResponsePayload::Message(ProtoMessage::try_from(msg)?)
            }
        };
        Ok(Self {
            payload: Some(payload),
        })
    }
}

impl TryFrom<ProtoSendMessageResponse> for SendMessageResponse {
    type Error = A2aError;

    fn try_from(proto: ProtoSendMessageResponse) -> Result<Self, Self::Error> {
        match proto
            .payload
            .ok_or_else(|| codec_err("ProtoSendMessageResponse.payload oneof must be set"))?
        {
            ProtoSendMessageResponsePayload::Task(task) => Ok(Self::Task(Task::try_from(task)?)),
            ProtoSendMessageResponsePayload::Message(msg) => {
                Ok(Self::Message(Message::try_from(msg)?))
            }
        }
    }
}

impl TryFrom<&StreamResponse> for ProtoStreamResponse {
    type Error = A2aError;

    fn try_from(resp: &StreamResponse) -> Result<Self, Self::Error> {
        let payload = match resp {
            StreamResponse::Task(task) => {
                ProtoStreamResponsePayload::Task(ProtoTask::try_from(task)?)
            }
            StreamResponse::Message(msg) => {
                ProtoStreamResponsePayload::Message(ProtoMessage::try_from(msg)?)
            }
            StreamResponse::StatusUpdate(event) => ProtoStreamResponsePayload::StatusUpdate(
                ProtoTaskStatusUpdateEvent::try_from(event)?,
            ),
            StreamResponse::ArtifactUpdate(event) => ProtoStreamResponsePayload::ArtifactUpdate(
                ProtoTaskArtifactUpdateEvent::try_from(event)?,
            ),
        };
        Ok(Self {
            payload: Some(payload),
        })
    }
}

impl TryFrom<ProtoStreamResponse> for StreamResponse {
    type Error = A2aError;

    fn try_from(proto: ProtoStreamResponse) -> Result<Self, Self::Error> {
        match proto
            .payload
            .ok_or_else(|| codec_err("ProtoStreamResponse.payload oneof must be set"))?
        {
            ProtoStreamResponsePayload::Task(task) => Ok(Self::Task(Task::try_from(task)?)),
            ProtoStreamResponsePayload::Message(msg) => Ok(Self::Message(Message::try_from(msg)?)),
            ProtoStreamResponsePayload::StatusUpdate(event) => {
                Ok(Self::StatusUpdate(TaskStatusUpdateEvent::try_from(event)?))
            }
            ProtoStreamResponsePayload::ArtifactUpdate(event) => Ok(Self::ArtifactUpdate(
                TaskArtifactUpdateEvent::try_from(event)?,
            )),
        }
    }
}

impl From<&GetTaskRequest> for ProtoGetTaskRequest {
    fn from(req: &GetTaskRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            id: req.id.as_str().to_owned(),
            history_length: req.history_length,
        }
    }
}

impl TryFrom<ProtoGetTaskRequest> for GetTaskRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoGetTaskRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            id: TaskId::new(proto.id).map_err(|err| codec_err(err.to_string()))?,
            history_length: proto.history_length,
        })
    }
}

impl From<&ListTasksRequest> for ProtoListTasksRequest {
    fn from(req: &ListTasksRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            context_id: opt_str_owned(req.context_id.as_ref()),
            status: ProtoTaskState::from(req.status.unwrap_or(TaskState::Unspecified)) as i32,
            page_size: req.page_size,
            page_token: req.page_token.clone().unwrap_or_default(),
            history_length: req.history_length,
            status_timestamp_after: req.status_timestamp_after.map(ProtoTimestamp::from),
            include_artifacts: req.include_artifacts,
        }
    }
}

impl TryFrom<ProtoListTasksRequest> for ListTasksRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoListTasksRequest) -> Result<Self, Self::Error> {
        let state = task_state_from_i32(proto.status)?;
        let status = if state == TaskState::Unspecified {
            None
        } else {
            Some(state)
        };
        let context_id = if proto.context_id.is_empty() {
            None
        } else {
            Some(ContextId::new(proto.context_id).map_err(|err| codec_err(err.to_string()))?)
        };
        let status_timestamp_after = proto
            .status_timestamp_after
            .map(|ts| Timestamp::try_from(ts).map_err(|err| codec_err(err.to_string())))
            .transpose()?;
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            context_id,
            status,
            page_size: proto.page_size,
            page_token: non_empty_opt(proto.page_token),
            history_length: proto.history_length,
            status_timestamp_after,
            include_artifacts: proto.include_artifacts,
        })
    }
}

impl TryFrom<&ListTasksResponse> for ProtoListTasksResponse {
    type Error = A2aError;

    fn try_from(resp: &ListTasksResponse) -> Result<Self, Self::Error> {
        let tasks = resp
            .tasks
            .iter()
            .map(ProtoTask::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            tasks,
            next_page_token: resp.next_page_token.clone(),
            page_size: resp.page_size,
            total_size: resp.total_size,
        })
    }
}

impl TryFrom<ProtoListTasksResponse> for ListTasksResponse {
    type Error = A2aError;

    fn try_from(proto: ProtoListTasksResponse) -> Result<Self, Self::Error> {
        let tasks = proto
            .tasks
            .into_iter()
            .map(Task::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            tasks,
            next_page_token: proto.next_page_token,
            page_size: proto.page_size,
            total_size: proto.total_size,
        })
    }
}

impl TryFrom<&CancelTaskRequest> for ProtoCancelTaskRequest {
    type Error = A2aError;

    fn try_from(req: &CancelTaskRequest) -> Result<Self, Self::Error> {
        let metadata = req
            .metadata
            .as_ref()
            .map(metadata_to_proto_struct)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            id: req.id.as_str().to_owned(),
            metadata,
        })
    }
}

impl TryFrom<ProtoCancelTaskRequest> for CancelTaskRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoCancelTaskRequest) -> Result<Self, Self::Error> {
        let metadata = proto
            .metadata
            .as_ref()
            .map(proto_struct_to_metadata)
            .transpose()
            .map_err(codec_err)?;
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            id: TaskId::new(proto.id).map_err(|err| codec_err(err.to_string()))?,
            metadata,
        })
    }
}

impl From<&SubscribeToTaskRequest> for ProtoSubscribeToTaskRequest {
    fn from(req: &SubscribeToTaskRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            id: req.id.as_str().to_owned(),
        }
    }
}

impl TryFrom<ProtoSubscribeToTaskRequest> for SubscribeToTaskRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoSubscribeToTaskRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            id: TaskId::new(proto.id).map_err(|err| codec_err(err.to_string()))?,
        })
    }
}

impl From<&GetTaskPushNotificationConfigRequest> for ProtoGetTaskPushNotificationConfigRequest {
    fn from(req: &GetTaskPushNotificationConfigRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            task_id: req.task_id.as_str().to_owned(),
            id: req.id.as_str().to_owned(),
        }
    }
}

impl TryFrom<ProtoGetTaskPushNotificationConfigRequest> for GetTaskPushNotificationConfigRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoGetTaskPushNotificationConfigRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            task_id: TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?,
            id: PushConfigId::new(proto.id).map_err(|err| codec_err(err.to_string()))?,
        })
    }
}

impl From<&DeleteTaskPushNotificationConfigRequest>
    for ProtoDeleteTaskPushNotificationConfigRequest
{
    fn from(req: &DeleteTaskPushNotificationConfigRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
            task_id: req.task_id.as_str().to_owned(),
            id: req.id.as_str().to_owned(),
        }
    }
}

impl TryFrom<ProtoDeleteTaskPushNotificationConfigRequest>
    for DeleteTaskPushNotificationConfigRequest
{
    type Error = A2aError;

    fn try_from(proto: ProtoDeleteTaskPushNotificationConfigRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            task_id: TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?,
            id: PushConfigId::new(proto.id).map_err(|err| codec_err(err.to_string()))?,
        })
    }
}

impl From<&ListTaskPushNotificationConfigsRequest> for ProtoListTaskPushNotificationConfigsRequest {
    fn from(req: &ListTaskPushNotificationConfigsRequest) -> Self {
        Self {
            task_id: req.task_id.as_str().to_owned(),
            page_size: req.page_size.unwrap_or(0),
            page_token: req.page_token.clone().unwrap_or_default(),
            tenant: opt_str_owned(req.tenant.as_ref()),
        }
    }
}

impl TryFrom<ProtoListTaskPushNotificationConfigsRequest>
    for ListTaskPushNotificationConfigsRequest
{
    type Error = A2aError;

    fn try_from(proto: ProtoListTaskPushNotificationConfigsRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
            task_id: TaskId::new(proto.task_id).map_err(|err| codec_err(err.to_string()))?,
            page_size: if proto.page_size == 0 {
                None
            } else {
                Some(proto.page_size)
            },
            page_token: non_empty_opt(proto.page_token),
        })
    }
}

impl From<&ListTaskPushNotificationConfigsResponse>
    for ProtoListTaskPushNotificationConfigsResponse
{
    fn from(resp: &ListTaskPushNotificationConfigsResponse) -> Self {
        Self {
            configs: resp
                .configs
                .iter()
                .map(ProtoTaskPushNotificationConfig::from)
                .collect(),
            next_page_token: resp.next_page_token.clone(),
        }
    }
}

impl TryFrom<ProtoListTaskPushNotificationConfigsResponse>
    for ListTaskPushNotificationConfigsResponse
{
    type Error = A2aError;

    fn try_from(proto: ProtoListTaskPushNotificationConfigsResponse) -> Result<Self, Self::Error> {
        let configs = proto
            .configs
            .into_iter()
            .map(TaskPushNotificationConfig::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            configs,
            next_page_token: proto.next_page_token,
        })
    }
}

impl From<&GetExtendedAgentCardRequest> for ProtoGetExtendedAgentCardRequest {
    fn from(req: &GetExtendedAgentCardRequest) -> Self {
        Self {
            tenant: opt_str_owned(req.tenant.as_ref()),
        }
    }
}

impl TryFrom<ProtoGetExtendedAgentCardRequest> for GetExtendedAgentCardRequest {
    type Error = A2aError;

    fn try_from(proto: ProtoGetExtendedAgentCardRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tenant: parse_opt_tenant(proto.tenant)?,
        })
    }
}
