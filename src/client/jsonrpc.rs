//! JSON-RPC 2.0 protocol binding client supporting all 11 A2A v1.0.1 operations, v0.3.0
//! legacy interoperability, and SSE streaming (`SendStreamingMessage`, `SubscribeToTask`).

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::{HeaderValue, Method, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    client::{A2aClient, ClientEventStream, SelectedInterface, sse::SseEventReader},
    compat::{
        A2aMethod, ProtocolVersion, V03AgentCard, V03MessageSendParams, V03StreamEvent, V03Task,
        V03TaskPushNotificationConfig, v03_card_to_v1, v03_send_response_to_v1,
    },
    error::{A2aError, JsonRpcErrorObject},
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, SecretString, SendMessageRequest, SendMessageResponse,
        StreamResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig,
    },
    net_policy::UrlPurpose,
    transport::TransportRequest,
};

static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize)]
struct JsonRpcOutboundRequest<'a, P: Serialize> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<P>,
}

#[derive(Deserialize)]
struct JsonRpcInboundEnvelope {
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<JsonRpcErrorObject>,
}

pub(crate) async fn send_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<SendMessageResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = V03MessageSendParams::try_from(&req)?;
        let val: V03StreamEvent = call_unary(
            client,
            iface,
            A2aMethod::SendMessage.v03_name().unwrap_or("message/send"),
            Some(&params),
        )
        .await?;
        v03_send_response_to_v1(val)
    } else {
        call_unary(client, iface, A2aMethod::SendMessage.v1_name(), Some(&req)).await
    }
}

pub(crate) async fn send_streaming_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<ClientEventStream, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = V03MessageSendParams::try_from(&req)?;
        open_sse_stream(
            client,
            iface,
            A2aMethod::SendStreamingMessage
                .v03_name()
                .unwrap_or("message/stream"),
            Some(&params),
            true,
        )
        .await
    } else {
        open_sse_stream(
            client,
            iface,
            A2aMethod::SendStreamingMessage.v1_name(),
            Some(&req),
            false,
        )
        .await
    }
}

pub(crate) async fn get_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskRequest,
) -> Result<Task, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let v03: V03Task = call_unary(
            client,
            iface,
            A2aMethod::GetTask.v03_name().unwrap_or("tasks/get"),
            Some(&req),
        )
        .await?;
        Task::try_from(v03)
    } else {
        call_unary(client, iface, A2aMethod::GetTask.v1_name(), Some(&req)).await
    }
}

pub(crate) async fn list_tasks(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTasksRequest,
) -> Result<ListTasksResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    call_unary(client, iface, A2aMethod::ListTasks.v1_name(), Some(&req)).await
}

pub(crate) async fn cancel_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: CancelTaskRequest,
) -> Result<Task, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let v03: V03Task = call_unary(
            client,
            iface,
            A2aMethod::CancelTask.v03_name().unwrap_or("tasks/cancel"),
            Some(&req),
        )
        .await?;
        Task::try_from(v03)
    } else {
        call_unary(client, iface, A2aMethod::CancelTask.v1_name(), Some(&req)).await
    }
}

pub(crate) async fn subscribe_to_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SubscribeToTaskRequest,
) -> Result<ClientEventStream, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        open_sse_stream(
            client,
            iface,
            A2aMethod::SubscribeToTask
                .v03_name()
                .unwrap_or("tasks/resubscribe"),
            Some(&req),
            true,
        )
        .await
    } else {
        open_sse_stream(
            client,
            iface,
            A2aMethod::SubscribeToTask.v1_name(),
            Some(&req),
            false,
        )
        .await
    }
}

pub(crate) async fn create_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut cfg: TaskPushNotificationConfig,
) -> Result<TaskPushNotificationConfig, A2aError> {
    if cfg.tenant.is_none() {
        cfg.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = V03TaskPushNotificationConfig::try_from(&cfg)?;
        let resp: V03TaskPushNotificationConfig = call_unary(
            client,
            iface,
            A2aMethod::CreateTaskPushNotificationConfig
                .v03_name()
                .unwrap_or("tasks/pushNotificationConfig/set"),
            Some(&params),
        )
        .await?;
        TaskPushNotificationConfig::try_from(resp)
    } else {
        call_unary(
            client,
            iface,
            A2aMethod::CreateTaskPushNotificationConfig.v1_name(),
            Some(&cfg),
        )
        .await
    }
}

pub(crate) async fn get_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskPushNotificationConfigRequest,
) -> Result<TaskPushNotificationConfig, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = serde_json::json!({
            "id": req.task_id,
            "pushNotificationConfigId": req.id,
        });
        let resp: V03TaskPushNotificationConfig = call_unary(
            client,
            iface,
            A2aMethod::GetTaskPushNotificationConfig
                .v03_name()
                .unwrap_or("tasks/pushNotificationConfig/get"),
            Some(&params),
        )
        .await?;
        TaskPushNotificationConfig::try_from(resp)
    } else {
        call_unary(
            client,
            iface,
            A2aMethod::GetTaskPushNotificationConfig.v1_name(),
            Some(&req),
        )
        .await
    }
}

pub(crate) async fn list_push_configs(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTaskPushNotificationConfigsRequest,
) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = serde_json::json!({ "id": req.task_id });
        let resp: Vec<V03TaskPushNotificationConfig> = call_unary(
            client,
            iface,
            A2aMethod::ListTaskPushNotificationConfigs
                .v03_name()
                .unwrap_or("tasks/pushNotificationConfig/list"),
            Some(&params),
        )
        .await?;
        let configs = resp
            .into_iter()
            .map(TaskPushNotificationConfig::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ListTaskPushNotificationConfigsResponse {
            configs,
            next_page_token: String::new(),
        })
    } else {
        call_unary(
            client,
            iface,
            A2aMethod::ListTaskPushNotificationConfigs.v1_name(),
            Some(&req),
        )
        .await
    }
}

pub(crate) async fn delete_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: DeleteTaskPushNotificationConfigRequest,
) -> Result<(), A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let params = serde_json::json!({
            "id": req.task_id,
            "pushNotificationConfigId": req.id,
        });
        let _val: serde_json::Value = call_unary(
            client,
            iface,
            A2aMethod::DeleteTaskPushNotificationConfig
                .v03_name()
                .unwrap_or("tasks/pushNotificationConfig/delete"),
            Some(&params),
        )
        .await?;
        Ok(())
    } else {
        let _val: serde_json::Value = call_unary(
            client,
            iface,
            A2aMethod::DeleteTaskPushNotificationConfig.v1_name(),
            Some(&req),
        )
        .await?;
        Ok(())
    }
}

pub(crate) async fn get_extended_agent_card(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetExtendedAgentCardRequest,
) -> Result<AgentCard, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    if iface.protocol_version == ProtocolVersion::V0_3 {
        let v03: V03AgentCard = call_unary(
            client,
            iface,
            A2aMethod::GetExtendedAgentCard
                .v03_name()
                .unwrap_or("agent/getAuthenticatedExtendedCard"),
            Some(&req),
        )
        .await?;
        v03_card_to_v1(v03)
    } else {
        call_unary(
            client,
            iface,
            A2aMethod::GetExtendedAgentCard.v1_name(),
            Some(&req),
        )
        .await
    }
}

async fn call_unary<P: Serialize, R: DeserializeOwned>(
    client: &A2aClient,
    iface: &SelectedInterface,
    method_name: &str,
    params: Option<&P>,
) -> Result<R, A2aError> {
    let rpc_id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
    let payload = JsonRpcOutboundRequest {
        jsonrpc: "2.0",
        id: rpc_id,
        method: method_name,
        params,
    };
    let body =
        Bytes::from(serde_json::to_vec(&payload).map_err(|err| {
            A2aError::codec(format!("failed serializing JSON-RPC request: {err}"))
        })?);

    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), &iface.url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();

    let resp = client
        .http_client()
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &applied.url,
            purpose: UrlPurpose::A2aEndpoint,
            headers,
            body,
            redirect_mode: Some(client.config().redirect_mode),
            timeout: None,
            extra_sensitive_headers: &applied.sensitive_headers,
            secrets_to_scrub: &secret_refs,
        })
        .await?;

    let envelope: JsonRpcInboundEnvelope = serde_json::from_slice(&resp.body).map_err(|err| {
        if resp.status == http::StatusCode::UNAUTHORIZED {
            return A2aError::Unauthenticated {
                message: "JSON-RPC server returned 401 Unauthorized".to_owned(),
                challenge: None,
            };
        }
        if resp.status == http::StatusCode::FORBIDDEN {
            return A2aError::PermissionDenied {
                message: "JSON-RPC server returned 403 Forbidden".to_owned(),
                required_scope: None,
            };
        }
        if resp.status == http::StatusCode::TOO_MANY_REQUESTS {
            return A2aError::RateLimited {
                message: "JSON-RPC server returned 429 Too Many Requests".to_owned(),
                retry_after_secs: None,
            };
        }
        A2aError::invalid_agent_response(format!("invalid JSON-RPC response body: {err}"))
    })?;

    if let Some(rpc_err) = envelope.error {
        return Err(A2aError::from_jsonrpc_error(&rpc_err));
    }

    let result_val = envelope.result.unwrap_or(serde_json::Value::Null);
    serde_json::from_value(result_val).map_err(|err| {
        A2aError::invalid_agent_response(format!(
            "failed deserializing JSON-RPC `{method_name}` result: {err}"
        ))
    })
}

async fn open_sse_stream<P: Serialize>(
    client: &A2aClient,
    iface: &SelectedInterface,
    method_name: &str,
    params: Option<&P>,
    use_v03_wire: bool,
) -> Result<ClientEventStream, A2aError> {
    let rpc_id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
    let payload = JsonRpcOutboundRequest {
        jsonrpc: "2.0",
        id: rpc_id,
        method: method_name,
        params,
    };
    let body = Bytes::from(serde_json::to_vec(&payload).map_err(|err| {
        A2aError::codec(format!(
            "failed serializing JSON-RPC streaming request: {err}"
        ))
    })?);

    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("text/event-stream, application/json"),
    );

    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), &iface.url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();

    let streamed = client
        .http_client()
        .send_streaming(TransportRequest {
            method: Method::POST,
            url: &applied.url,
            purpose: UrlPurpose::A2aEndpoint,
            headers,
            body,
            redirect_mode: None,
            timeout: None,
            extra_sensitive_headers: &applied.sensitive_headers,
            secrets_to_scrub: &secret_refs,
        })
        .await?;

    let is_sse = streamed
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|val| val.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

    if !is_sse || !streamed.status.is_success() {
        let crate::transport::StreamingHttpResponse {
            body: err_body,
            driver: _driver,
            ..
        } = streamed;
        let bytes =
            crate::transport::collect_bounded_body(err_body, client.config().max_response_bytes)
                .await?;
        if let Ok(env) = serde_json::from_slice::<JsonRpcInboundEnvelope>(&bytes) {
            if let Some(rpc_err) = env.error {
                return Err(A2aError::from_jsonrpc_error(&rpc_err));
            }
        }
        return Err(A2aError::invalid_agent_response(
            "expected text/event-stream response for JSON-RPC streaming call",
        ));
    }

    let reader = SseEventReader::new(streamed, client.config().max_stream_frame_bytes);
    Ok(ClientEventStream::from_jsonrpc_sse(
        reader,
        use_v03_wire,
        client.config().max_stream_events,
    ))
}

/// Decode one JSON-RPC SSE `data` frame into a canonical [`StreamResponse`].
pub(crate) fn decode_jsonrpc_sse_frame(
    data: &str,
    use_v03_wire: bool,
) -> Result<StreamResponse, A2aError> {
    let envelope: JsonRpcInboundEnvelope = serde_json::from_str(data).map_err(|err| {
        A2aError::invalid_agent_response(format!("invalid JSON-RPC SSE frame JSON: {err}"))
    })?;
    if let Some(rpc_err) = envelope.error {
        return Err(A2aError::from_jsonrpc_error(&rpc_err));
    }
    let result_val = envelope.result.ok_or_else(|| {
        A2aError::invalid_agent_response("JSON-RPC SSE frame missing `result` or `error`")
    })?;
    if use_v03_wire {
        let v03: V03StreamEvent = serde_json::from_value(result_val).map_err(|err| {
            A2aError::invalid_agent_response(format!("invalid v0.3 SSE event payload: {err}"))
        })?;
        StreamResponse::try_from(v03)
    } else {
        serde_json::from_value(result_val).map_err(|err| {
            A2aError::invalid_agent_response(format!("invalid StreamResponse SSE payload: {err}"))
        })
    }
}
