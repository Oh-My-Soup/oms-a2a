//! HTTP+JSON/REST protocol binding client supporting all 11 A2A v1.0.1 operations, multi-tenant
//! `/{tenant}` path prefixing, camelCase query parameters, `application/a2a+json`, `google.rpc.Status`
//! error parsing, and SSE streaming (Section 11).

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    MEDIA_TYPE_A2A_JSON,
    client::{A2aClient, ClientEventStream, SelectedInterface, sse::SseEventReader},
    error::{A2aError, HttpErrorBody},
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, SecretString, SendMessageRequest, SendMessageResponse,
        StreamResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig, TenantId,
    },
    net_policy::UrlPurpose,
    transport::TransportRequest,
};

pub(crate) async fn send_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<SendMessageResponse, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let url = build_rest_url(&iface.url, tenant.as_ref(), "message:send", &[]);
    request_json(client, iface, Method::POST, &url, Some(&req)).await
}

pub(crate) async fn send_streaming_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<ClientEventStream, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let url = build_rest_url(&iface.url, tenant.as_ref(), "message:stream", &[]);
    open_rest_sse(client, iface, Method::POST, &url, Some(&req)).await
}

pub(crate) async fn get_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskRequest,
) -> Result<Task, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let mut query = Vec::new();
    if let Some(len) = req.history_length {
        query.push(("historyLength", len.to_string()));
    }
    let path = format!("tasks/{}", encode_segment(req.id.as_str()));
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &query);
    request_json::<(), Task>(client, iface, Method::GET, &url, None).await
}

pub(crate) async fn list_tasks(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTasksRequest,
) -> Result<ListTasksResponse, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let mut query = Vec::new();
    if let Some(cid) = &req.context_id {
        query.push(("contextId", cid.as_str().to_owned()));
    }
    if let Some(state) = req.status {
        query.push(("status", state.as_proto_name().to_owned()));
    }
    if let Some(size) = req.page_size {
        query.push(("pageSize", size.to_string()));
    }
    if let Some(token) = &req.page_token {
        if !token.is_empty() {
            query.push(("pageToken", token.clone()));
        }
    }
    if let Some(len) = req.history_length {
        query.push(("historyLength", len.to_string()));
    }
    if let Some(after) = req.status_timestamp_after {
        query.push(("statusTimestampAfter", after.to_iso8601_utc()));
    }
    if let Some(inc) = req.include_artifacts {
        query.push(("includeArtifacts", inc.to_string()));
    }
    let url = build_rest_url(&iface.url, tenant.as_ref(), "tasks", &query);
    request_json::<(), ListTasksResponse>(client, iface, Method::GET, &url, None).await
}

pub(crate) async fn cancel_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: CancelTaskRequest,
) -> Result<Task, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let path = format!("tasks/{}:cancel", encode_segment(req.id.as_str()));
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &[]);
    let body = serde_json::json!({
        "metadata": req.metadata,
    });
    request_json(client, iface, Method::POST, &url, Some(&body)).await
}

pub(crate) async fn subscribe_to_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SubscribeToTaskRequest,
) -> Result<ClientEventStream, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let path = format!("tasks/{}:subscribe", encode_segment(req.id.as_str()));
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &[]);
    open_rest_sse::<()>(client, iface, Method::POST, &url, None).await
}

pub(crate) async fn create_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut cfg: TaskPushNotificationConfig,
) -> Result<TaskPushNotificationConfig, A2aError> {
    let task_id = cfg.task_id.clone().ok_or_else(|| {
        A2aError::invalid_field("taskId", "TaskPushNotificationConfig.taskId is required")
    })?;
    let tenant = resolve_tenant(&mut cfg.tenant, iface.tenant.as_ref());
    let path = format!(
        "tasks/{}/pushNotificationConfigs",
        encode_segment(task_id.as_str())
    );
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &[]);
    request_json(client, iface, Method::POST, &url, Some(&cfg)).await
}

pub(crate) async fn get_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskPushNotificationConfigRequest,
) -> Result<TaskPushNotificationConfig, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let path = format!(
        "tasks/{}/pushNotificationConfigs/{}",
        encode_segment(req.task_id.as_str()),
        encode_segment(req.id.as_str())
    );
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &[]);
    request_json::<(), TaskPushNotificationConfig>(client, iface, Method::GET, &url, None).await
}

pub(crate) async fn list_push_configs(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTaskPushNotificationConfigsRequest,
) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let mut query = Vec::new();
    if let Some(size) = req.page_size {
        query.push(("pageSize", size.to_string()));
    }
    if let Some(token) = &req.page_token {
        if !token.is_empty() {
            query.push(("pageToken", token.clone()));
        }
    }
    let path = format!(
        "tasks/{}/pushNotificationConfigs",
        encode_segment(req.task_id.as_str())
    );
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &query);
    request_json::<(), ListTaskPushNotificationConfigsResponse>(
        client,
        iface,
        Method::GET,
        &url,
        None,
    )
    .await
}

pub(crate) async fn delete_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: DeleteTaskPushNotificationConfigRequest,
) -> Result<(), A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let path = format!(
        "tasks/{}/pushNotificationConfigs/{}",
        encode_segment(req.task_id.as_str()),
        encode_segment(req.id.as_str())
    );
    let url = build_rest_url(&iface.url, tenant.as_ref(), &path, &[]);
    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static(MEDIA_TYPE_A2A_JSON),
    );
    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), &url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();
    let resp = client
        .http_client()
        .send_buffered(TransportRequest {
            method: Method::DELETE,
            url: &applied.url,
            purpose: UrlPurpose::A2aEndpoint,
            headers,
            body: Bytes::new(),
            redirect_mode: Some(client.config().redirect_mode),
            timeout: None,
            extra_sensitive_headers: &applied.sensitive_headers,
            secrets_to_scrub: &secret_refs,
        })
        .await?;
    if resp.status.is_success() {
        Ok(())
    } else {
        Err(decode_http_error(resp.status, &resp.body))
    }
}

pub(crate) async fn get_extended_agent_card(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetExtendedAgentCardRequest,
) -> Result<AgentCard, A2aError> {
    let tenant = resolve_tenant(&mut req.tenant, iface.tenant.as_ref());
    let url = build_rest_url(&iface.url, tenant.as_ref(), "extendedAgentCard", &[]);
    request_json::<(), AgentCard>(client, iface, Method::GET, &url, None).await
}

async fn request_json<B: Serialize, R: DeserializeOwned>(
    client: &A2aClient,
    iface: &SelectedInterface,
    method: Method,
    url: &str,
    body_obj: Option<&B>,
) -> Result<R, A2aError> {
    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/a2a+json, application/json"),
    );
    let body = match body_obj {
        Some(obj) => {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(MEDIA_TYPE_A2A_JSON),
            );
            Bytes::from(serde_json::to_vec(obj).map_err(|err| {
                A2aError::codec(format!("failed serializing HTTP+JSON request: {err}"))
            })?)
        }
        None => Bytes::new(),
    };

    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();

    let resp = client
        .http_client()
        .send_buffered(TransportRequest {
            method,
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

    if !resp.status.is_success() {
        return Err(decode_http_error(resp.status, &resp.body));
    }

    serde_json::from_slice(&resp.body).map_err(|err| {
        A2aError::invalid_agent_response(format!("invalid HTTP+JSON response body: {err}"))
    })
}

async fn open_rest_sse<B: Serialize>(
    client: &A2aClient,
    iface: &SelectedInterface,
    method: Method,
    url: &str,
    body_obj: Option<&B>,
) -> Result<ClientEventStream, A2aError> {
    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("text/event-stream, application/a2a+json"),
    );
    let body = match body_obj {
        Some(obj) => {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(MEDIA_TYPE_A2A_JSON),
            );
            Bytes::from(serde_json::to_vec(obj).map_err(|err| {
                A2aError::codec(format!(
                    "failed serializing HTTP+JSON stream request: {err}"
                ))
            })?)
        }
        None => Bytes::new(),
    };

    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();

    let streamed = client
        .http_client()
        .send_streaming(TransportRequest {
            method,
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

    if !streamed.status.is_success() {
        let status = streamed.status;
        let crate::transport::StreamingHttpResponse {
            body: err_body,
            driver: _driver,
            ..
        } = streamed;
        let bytes =
            crate::transport::collect_bounded_body(err_body, client.config().max_response_bytes)
                .await?;
        return Err(decode_http_error(status, &bytes));
    }

    let reader = SseEventReader::new(streamed, client.config().max_stream_frame_bytes);
    Ok(ClientEventStream::from_rest_sse(
        reader,
        client.config().max_stream_events,
    ))
}

/// Decode a single HTTP+JSON SSE `data` frame into a canonical [`StreamResponse`].
pub(crate) fn decode_rest_sse_frame(data: &str) -> Result<StreamResponse, A2aError> {
    if let Ok(event) = serde_json::from_str::<StreamResponse>(data) {
        return Ok(event);
    }
    if let Ok(err_body) = serde_json::from_str::<HttpErrorBody>(data) {
        return Err(A2aError::from_http_error(&err_body));
    }
    Err(A2aError::invalid_agent_response(
        "HTTP+JSON SSE frame is neither a valid StreamResponse nor an error payload",
    ))
}

fn decode_http_error(status: StatusCode, body: &[u8]) -> A2aError {
    if let Ok(parsed) = serde_json::from_slice::<HttpErrorBody>(body) {
        return A2aError::from_http_error(&parsed);
    }
    match status {
        StatusCode::UNAUTHORIZED => A2aError::Unauthenticated {
            message: "HTTP+JSON server returned 401 Unauthorized".to_owned(),
            challenge: None,
        },
        StatusCode::FORBIDDEN => A2aError::PermissionDenied {
            message: "HTTP+JSON server returned 403 Forbidden".to_owned(),
            required_scope: None,
        },
        StatusCode::NOT_FOUND => A2aError::TaskNotFound {
            message: "HTTP+JSON resource not found".to_owned(),
            metadata: std::collections::BTreeMap::new(),
        },
        StatusCode::TOO_MANY_REQUESTS => A2aError::RateLimited {
            message: "HTTP+JSON server returned 429 Too Many Requests".to_owned(),
            retry_after_secs: None,
        },
        StatusCode::PAYLOAD_TOO_LARGE => A2aError::PayloadTooLarge {
            message: "HTTP+JSON payload too large".to_owned(),
            limit_bytes: 0,
        },
        _ => A2aError::Internal {
            message: format!("HTTP+JSON server returned HTTP {}", status.as_u16()),
        },
    }
}

fn resolve_tenant(
    req_tenant: &mut Option<TenantId>,
    iface_tenant: Option<&TenantId>,
) -> Option<TenantId> {
    if req_tenant.is_none() {
        *req_tenant = iface_tenant.cloned();
    }
    req_tenant.clone()
}

fn build_rest_url(
    base: &str,
    tenant: Option<&TenantId>,
    rel_path: &str,
    query: &[(&str, String)],
) -> String {
    let trimmed_base = base.trim_end_matches('/');
    let mut url = match tenant {
        Some(tid) => format!(
            "{trimmed_base}/{}/{}",
            encode_segment(tid.as_str()),
            rel_path.trim_start_matches('/')
        ),
        None => format!("{trimmed_base}/{}", rel_path.trim_start_matches('/')),
    };
    if !query.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (key, val) in query {
            ser.append_pair(key, val);
        }
        url.push('?');
        url.push_str(&ser.finish());
    }
    url
}

fn encode_segment(segment: &str) -> String {
    utf8_percent_encode(segment, NON_ALPHANUMERIC).to_string()
}
