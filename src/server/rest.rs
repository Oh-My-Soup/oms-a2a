//! HTTP+JSON/REST protocol binding server handler supporting all 11 A2A v1.0.1 routes both with
//! and without `/{tenant}` prefix, camelCase query parameters, SSE streaming, and
//! `google.rpc.Status` JSON error responses (Section 11).

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode, header};
use percent_encoding::percent_decode_str;
use serde::Deserialize;

use crate::{
    HEADER_A2A_EXTENSIONS, MEDIA_TYPE_A2A_JSON,
    auth::is_authenticated_caller,
    error::{A2aError, FieldViolation},
    model::{
        CancelTaskRequest, ContextId, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTasksRequest, MetadataMap, PushConfigId,
        SendMessageRequest, SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TaskState,
        TenantId, Timestamp, serde_helpers::deserialize_opt_id,
    },
    net_policy::{
        activated_extensions_header, negotiate_a2a_version, parse_a2a_extensions_headers,
    },
    runtime::CallerIdentity,
    server::{
        ServerState,
        sse::{ChannelBody, spawn_sse_response},
        validate_server_push_url,
    },
};

/// Matched HTTP+JSON/REST A2A operation and extracted path parameters.
#[derive(Debug, Clone)]
pub(crate) enum RestRoute {
    SendMessage {
        tenant: Option<TenantId>,
    },
    SendStreamingMessage {
        tenant: Option<TenantId>,
    },
    GetTask {
        tenant: Option<TenantId>,
        task_id: TaskId,
    },
    ListTasks {
        tenant: Option<TenantId>,
    },
    CancelTask {
        tenant: Option<TenantId>,
        task_id: TaskId,
    },
    SubscribeToTask {
        tenant: Option<TenantId>,
        task_id: TaskId,
    },
    CreatePushConfig {
        tenant: Option<TenantId>,
        task_id: TaskId,
    },
    GetPushConfig {
        tenant: Option<TenantId>,
        task_id: TaskId,
        config_id: PushConfigId,
    },
    ListPushConfigs {
        tenant: Option<TenantId>,
        task_id: TaskId,
    },
    DeletePushConfig {
        tenant: Option<TenantId>,
        task_id: TaskId,
        config_id: PushConfigId,
    },
    GetExtendedAgentCard {
        tenant: Option<TenantId>,
    },
}

/// Match an incoming HTTP `(method, path)` against the 11 canonical HTTP+JSON/REST routes (with
/// and without `/{tenant}` prefix).
///
/// Returns `Ok(None)` when the path does not correspond to a REST route, `Ok(Some(route))` when
/// matched, or `Err(A2aError)` when a matched route carries an invalid path identifier.
pub(crate) fn match_rest_route(
    method: &Method,
    path: &str,
    rest_prefix: &str,
) -> Result<Option<RestRoute>, A2aError> {
    let prefix = rest_prefix.trim_end_matches('/');
    let stripped = if prefix.is_empty() {
        path
    } else if let Some(rest) = path.strip_prefix(prefix) {
        if rest.is_empty() || rest.starts_with('/') {
            rest
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };

    let raw_segments: Vec<&str> = stripped
        .trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();

    if raw_segments.is_empty() {
        return Ok(None);
    }

    // Try matching without tenant prefix first, then with leading `{tenant}` segment.
    if let Some(route) = match_segments(method, None, &raw_segments)? {
        return Ok(Some(route));
    }

    if let Some((first, tail)) = raw_segments.split_first() {
        if !tail.is_empty()
            && !matches!(
                *first,
                ".well-known" | "tasks" | "message:send" | "message:stream" | "extendedAgentCard"
            )
        {
            let tenant_decoded = decode_segment(first, "tenant")?;
            let tenant = TenantId::new(tenant_decoded)?;
            if let Some(route) = match_segments(method, Some(tenant), tail)? {
                return Ok(Some(route));
            }
        }
    }

    Ok(None)
}

fn match_segments(
    method: &Method,
    tenant: Option<TenantId>,
    segments: &[&str],
) -> Result<Option<RestRoute>, A2aError> {
    match segments {
        ["message:send"] if *method == Method::POST => Ok(Some(RestRoute::SendMessage { tenant })),
        ["message:stream"] if *method == Method::POST => {
            Ok(Some(RestRoute::SendStreamingMessage { tenant }))
        }
        ["extendedAgentCard"] if *method == Method::GET => {
            Ok(Some(RestRoute::GetExtendedAgentCard { tenant }))
        }
        ["tasks"] if *method == Method::GET => Ok(Some(RestRoute::ListTasks { tenant })),
        ["tasks", id_segment] => {
            if let Some(raw_id) = id_segment.strip_suffix(":cancel") {
                if *method == Method::POST {
                    let task_id = TaskId::new(decode_segment(raw_id, "id")?)?;
                    return Ok(Some(RestRoute::CancelTask { tenant, task_id }));
                }
            } else if let Some(raw_id) = id_segment.strip_suffix(":subscribe") {
                if *method == Method::POST || *method == Method::GET {
                    let task_id = TaskId::new(decode_segment(raw_id, "id")?)?;
                    return Ok(Some(RestRoute::SubscribeToTask { tenant, task_id }));
                }
            } else if *method == Method::GET {
                let task_id = TaskId::new(decode_segment(id_segment, "id")?)?;
                return Ok(Some(RestRoute::GetTask { tenant, task_id }));
            }
            Ok(None)
        }
        ["tasks", raw_task_id, "pushNotificationConfigs"] => {
            let task_id = TaskId::new(decode_segment(raw_task_id, "taskId")?)?;
            if *method == Method::POST {
                Ok(Some(RestRoute::CreatePushConfig { tenant, task_id }))
            } else if *method == Method::GET {
                Ok(Some(RestRoute::ListPushConfigs { tenant, task_id }))
            } else {
                Ok(None)
            }
        }
        [
            "tasks",
            raw_task_id,
            "pushNotificationConfigs",
            raw_config_id,
        ] => {
            let task_id = TaskId::new(decode_segment(raw_task_id, "taskId")?)?;
            let config_id = PushConfigId::new(decode_segment(raw_config_id, "id")?)?;
            if *method == Method::GET {
                Ok(Some(RestRoute::GetPushConfig {
                    tenant,
                    task_id,
                    config_id,
                }))
            } else if *method == Method::DELETE {
                Ok(Some(RestRoute::DeletePushConfig {
                    tenant,
                    task_id,
                    config_id,
                }))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Dispatch an authenticated HTTP+JSON/REST request against [`crate::runtime::TaskRuntime`].
pub(crate) async fn handle_rest_request(
    state: &Arc<ServerState>,
    caller: &CallerIdentity,
    route: RestRoute,
    headers: &HeaderMap,
    query: Option<&str>,
    body: Bytes,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    if let Err(err) = negotiate_a2a_version(headers, query, &state.config.supported_versions) {
        return http_error_response(&err, hsts_value);
    }

    let requested_extensions = match parse_a2a_extensions_headers(headers) {
        Ok(exts) => exts,
        Err(err) => return http_error_response(&err, hsts_value),
    };
    if let Err(err) = state
        .runtime
        .validate_required_extensions(&requested_extensions)
    {
        return http_error_response(&err, hsts_value);
    }
    let activated_ext =
        activated_extensions_header(state.runtime.agent_card(), &requested_extensions);
    let activated_ext_ref = activated_ext.as_deref();

    match route {
        RestRoute::SendMessage { tenant } => {
            match parse_and_validate_send_request(state, headers, &body, tenant).await {
                Ok(req) => match state.runtime.send_message(caller, req).await {
                    Ok(resp) => http_json_ok(&resp, hsts_value, activated_ext_ref),
                    Err(err) => http_error_response(&err, hsts_value),
                },
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::SendStreamingMessage { tenant } => {
            match parse_and_validate_send_request(state, headers, &body, tenant).await {
                Ok(req) => match state.runtime.send_streaming_message(caller, req) {
                    Ok(stream) => build_rest_sse_stream(stream, hsts_value, activated_ext_ref),
                    Err(err) => http_error_response(&err, hsts_value),
                },
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::GetTask { tenant, task_id } => {
            let req = match parse_get_task_query(query, tenant, task_id) {
                Ok(req) => req,
                Err(err) => return http_error_response(&err, hsts_value),
            };
            match state.runtime.get_task(caller, &req) {
                Ok(task) => http_json_ok(&task, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::ListTasks { tenant } => {
            let req = match parse_list_tasks_query(query, tenant) {
                Ok(req) => req,
                Err(err) => return http_error_response(&err, hsts_value),
            };
            match state.runtime.list_tasks(caller, &req) {
                Ok(resp) => http_json_ok(&resp, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::CancelTask { tenant, task_id } => {
            let req = match parse_cancel_body(headers, &body, tenant, task_id) {
                Ok(req) => req,
                Err(err) => return http_error_response(&err, hsts_value),
            };
            match state.runtime.cancel_task(caller, req).await {
                Ok(task) => http_json_ok(&task, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::SubscribeToTask { tenant, task_id } => {
            let req = SubscribeToTaskRequest {
                tenant,
                id: task_id,
            };
            match state.runtime.subscribe_to_task(caller, &req) {
                Ok(stream) => build_rest_sse_stream(stream, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::CreatePushConfig { tenant, task_id } => {
            if let Err(err) = check_rest_json_content_type(headers) {
                return http_error_response(&err, hsts_value);
            }
            let mut cfg: TaskPushNotificationConfig = match serde_json::from_slice(&body) {
                Ok(cfg) => cfg,
                Err(err) => {
                    return http_error_response(
                        &A2aError::invalid_field(
                            "body",
                            format!("invalid TaskPushNotificationConfig JSON: {err}"),
                        ),
                        hsts_value,
                    );
                }
            };
            if let Err(err) = merge_tenant(&mut cfg.tenant, tenant) {
                return http_error_response(&err, hsts_value);
            }
            if let Some(body_task_id) = &cfg.task_id {
                if body_task_id != &task_id {
                    return http_error_response(
                        &A2aError::invalid_field(
                            "taskId",
                            "body taskId does not match URL path taskId",
                        ),
                        hsts_value,
                    );
                }
            }
            cfg.task_id = Some(task_id);
            if let Err(err) = validate_server_push_url(state, &cfg.url).await {
                return http_error_response(&err, hsts_value);
            }
            match state.runtime.create_push_notification_config(caller, cfg) {
                Ok(created) => http_json_ok(&created, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::GetPushConfig {
            tenant,
            task_id,
            config_id,
        } => {
            let req = GetTaskPushNotificationConfigRequest {
                tenant,
                task_id,
                id: config_id,
            };
            match state.runtime.get_push_notification_config(caller, &req) {
                Ok(cfg) => http_json_ok(&cfg, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::ListPushConfigs { tenant, task_id } => {
            let req = match parse_list_push_query(query, tenant, task_id) {
                Ok(req) => req,
                Err(err) => return http_error_response(&err, hsts_value),
            };
            match state.runtime.list_push_notification_configs(caller, &req) {
                Ok(resp) => http_json_ok(&resp, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::DeletePushConfig {
            tenant,
            task_id,
            config_id,
        } => {
            let req = DeleteTaskPushNotificationConfigRequest {
                tenant,
                task_id,
                id: config_id,
            };
            match state.runtime.delete_push_notification_config(caller, &req) {
                Ok(()) => http_json_ok(&serde_json::json!({}), hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
        RestRoute::GetExtendedAgentCard { tenant } => {
            if !is_authenticated_caller(caller) {
                let err = A2aError::Unauthenticated {
                    message: "GetExtendedAgentCard requires authenticated credentials".to_owned(),
                    challenge: state.authenticator.www_authenticate_challenge(),
                };
                return http_error_response(&err, hsts_value);
            }
            let req = GetExtendedAgentCardRequest { tenant };
            match state.runtime.get_extended_agent_card(caller, &req) {
                Ok(card) => http_json_ok(&card, hsts_value, activated_ext_ref),
                Err(err) => http_error_response(&err, hsts_value),
            }
        }
    }
}

async fn parse_and_validate_send_request(
    state: &ServerState,
    headers: &HeaderMap,
    body: &Bytes,
    path_tenant: Option<TenantId>,
) -> Result<SendMessageRequest, A2aError> {
    check_rest_json_content_type(headers)?;
    let mut req: SendMessageRequest = serde_json::from_slice(body).map_err(|err| {
        A2aError::invalid_field("body", format!("invalid SendMessageRequest JSON: {err}"))
    })?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    if let Some(push_cfg) = req
        .configuration
        .as_ref()
        .and_then(|cfg| cfg.task_push_notification_config.as_ref())
    {
        validate_server_push_url(state, &push_cfg.url).await?;
    }
    Ok(req)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelTaskBody {
    #[serde(default, deserialize_with = "deserialize_opt_id")]
    tenant: Option<TenantId>,
    #[serde(default)]
    metadata: Option<MetadataMap>,
}

fn parse_cancel_body(
    headers: &HeaderMap,
    body: &Bytes,
    path_tenant: Option<TenantId>,
    task_id: TaskId,
) -> Result<CancelTaskRequest, A2aError> {
    if body.is_empty() {
        return Ok(CancelTaskRequest {
            tenant: path_tenant,
            id: task_id,
            metadata: None,
        });
    }
    check_rest_json_content_type(headers)?;
    let mut parsed: CancelTaskBody = serde_json::from_slice(body).map_err(|err| {
        A2aError::invalid_field("body", format!("invalid CancelTaskRequest JSON: {err}"))
    })?;
    merge_tenant(&mut parsed.tenant, path_tenant)?;
    Ok(CancelTaskRequest {
        tenant: parsed.tenant,
        id: task_id,
        metadata: parsed.metadata,
    })
}

fn parse_get_task_query(
    query: Option<&str>,
    tenant: Option<TenantId>,
    task_id: TaskId,
) -> Result<GetTaskRequest, A2aError> {
    let mut history_length = None;
    if let Some(raw_query) = query {
        for (key, val) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if key == "historyLength" {
                let parsed = val.parse::<i32>().map_err(|_| {
                    A2aError::invalid_field(
                        "historyLength",
                        format!("invalid integer for historyLength: `{val}`"),
                    )
                })?;
                history_length = Some(parsed);
            }
        }
    }
    Ok(GetTaskRequest {
        tenant,
        id: task_id,
        history_length,
    })
}

fn parse_list_tasks_query(
    query: Option<&str>,
    tenant: Option<TenantId>,
) -> Result<ListTasksRequest, A2aError> {
    let mut req = ListTasksRequest {
        tenant,
        ..ListTasksRequest::default()
    };
    let mut violations = Vec::new();

    if let Some(raw_query) = query {
        for (key, val) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            match key.as_ref() {
                "contextId" if !val.is_empty() => match ContextId::new(val.as_ref()) {
                    Ok(cid) => req.context_id = Some(cid),
                    Err(err) => violations.push(FieldViolation::new("contextId", err.to_string())),
                },
                "status" if !val.is_empty() => match TaskState::from_proto_name(val.as_ref()) {
                    Some(state) => req.status = Some(state),
                    None => violations.push(FieldViolation::new(
                        "status",
                        format!("Invalid status value `{val}`"),
                    )),
                },
                "pageSize" if !val.is_empty() => match val.parse::<i32>() {
                    Ok(size) => req.page_size = Some(size),
                    Err(_) => violations.push(FieldViolation::new(
                        "pageSize",
                        format!("Invalid integer `{val}`"),
                    )),
                },
                "pageToken" if !val.is_empty() => {
                    req.page_token = Some(val.into_owned());
                }
                "historyLength" if !val.is_empty() => match val.parse::<i32>() {
                    Ok(len) => req.history_length = Some(len),
                    Err(_) => violations.push(FieldViolation::new(
                        "historyLength",
                        format!("Invalid integer `{val}`"),
                    )),
                },
                "statusTimestampAfter" if !val.is_empty() => {
                    match Timestamp::parse_iso8601_utc(val.as_ref()) {
                        Ok(ts) => req.status_timestamp_after = Some(ts),
                        Err(err) => violations
                            .push(FieldViolation::new("statusTimestampAfter", err.to_string())),
                    }
                }
                "includeArtifacts" if !val.is_empty() => match val.as_ref() {
                    "true" => req.include_artifacts = Some(true),
                    "false" => req.include_artifacts = Some(false),
                    _ => violations.push(FieldViolation::new(
                        "includeArtifacts",
                        format!("Invalid boolean `{val}` (expected `true` or `false`)"),
                    )),
                },
                _ => {}
            }
        }
    }

    if !violations.is_empty() {
        return Err(A2aError::invalid_params(
            "Invalid query parameters",
            violations,
        ));
    }
    Ok(req)
}

fn parse_list_push_query(
    query: Option<&str>,
    tenant: Option<TenantId>,
    task_id: TaskId,
) -> Result<ListTaskPushNotificationConfigsRequest, A2aError> {
    let mut page_size = None;
    let mut page_token = None;
    if let Some(raw_query) = query {
        for (key, val) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if key == "pageSize" && !val.is_empty() {
                page_size = Some(val.parse::<i32>().map_err(|_| {
                    A2aError::invalid_field("pageSize", format!("invalid integer `{val}`"))
                })?);
            } else if key == "pageToken" && !val.is_empty() {
                page_token = Some(val.into_owned());
            }
        }
    }
    Ok(ListTaskPushNotificationConfigsRequest {
        tenant,
        task_id,
        page_size,
        page_token,
    })
}

fn build_rest_sse_stream(
    stream: crate::runtime::TaskStream,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    spawn_sse_response(
        stream,
        |event| {
            serde_json::to_string(&event)
                .map_err(|err| A2aError::codec(format!("failed serializing REST SSE event: {err}")))
        },
        |err| {
            let body = err.to_http_error().body;
            serde_json::to_string(&body).unwrap_or_else(|_| {
                r#"{"error":{"code":500,"status":"INTERNAL","message":"stream error"}}"#.to_owned()
            })
        },
        hsts_value,
        activated_extensions,
    )
}

fn http_json_ok<T: serde::Serialize>(
    value: &T,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, MEDIA_TYPE_A2A_JSON);
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    if let Some(exts) = activated_extensions {
        builder = builder.header(HEADER_A2A_EXTENSIONS, exts);
    }
    builder
        .body(ChannelBody::from_bytes(bytes))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

/// Format an [`A2aError`] as an HTTP+JSON/REST `google.rpc.Status` response (Section 11.6).
pub(crate) fn http_error_response(
    err: &A2aError,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    let mapped = err.to_http_error();
    let bytes = serde_json::to_vec(&mapped.body).unwrap_or_default();
    let mut builder = Response::builder()
        .status(mapped.status)
        .header(header::CONTENT_TYPE, MEDIA_TYPE_A2A_JSON);
    if let Some(www_auth) = mapped.www_authenticate {
        builder = builder.header(header::WWW_AUTHENTICATE, www_auth);
    }
    if let Some(retry_after) = mapped.retry_after_secs {
        builder = builder.header(header::RETRY_AFTER, retry_after.to_string());
    }
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    builder
        .body(ChannelBody::from_bytes(bytes))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

fn check_rest_json_content_type(headers: &HeaderMap) -> Result<(), A2aError> {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return Ok(());
    };
    let Ok(text) = raw.to_str() else {
        return Err(A2aError::content_type_not_supported("<non-ascii>"));
    };
    let media = text.split(';').next().map_or(text, str::trim);
    if media.eq_ignore_ascii_case(MEDIA_TYPE_A2A_JSON)
        || media.eq_ignore_ascii_case("application/json")
    {
        Ok(())
    } else {
        Err(A2aError::content_type_not_supported(media))
    }
}

fn decode_segment(raw: &str, field: &'static str) -> Result<String, A2aError> {
    percent_decode_str(raw)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| A2aError::invalid_field(field, "path segment contains invalid UTF-8"))
}

fn merge_tenant(
    target: &mut Option<TenantId>,
    path_tenant: Option<TenantId>,
) -> Result<(), A2aError> {
    if let Some(from_path) = path_tenant {
        match target {
            Some(existing) if existing != &from_path => {
                return Err(A2aError::invalid_field(
                    "tenant",
                    "request body tenant does not match URL path tenant",
                ));
            }
            Some(_) => {}
            None => *target = Some(from_path),
        }
    }
    Ok(())
}
