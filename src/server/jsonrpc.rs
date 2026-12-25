//! JSON-RPC 2.0 protocol binding server handler supporting all 11 A2A v1.0.1 methods AND all 10
//! A2A v0.3.0 legacy method aliases, SSE streaming, version/extension negotiation, and canonical
//! error mapping (Section 9 & Appendix A).

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    HEADER_A2A_EXTENSIONS,
    auth::is_authenticated_caller,
    compat::{
        A2aMethod, ProtocolVersion, V03MessageSendParams, V03StreamEvent, V03Task,
        V03TaskPushNotificationConfig, v1_card_to_v03, v1_send_response_to_v03,
    },
    error::{A2aError, JsonRpcErrorObject},
    model::{
        CancelTaskRequest, DeleteTaskPushNotificationConfigRequest, GetExtendedAgentCardRequest,
        GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTasksRequest, PushConfigId, SendMessageRequest,
        SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TenantId,
        serde_helpers::deserialize_opt_id,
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

#[derive(Deserialize)]
struct RawJsonRpcRequest {
    jsonrpc: Option<String>,
    #[serde(default)]
    id: serde_json::Value,
    method: Option<String>,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct JsonRpcSuccessEnvelope<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: &'a serde_json::Value,
    result: T,
}

#[derive(Serialize)]
struct JsonRpcErrorEnvelope<'a> {
    jsonrpc: &'static str,
    id: &'a serde_json::Value,
    error: JsonRpcErrorObject,
}

/// Dispatch a parsed-body HTTP `POST` request targeting the JSON-RPC 2.0 endpoint.
pub(crate) async fn handle_jsonrpc_request(
    state: &Arc<ServerState>,
    caller: &CallerIdentity,
    headers: &HeaderMap,
    query: Option<&str>,
    path_tenant: Option<TenantId>,
    body: Bytes,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    if let Err(err) = check_json_content_type(headers) {
        return jsonrpc_error_response(&serde_json::Value::Null, &err, hsts_value);
    }

    let raw_req: RawJsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            let parse_err = A2aError::JsonParse {
                message: format!("Invalid JSON payload: {err}"),
            };
            return jsonrpc_error_response(&serde_json::Value::Null, &parse_err, hsts_value);
        }
    };

    let req_id = raw_req.id;
    if !(req_id.is_null() || req_id.is_string() || req_id.is_number()) {
        let err = A2aError::InvalidRequest {
            message: "JSON-RPC `id` must be a string, number, or null".to_owned(),
        };
        return jsonrpc_error_response(&serde_json::Value::Null, &err, hsts_value);
    }

    if raw_req.jsonrpc.as_deref() != Some("2.0") {
        let err = A2aError::InvalidRequest {
            message: "JSON-RPC request must set `jsonrpc` to \"2.0\"".to_owned(),
        };
        return jsonrpc_error_response(&req_id, &err, hsts_value);
    }

    let Some(method_name) = raw_req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    else {
        let err = A2aError::InvalidRequest {
            message: "JSON-RPC request missing non-empty `method`".to_owned(),
        };
        return jsonrpc_error_response(&req_id, &err, hsts_value);
    };

    let (method, method_version) = match A2aMethod::parse_any_version(method_name) {
        Ok(pair) => pair,
        Err(err) => return jsonrpc_error_response(&req_id, &err, hsts_value),
    };

    let negotiated_version =
        match negotiate_a2a_version(headers, query, &state.config.supported_versions) {
            Ok(ver) => ver,
            Err(err) => return jsonrpc_error_response(&req_id, &err, hsts_value),
        };

    if !state.config.supported_versions.contains(&method_version) {
        let supported: Vec<String> = state
            .config
            .supported_versions
            .iter()
            .map(|ver| ver.as_str().to_owned())
            .collect();
        let err = A2aError::version_not_supported(method_version.as_str(), supported);
        return jsonrpc_error_response(&req_id, &err, hsts_value);
    }

    if method_version != negotiated_version {
        let err = A2aError::MethodNotFound {
            method: format!(
                "{method_name} (requires A2A-Version {method_version}, negotiated {negotiated_version})"
            ),
        };
        return jsonrpc_error_response(&req_id, &err, hsts_value);
    }

    let requested_extensions = match parse_a2a_extensions_headers(headers) {
        Ok(exts) => exts,
        Err(err) => return jsonrpc_error_response(&req_id, &err, hsts_value),
    };
    if let Err(err) = state
        .runtime
        .validate_required_extensions(&requested_extensions)
    {
        return jsonrpc_error_response(&req_id, &err, hsts_value);
    }
    let activated_ext =
        activated_extensions_header(state.runtime.agent_card(), &requested_extensions);
    let activated_ext_ref = activated_ext.as_deref();

    let use_v03_wire = negotiated_version == ProtocolVersion::V0_3;
    let params = raw_req
        .params
        .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));

    match method {
        A2aMethod::SendMessage => {
            match dispatch_send_message(state, caller, params, path_tenant, use_v03_wire).await {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::SendStreamingMessage => {
            match prepare_send_message_request(state, params, path_tenant, use_v03_wire).await {
                Ok(req) => match state.runtime.send_streaming_message(caller, req) {
                    Ok(stream) => build_jsonrpc_sse_stream(
                        req_id,
                        stream,
                        use_v03_wire,
                        hsts_value,
                        activated_ext_ref,
                    ),
                    Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
                },
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::GetTask => {
            match dispatch_get_task(state, caller, params, path_tenant, use_v03_wire) {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::ListTasks => match dispatch_list_tasks(state, caller, params, path_tenant) {
            Ok(result) => jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref),
            Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
        },
        A2aMethod::CancelTask => {
            match dispatch_cancel_task(state, caller, params, path_tenant, use_v03_wire).await {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::SubscribeToTask => {
            match parse_subscribe_request(params, path_tenant)
                .and_then(|req| state.runtime.subscribe_to_task(caller, &req))
            {
                Ok(stream) => build_jsonrpc_sse_stream(
                    req_id,
                    stream,
                    use_v03_wire,
                    hsts_value,
                    activated_ext_ref,
                ),
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::CreateTaskPushNotificationConfig => {
            match dispatch_create_push_config(state, caller, params, path_tenant, use_v03_wire)
                .await
            {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::GetTaskPushNotificationConfig => {
            match dispatch_get_push_config(state, caller, params, path_tenant, use_v03_wire) {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::ListTaskPushNotificationConfigs => {
            match dispatch_list_push_configs(state, caller, params, path_tenant, use_v03_wire) {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::DeleteTaskPushNotificationConfig => {
            match dispatch_delete_push_config(state, caller, params, path_tenant, use_v03_wire) {
                Ok(()) => jsonrpc_success_response(
                    &req_id,
                    &serde_json::Value::Null,
                    hsts_value,
                    activated_ext_ref,
                ),
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
        A2aMethod::GetExtendedAgentCard => {
            match dispatch_get_extended_card(state, caller, params, path_tenant, use_v03_wire) {
                Ok(result) => {
                    jsonrpc_success_response(&req_id, &result, hsts_value, activated_ext_ref)
                }
                Err(err) => jsonrpc_error_response(&req_id, &err, hsts_value),
            }
        }
    }
}

async fn prepare_send_message_request(
    state: &ServerState,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<SendMessageRequest, A2aError> {
    let mut req: SendMessageRequest = if use_v03_wire {
        serde_json::from_value::<V03MessageSendParams>(params.clone())
            .map_err(|err| A2aError::invalid_field("params", format!("invalid v0.3 params: {err}")))
            .and_then(SendMessageRequest::try_from)
            .or_else(|_| {
                serde_json::from_value::<SendMessageRequest>(params).map_err(|err| {
                    A2aError::invalid_field("params", format!("invalid SendMessage params: {err}"))
                })
            })?
    } else {
        serde_json::from_value(params).map_err(|err| {
            A2aError::invalid_field("params", format!("invalid SendMessage params: {err}"))
        })?
    };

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

async fn dispatch_send_message(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let req = prepare_send_message_request(state, params, path_tenant, use_v03_wire).await?;
    let resp = state.runtime.send_message(caller, req).await?;
    if use_v03_wire {
        let v03 = v1_send_response_to_v03(&resp)?;
        to_json_value(&v03)
    } else {
        to_json_value(&resp)
    }
}

fn dispatch_get_task(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let mut req: GetTaskRequest = serde_json::from_value(params).map_err(|err| {
        A2aError::invalid_field("params", format!("invalid GetTask params: {err}"))
    })?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    let task = state.runtime.get_task(caller, &req)?;
    if use_v03_wire {
        let v03 = V03Task::try_from(&task)?;
        to_json_value(&v03)
    } else {
        to_json_value(&task)
    }
}

fn dispatch_list_tasks(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
) -> Result<serde_json::Value, A2aError> {
    let mut req: ListTasksRequest = serde_json::from_value(params).map_err(|err| {
        A2aError::invalid_field("params", format!("invalid ListTasks params: {err}"))
    })?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    let resp = state.runtime.list_tasks(caller, &req)?;
    to_json_value(&resp)
}

async fn dispatch_cancel_task(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let mut req: CancelTaskRequest = serde_json::from_value(params).map_err(|err| {
        A2aError::invalid_field("params", format!("invalid CancelTask params: {err}"))
    })?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    let task = state.runtime.cancel_task(caller, req).await?;
    if use_v03_wire {
        let v03 = V03Task::try_from(&task)?;
        to_json_value(&v03)
    } else {
        to_json_value(&task)
    }
}

fn parse_subscribe_request(
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
) -> Result<SubscribeToTaskRequest, A2aError> {
    let mut req: SubscribeToTaskRequest = serde_json::from_value(params).map_err(|err| {
        A2aError::invalid_field("params", format!("invalid SubscribeToTask params: {err}"))
    })?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    Ok(req)
}

async fn dispatch_create_push_config(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let mut cfg: TaskPushNotificationConfig = if use_v03_wire {
        serde_json::from_value::<V03TaskPushNotificationConfig>(params.clone())
            .map_err(|err| {
                A2aError::invalid_field("params", format!("invalid v0.3 push config: {err}"))
            })
            .and_then(TaskPushNotificationConfig::try_from)
            .or_else(|_| {
                serde_json::from_value::<TaskPushNotificationConfig>(params).map_err(|err| {
                    A2aError::invalid_field("params", format!("invalid push config params: {err}"))
                })
            })?
    } else {
        serde_json::from_value(params).map_err(|err| {
            A2aError::invalid_field("params", format!("invalid push config params: {err}"))
        })?
    };

    merge_tenant(&mut cfg.tenant, path_tenant)?;
    validate_server_push_url(state, &cfg.url).await?;
    let created = state.runtime.create_push_notification_config(caller, cfg)?;
    if use_v03_wire {
        let v03 = V03TaskPushNotificationConfig::try_from(&created)?;
        to_json_value(&v03)
    } else {
        to_json_value(&created)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V03GetOrDeletePushParams {
    id: TaskId,
    #[serde(default, deserialize_with = "deserialize_opt_id")]
    push_notification_config_id: Option<PushConfigId>,
}

fn dispatch_get_push_config(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let mut req = parse_get_push_params(params, use_v03_wire)?;
    merge_tenant(&mut req.tenant, path_tenant)?;
    let cfg = state.runtime.get_push_notification_config(caller, &req)?;
    if use_v03_wire {
        let v03 = V03TaskPushNotificationConfig::try_from(&cfg)?;
        to_json_value(&v03)
    } else {
        to_json_value(&cfg)
    }
}

fn parse_get_push_params(
    params: serde_json::Value,
    use_v03_wire: bool,
) -> Result<GetTaskPushNotificationConfigRequest, A2aError> {
    if use_v03_wire {
        if let Ok(v03) = serde_json::from_value::<V03GetOrDeletePushParams>(params.clone()) {
            if let Some(config_id) = v03.push_notification_config_id {
                return Ok(GetTaskPushNotificationConfigRequest {
                    tenant: None,
                    task_id: v03.id,
                    id: config_id,
                });
            }
        }
    }
    serde_json::from_value(params).map_err(|err| {
        A2aError::invalid_field(
            "params",
            format!("invalid GetTaskPushNotificationConfig params: {err}"),
        )
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V03ListPushParams {
    id: TaskId,
}

fn dispatch_list_push_configs(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    let mut req: ListTaskPushNotificationConfigsRequest =
        if use_v03_wire && params.get("taskId").is_none() && params.get("id").is_some() {
            let v03: V03ListPushParams = serde_json::from_value(params).map_err(|err| {
                A2aError::invalid_field("params", format!("invalid v0.3 list push params: {err}"))
            })?;
            ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: v03.id,
                page_size: None,
                page_token: None,
            }
        } else {
            serde_json::from_value(params).map_err(|err| {
                A2aError::invalid_field(
                    "params",
                    format!("invalid ListTaskPushNotificationConfigs params: {err}"),
                )
            })?
        };
    merge_tenant(&mut req.tenant, path_tenant)?;
    let resp = state.runtime.list_push_notification_configs(caller, &req)?;
    if use_v03_wire {
        let converted: Vec<V03TaskPushNotificationConfig> = resp
            .configs
            .iter()
            .map(V03TaskPushNotificationConfig::try_from)
            .collect::<Result<_, _>>()?;
        to_json_value(&converted)
    } else {
        to_json_value(&resp)
    }
}

fn dispatch_delete_push_config(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<(), A2aError> {
    let mut req: DeleteTaskPushNotificationConfigRequest = if use_v03_wire {
        if let Ok(v03) = serde_json::from_value::<V03GetOrDeletePushParams>(params.clone()) {
            if let Some(config_id) = v03.push_notification_config_id {
                DeleteTaskPushNotificationConfigRequest {
                    tenant: None,
                    task_id: v03.id,
                    id: config_id,
                }
            } else {
                serde_json::from_value(params).map_err(|err| {
                    A2aError::invalid_field(
                        "params",
                        format!("invalid DeleteTaskPushNotificationConfig params: {err}"),
                    )
                })?
            }
        } else {
            serde_json::from_value(params).map_err(|err| {
                A2aError::invalid_field(
                    "params",
                    format!("invalid DeleteTaskPushNotificationConfig params: {err}"),
                )
            })?
        }
    } else {
        serde_json::from_value(params).map_err(|err| {
            A2aError::invalid_field(
                "params",
                format!("invalid DeleteTaskPushNotificationConfig params: {err}"),
            )
        })?
    };
    merge_tenant(&mut req.tenant, path_tenant)?;
    state.runtime.delete_push_notification_config(caller, &req)
}

fn dispatch_get_extended_card(
    state: &ServerState,
    caller: &CallerIdentity,
    params: serde_json::Value,
    path_tenant: Option<TenantId>,
    use_v03_wire: bool,
) -> Result<serde_json::Value, A2aError> {
    if !is_authenticated_caller(caller) {
        return Err(A2aError::Unauthenticated {
            message: "GetExtendedAgentCard requires authenticated credentials".to_owned(),
            challenge: state.authenticator.www_authenticate_challenge(),
        });
    }
    let mut req: GetExtendedAgentCardRequest = if params.is_null() {
        GetExtendedAgentCardRequest::default()
    } else {
        serde_json::from_value(params).map_err(|err| {
            A2aError::invalid_field(
                "params",
                format!("invalid GetExtendedAgentCard params: {err}"),
            )
        })?
    };
    merge_tenant(&mut req.tenant, path_tenant)?;
    let card = state.runtime.get_extended_agent_card(caller, &req)?;
    if use_v03_wire {
        let v03 = v1_card_to_v03(&card)?;
        to_json_value(&v03)
    } else {
        to_json_value(&card)
    }
}

fn build_jsonrpc_sse_stream(
    req_id: serde_json::Value,
    stream: crate::runtime::TaskStream,
    use_v03_wire: bool,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    let err_id = req_id.clone();
    spawn_sse_response(
        stream,
        move |event| {
            if use_v03_wire {
                let v03 = V03StreamEvent::try_from(&event)?;
                let envelope = JsonRpcSuccessEnvelope {
                    jsonrpc: "2.0",
                    id: &req_id,
                    result: v03,
                };
                serde_json::to_string(&envelope)
                    .map_err(|err| A2aError::codec(format!("failed serializing SSE event: {err}")))
            } else {
                let envelope = JsonRpcSuccessEnvelope {
                    jsonrpc: "2.0",
                    id: &req_id,
                    result: event,
                };
                serde_json::to_string(&envelope)
                    .map_err(|err| A2aError::codec(format!("failed serializing SSE event: {err}")))
            }
        },
        move |err| {
            let envelope = JsonRpcErrorEnvelope {
                jsonrpc: "2.0",
                id: &err_id,
                error: err.to_jsonrpc_error(),
            };
            serde_json::to_string(&envelope)
                .unwrap_or_else(|_| r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}"#.to_owned())
        },
        hsts_value,
        activated_extensions,
    )
}

fn jsonrpc_success_response(
    id: &serde_json::Value,
    result: &serde_json::Value,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    let envelope = JsonRpcSuccessEnvelope {
        jsonrpc: "2.0",
        id,
        result,
    };
    let bytes = serde_json::to_vec(&envelope).unwrap_or_default();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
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

/// Format an [`A2aError`] as a JSON-RPC 2.0 error HTTP response (preserving HTTP 401/403/413/429
/// transport headers when applicable and HTTP 200 for JSON-RPC method/protocol errors).
pub(crate) fn jsonrpc_error_response(
    id: &serde_json::Value,
    err: &A2aError,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    let envelope = JsonRpcErrorEnvelope {
        jsonrpc: "2.0",
        id,
        error: err.to_jsonrpc_error(),
    };
    let bytes = serde_json::to_vec(&envelope).unwrap_or_default();
    let http_status = match err {
        A2aError::Unauthenticated { .. } => StatusCode::UNAUTHORIZED,
        A2aError::PermissionDenied { .. } => StatusCode::FORBIDDEN,
        A2aError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
        A2aError::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::OK,
    };
    let mut builder = Response::builder()
        .status(http_status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
    if let A2aError::Unauthenticated {
        challenge: Some(challenge),
        ..
    } = err
    {
        builder = builder.header(header::WWW_AUTHENTICATE, challenge);
    }
    if let A2aError::RateLimited {
        retry_after_secs: Some(secs),
        ..
    } = err
    {
        builder = builder.header(header::RETRY_AFTER, secs.to_string());
    }
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    builder
        .body(ChannelBody::from_bytes(bytes))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

fn check_json_content_type(headers: &HeaderMap) -> Result<(), A2aError> {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return Ok(());
    };
    let Ok(text) = raw.to_str() else {
        return Err(A2aError::content_type_not_supported("<non-ascii>"));
    };
    let media = text.split(';').next().map_or(text, str::trim);
    if media.eq_ignore_ascii_case("application/json")
        || media.eq_ignore_ascii_case(crate::MEDIA_TYPE_A2A_JSON)
    {
        Ok(())
    } else {
        Err(A2aError::content_type_not_supported(media))
    }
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

fn to_json_value<T: Serialize>(value: &T) -> Result<serde_json::Value, A2aError> {
    serde_json::to_value(value)
        .map_err(|err| A2aError::codec(format!("failed serializing JSON-RPC response: {err}")))
}
