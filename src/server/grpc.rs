//! gRPC over HTTP/2 protocol binding server handler (`POST /lf.a2a.v1.A2AService/<Method>`) with
//! 5-byte length-prefixed protobuf framing, unary + server-streaming RPCs, `a2a-version` and
//! `a2a-extensions` HTTP/2 metadata headers, and canonical `grpc-status` / `grpc-message` /
//! `grpc-status-details-bin` trailing headers (Section 10).

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, header};
use http_body::Frame;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use prost::Message as _;
use tokio::sync::mpsc;

use crate::{
    HEADER_A2A_EXTENSIONS,
    auth::is_authenticated_caller,
    compat::A2aMethod,
    error::A2aError,
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, SendMessageRequest, SendMessageResponse,
        StreamResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig,
    },
    net_policy::{
        activated_extensions_header, negotiate_a2a_version, parse_a2a_extensions_headers,
    },
    proto::{
        ProtoAgentCard, ProtoCancelTaskRequest, ProtoDeleteTaskPushNotificationConfigRequest,
        ProtoEmpty, ProtoGetExtendedAgentCardRequest, ProtoGetTaskPushNotificationConfigRequest,
        ProtoGetTaskRequest, ProtoListTaskPushNotificationConfigsRequest,
        ProtoListTaskPushNotificationConfigsResponse, ProtoListTasksRequest,
        ProtoListTasksResponse, ProtoSendMessageRequest, ProtoSendMessageResponse,
        ProtoStreamResponse, ProtoSubscribeToTaskRequest, ProtoTask,
        ProtoTaskPushNotificationConfig, decode_domain, encode_domain,
    },
    runtime::{CallerIdentity, TaskStream},
    server::{
        ServerState,
        sse::{ChannelBody, STREAM_BODY_CHANNEL_CAPACITY},
        validate_server_push_url,
    },
    transport::{decode_grpc_frame, encode_grpc_frame},
};

/// Canonical gRPC HTTP/2 service path prefix (`lf.a2a.v1.A2AService`).
pub const GRPC_SERVICE_PREFIX: &str = "/lf.a2a.v1.A2AService/";

/// gRPC status trailer header name.
pub const HEADER_GRPC_STATUS: &str = "grpc-status";

/// gRPC percent-encoded message trailer header name.
pub const HEADER_GRPC_MESSAGE: &str = "grpc-message";

/// gRPC binary `google.rpc.Status` details trailer header name (base64 unpadded).
pub const HEADER_GRPC_STATUS_DETAILS_BIN: &str = "grpc-status-details-bin";

/// Percent-encoding set for `grpc-message` per gRPC over HTTP2 specification.
const GRPC_MESSAGE_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'%');

/// Returns `true` if `path` targets the `lf.a2a.v1.A2AService` gRPC service.
pub(crate) fn is_grpc_service_path(path: &str) -> bool {
    path.starts_with(GRPC_SERVICE_PREFIX)
}

/// Dispatch an HTTP/2 `POST /lf.a2a.v1.A2AService/<Method>` request.
pub(crate) async fn handle_grpc_request(
    state: &Arc<ServerState>,
    caller: &CallerIdentity,
    path: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    body: Bytes,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    if let Err(err) = check_grpc_content_type(headers) {
        return grpc_error_response(&err, hsts_value);
    }

    if let Err(err) = negotiate_a2a_version(headers, query, &state.config.supported_versions) {
        return grpc_error_response(&err, hsts_value);
    }

    let requested_extensions = match parse_a2a_extensions_headers(headers) {
        Ok(exts) => exts,
        Err(err) => return grpc_error_response(&err, hsts_value),
    };
    if let Err(err) = state
        .runtime
        .validate_required_extensions(&requested_extensions)
    {
        return grpc_error_response(&err, hsts_value);
    }
    let activated_ext =
        activated_extensions_header(state.runtime.agent_card(), &requested_extensions);
    let activated_ext_ref = activated_ext.as_deref();

    let method_name = path.strip_prefix(GRPC_SERVICE_PREFIX).unwrap_or_default();
    let Some(method) = A2aMethod::from_v1_name(method_name) else {
        return grpc_error_response(
            &A2aError::MethodNotFound {
                method: method_name.to_owned(),
            },
            hsts_value,
        );
    };

    let proto_bytes = match decode_grpc_frame(&body, state.config.max_request_body_bytes) {
        Ok(bytes) => bytes,
        Err(err) => return grpc_error_response(&err, hsts_value),
    };

    match method {
        A2aMethod::SendMessage => {
            let result = async {
                let req: SendMessageRequest =
                    decode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&proto_bytes)?;
                if let Some(push_cfg) = req
                    .configuration
                    .as_ref()
                    .and_then(|cfg| cfg.task_push_notification_config.as_ref())
                {
                    validate_server_push_url(state, &push_cfg.url).await?;
                }
                let resp = state.runtime.send_message(caller, req).await?;
                encode_domain::<SendMessageResponse, ProtoSendMessageResponse>(&resp)
            }
            .await;
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::SendStreamingMessage => {
            let stream_res = async {
                let req: SendMessageRequest =
                    decode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&proto_bytes)?;
                if let Some(push_cfg) = req
                    .configuration
                    .as_ref()
                    .and_then(|cfg| cfg.task_push_notification_config.as_ref())
                {
                    validate_server_push_url(state, &push_cfg.url).await?;
                }
                state.runtime.send_streaming_message(caller, req)
            }
            .await;
            match stream_res {
                Ok(stream) => grpc_stream_response(stream, hsts_value, activated_ext_ref),
                Err(err) => grpc_error_response(&err, hsts_value),
            }
        }
        A2aMethod::GetTask => {
            let result = decode_domain::<GetTaskRequest, ProtoGetTaskRequest>(&proto_bytes)
                .and_then(|req| state.runtime.get_task(caller, &req))
                .and_then(|task| encode_domain::<Task, ProtoTask>(&task));
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::ListTasks => {
            let result = decode_domain::<ListTasksRequest, ProtoListTasksRequest>(&proto_bytes)
                .and_then(|req| state.runtime.list_tasks(caller, &req))
                .and_then(|resp| encode_domain::<ListTasksResponse, ProtoListTasksResponse>(&resp));
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::CancelTask => {
            let result = async {
                let req: CancelTaskRequest =
                    decode_domain::<CancelTaskRequest, ProtoCancelTaskRequest>(&proto_bytes)?;
                let task = state.runtime.cancel_task(caller, req).await?;
                encode_domain::<Task, ProtoTask>(&task)
            }
            .await;
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::SubscribeToTask => {
            let stream_res =
                decode_domain::<SubscribeToTaskRequest, ProtoSubscribeToTaskRequest>(&proto_bytes)
                    .and_then(|req| state.runtime.subscribe_to_task(caller, &req));
            match stream_res {
                Ok(stream) => grpc_stream_response(stream, hsts_value, activated_ext_ref),
                Err(err) => grpc_error_response(&err, hsts_value),
            }
        }
        A2aMethod::CreateTaskPushNotificationConfig => {
            let result = async {
                let cfg: TaskPushNotificationConfig = decode_domain::<
                    TaskPushNotificationConfig,
                    ProtoTaskPushNotificationConfig,
                >(&proto_bytes)?;
                validate_server_push_url(state, &cfg.url).await?;
                let created = state.runtime.create_push_notification_config(caller, cfg)?;
                encode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(
                    &created,
                )
            }
            .await;
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::GetTaskPushNotificationConfig => {
            let result = decode_domain::<
                GetTaskPushNotificationConfigRequest,
                ProtoGetTaskPushNotificationConfigRequest,
            >(&proto_bytes)
            .and_then(|req| state.runtime.get_push_notification_config(caller, &req))
            .and_then(|cfg| {
                encode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&cfg)
            });
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::ListTaskPushNotificationConfigs => {
            let result = decode_domain::<
                ListTaskPushNotificationConfigsRequest,
                ProtoListTaskPushNotificationConfigsRequest,
            >(&proto_bytes)
            .and_then(|req| state.runtime.list_push_notification_configs(caller, &req))
            .and_then(|resp| {
                encode_domain::<
                    ListTaskPushNotificationConfigsResponse,
                    ProtoListTaskPushNotificationConfigsResponse,
                >(&resp)
            });
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::DeleteTaskPushNotificationConfig => {
            let result = decode_domain::<
                DeleteTaskPushNotificationConfigRequest,
                ProtoDeleteTaskPushNotificationConfigRequest,
            >(&proto_bytes)
            .and_then(|req| state.runtime.delete_push_notification_config(caller, &req))
            .map(|()| ProtoEmpty {}.encode_to_vec());
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
        A2aMethod::GetExtendedAgentCard => {
            let result = (|| {
                if !is_authenticated_caller(caller) {
                    return Err(A2aError::Unauthenticated {
                        message: "GetExtendedAgentCard requires authenticated credentials"
                            .to_owned(),
                        challenge: state.authenticator.www_authenticate_challenge(),
                    });
                }
                let req: GetExtendedAgentCardRequest = decode_domain::<
                    GetExtendedAgentCardRequest,
                    ProtoGetExtendedAgentCardRequest,
                >(&proto_bytes)?;
                let card = state.runtime.get_extended_agent_card(caller, &req)?;
                encode_domain::<AgentCard, ProtoAgentCard>(&card)
            })();
            grpc_unary_result(result, hsts_value, activated_ext_ref)
        }
    }
}

fn grpc_unary_result(
    result: Result<Vec<u8>, A2aError>,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    match result {
        Ok(proto_bytes) => match encode_grpc_frame(&proto_bytes) {
            Ok(framed) => {
                let (tx, rx) = mpsc::channel::<Frame<Bytes>>(2);
                tokio::spawn(async move {
                    if tx.send(Frame::data(framed)).await.is_ok() {
                        drop(tx.send(Frame::trailers(grpc_ok_trailers())).await);
                    }
                });
                build_grpc_http_response(
                    ChannelBody::from_receiver(rx),
                    hsts_value,
                    activated_extensions,
                )
            }
            Err(err) => grpc_error_response(&err, hsts_value),
        },
        Err(err) => grpc_error_response(&err, hsts_value),
    }
}

fn grpc_stream_response(
    mut stream: TaskStream,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    let (tx, rx) = mpsc::channel::<Frame<Bytes>>(STREAM_BODY_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        loop {
            match stream.next_event().await {
                Ok(Some(event)) => {
                    match encode_domain::<StreamResponse, ProtoStreamResponse>(&event)
                        .and_then(|bytes| encode_grpc_frame(&bytes))
                    {
                        Ok(framed) => {
                            if tx.send(Frame::data(framed)).await.is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            drop(tx.send(Frame::trailers(grpc_error_trailers(&err))).await);
                            return;
                        }
                    }
                }
                Ok(None) => {
                    drop(tx.send(Frame::trailers(grpc_ok_trailers())).await);
                    return;
                }
                Err(err) => {
                    drop(tx.send(Frame::trailers(grpc_error_trailers(&err))).await);
                    return;
                }
            }
        }
    });
    build_grpc_http_response(
        ChannelBody::from_receiver(rx),
        hsts_value,
        activated_extensions,
    )
}

/// Format an [`A2aError`] as a gRPC HTTP/2 Trailers-Only response carrying `grpc-status`,
/// `grpc-message`, and `grpc-status-details-bin` headers with `END_STREAM` (Section 10.6).
pub(crate) fn grpc_error_response(
    err: &A2aError,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    let trailers = grpc_error_trailers(err);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc");
    for (name, value) in &trailers {
        builder = builder.header(name, value);
    }
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    builder
        .body(ChannelBody::empty())
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

fn build_grpc_http_response(
    body: ChannelBody,
    hsts_value: Option<&str>,
    activated_extensions: Option<&str>,
) -> Response<ChannelBody> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc");
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    if let Some(exts) = activated_extensions {
        builder = builder.header(HEADER_A2A_EXTENSIONS, exts);
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

fn grpc_ok_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static(HEADER_GRPC_STATUS),
        HeaderValue::from_static("0"),
    );
    trailers
}

fn grpc_error_trailers(err: &A2aError) -> HeaderMap {
    let status = err.to_grpc_status();
    let mut trailers = HeaderMap::new();
    if let Ok(code_val) = HeaderValue::from_str(&status.code.as_i32().to_string()) {
        trailers.insert(HeaderName::from_static(HEADER_GRPC_STATUS), code_val);
    }
    let encoded_msg = utf8_percent_encode(&status.message, GRPC_MESSAGE_ENCODE_SET).to_string();
    if let Ok(msg_val) = HeaderValue::from_str(&encoded_msg) {
        trailers.insert(HeaderName::from_static(HEADER_GRPC_MESSAGE), msg_val);
    }
    if let Ok(details_val) = HeaderValue::from_str(&status.details_bin_base64()) {
        trailers.insert(
            HeaderName::from_static(HEADER_GRPC_STATUS_DETAILS_BIN),
            details_val,
        );
    }
    trailers
}

fn check_grpc_content_type(headers: &HeaderMap) -> Result<(), A2aError> {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return Err(A2aError::content_type_not_supported("<missing>"));
    };
    let Ok(text) = raw.to_str() else {
        return Err(A2aError::content_type_not_supported("<non-ascii>"));
    };
    let media = text.split(';').next().map_or(text, str::trim);
    if media.eq_ignore_ascii_case("application/grpc")
        || media.eq_ignore_ascii_case("application/grpc+proto")
    {
        Ok(())
    } else {
        Err(A2aError::content_type_not_supported(media))
    }
}
