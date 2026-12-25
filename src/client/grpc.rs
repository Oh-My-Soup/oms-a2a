//! gRPC over HTTP/2 protocol binding client supporting all 11 `lf.a2a.v1.A2AService` RPCs
//! (unary + server-streaming `SendStreamingMessage` & `SubscribeToTask`), `a2a-version` &
//! `a2a-extensions` HTTP/2 metadata headers, and `grpc-status-details-bin` error decoding
//! (Section 10).

use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt as _;
use percent_encoding::percent_decode_str;

use crate::{
    client::{A2aClient, ClientEventStream, SelectedInterface},
    compat::A2aMethod,
    error::{A2aError, GrpcCode},
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, SecretString, SendMessageRequest, SendMessageResponse,
        StreamResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig,
    },
    net_policy::UrlPurpose,
    proto::{
        ProtoAgentCard, ProtoCancelTaskRequest, ProtoDeleteTaskPushNotificationConfigRequest,
        ProtoGetExtendedAgentCardRequest, ProtoGetTaskPushNotificationConfigRequest,
        ProtoGetTaskRequest, ProtoListTaskPushNotificationConfigsRequest,
        ProtoListTaskPushNotificationConfigsResponse, ProtoListTasksRequest,
        ProtoListTasksResponse, ProtoSendMessageRequest, ProtoSendMessageResponse,
        ProtoStreamResponse, ProtoSubscribeToTaskRequest, ProtoTask,
        ProtoTaskPushNotificationConfig, decode_domain, encode_domain,
    },
    server::grpc::{
        GRPC_SERVICE_PREFIX, HEADER_GRPC_MESSAGE, HEADER_GRPC_STATUS,
        HEADER_GRPC_STATUS_DETAILS_BIN,
    },
    transport::{StreamingHttpResponse, TransportRequest, decode_grpc_frame, encode_grpc_frame},
};

pub(crate) async fn send_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<SendMessageResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&req)?;
    let resp_bytes = call_unary(client, iface, A2aMethod::SendMessage.v1_name(), &payload).await?;
    decode_domain::<SendMessageResponse, ProtoSendMessageResponse>(&resp_bytes)
}

pub(crate) async fn send_streaming_message(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SendMessageRequest,
) -> Result<ClientEventStream, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&req)?;
    open_grpc_stream(
        client,
        iface,
        A2aMethod::SendStreamingMessage.v1_name(),
        &payload,
    )
    .await
}

pub(crate) async fn get_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskRequest,
) -> Result<Task, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<GetTaskRequest, ProtoGetTaskRequest>(&req)?;
    let resp_bytes = call_unary(client, iface, A2aMethod::GetTask.v1_name(), &payload).await?;
    decode_domain::<Task, ProtoTask>(&resp_bytes)
}

pub(crate) async fn list_tasks(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTasksRequest,
) -> Result<ListTasksResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<ListTasksRequest, ProtoListTasksRequest>(&req)?;
    let resp_bytes = call_unary(client, iface, A2aMethod::ListTasks.v1_name(), &payload).await?;
    decode_domain::<ListTasksResponse, ProtoListTasksResponse>(&resp_bytes)
}

pub(crate) async fn cancel_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: CancelTaskRequest,
) -> Result<Task, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<CancelTaskRequest, ProtoCancelTaskRequest>(&req)?;
    let resp_bytes = call_unary(client, iface, A2aMethod::CancelTask.v1_name(), &payload).await?;
    decode_domain::<Task, ProtoTask>(&resp_bytes)
}

pub(crate) async fn subscribe_to_task(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: SubscribeToTaskRequest,
) -> Result<ClientEventStream, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<SubscribeToTaskRequest, ProtoSubscribeToTaskRequest>(&req)?;
    open_grpc_stream(
        client,
        iface,
        A2aMethod::SubscribeToTask.v1_name(),
        &payload,
    )
    .await
}

pub(crate) async fn create_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut cfg: TaskPushNotificationConfig,
) -> Result<TaskPushNotificationConfig, A2aError> {
    if cfg.tenant.is_none() {
        cfg.tenant.clone_from(&iface.tenant);
    }
    let payload =
        encode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&cfg)?;
    let resp_bytes = call_unary(
        client,
        iface,
        A2aMethod::CreateTaskPushNotificationConfig.v1_name(),
        &payload,
    )
    .await?;
    decode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&resp_bytes)
}

pub(crate) async fn get_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetTaskPushNotificationConfigRequest,
) -> Result<TaskPushNotificationConfig, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<
        GetTaskPushNotificationConfigRequest,
        ProtoGetTaskPushNotificationConfigRequest,
    >(&req)?;
    let resp_bytes = call_unary(
        client,
        iface,
        A2aMethod::GetTaskPushNotificationConfig.v1_name(),
        &payload,
    )
    .await?;
    decode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&resp_bytes)
}

pub(crate) async fn list_push_configs(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: ListTaskPushNotificationConfigsRequest,
) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<
        ListTaskPushNotificationConfigsRequest,
        ProtoListTaskPushNotificationConfigsRequest,
    >(&req)?;
    let resp_bytes = call_unary(
        client,
        iface,
        A2aMethod::ListTaskPushNotificationConfigs.v1_name(),
        &payload,
    )
    .await?;
    decode_domain::<
        ListTaskPushNotificationConfigsResponse,
        ProtoListTaskPushNotificationConfigsResponse,
    >(&resp_bytes)
}

pub(crate) async fn delete_push_config(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: DeleteTaskPushNotificationConfigRequest,
) -> Result<(), A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload = encode_domain::<
        DeleteTaskPushNotificationConfigRequest,
        ProtoDeleteTaskPushNotificationConfigRequest,
    >(&req)?;
    let _empty = call_unary(
        client,
        iface,
        A2aMethod::DeleteTaskPushNotificationConfig.v1_name(),
        &payload,
    )
    .await?;
    Ok(())
}

pub(crate) async fn get_extended_agent_card(
    client: &A2aClient,
    iface: &SelectedInterface,
    mut req: GetExtendedAgentCardRequest,
) -> Result<AgentCard, A2aError> {
    if req.tenant.is_none() {
        req.tenant.clone_from(&iface.tenant);
    }
    let payload =
        encode_domain::<GetExtendedAgentCardRequest, ProtoGetExtendedAgentCardRequest>(&req)?;
    let resp_bytes = call_unary(
        client,
        iface,
        A2aMethod::GetExtendedAgentCard.v1_name(),
        &payload,
    )
    .await?;
    decode_domain::<AgentCard, ProtoAgentCard>(&resp_bytes)
}

async fn call_unary(
    client: &A2aClient,
    iface: &SelectedInterface,
    method_name: &str,
    proto_bytes: &[u8],
) -> Result<Vec<u8>, A2aError> {
    let streamed = send_grpc_request(client, iface, method_name, proto_bytes).await?;
    check_grpc_http_status(streamed.status, client.config().max_response_bytes)?;
    let initial_headers = streamed.headers.clone();
    let max_bytes = client.config().max_response_bytes;
    let body_timeout = client.config().request_timeout;
    let StreamingHttpResponse {
        mut body,
        driver: _driver,
        ..
    } = streamed;

    let read_result = tokio::time::timeout(body_timeout, async {
        let mut data_buf = Vec::new();
        let mut trailers: Option<HeaderMap> = None;

        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|err| A2aError::Internal {
                message: format!("gRPC HTTP/2 stream error: {err}"),
            })?;
            match frame.into_data() {
                Ok(chunk) => {
                    let next_len = data_buf.len().checked_add(chunk.len()).ok_or_else(|| {
                        A2aError::payload_too_large("gRPC response size overflow", max_bytes)
                    })?;
                    if next_len > max_bytes {
                        return Err(A2aError::payload_too_large(
                            "gRPC response exceeds maximum permitted size",
                            max_bytes,
                        ));
                    }
                    data_buf.extend_from_slice(&chunk);
                }
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers() {
                        trailers = Some(tr);
                    }
                }
            }
        }
        Ok((data_buf, trailers))
    })
    .await
    .map_err(|_| A2aError::Internal {
        message: "gRPC unary response body read timed out".to_owned(),
    })??;

    let (data_buf, trailers) = read_result;
    let status_headers = match trailers.as_ref() {
        Some(tr) if tr.contains_key(HEADER_GRPC_STATUS) => tr,
        _ if initial_headers.contains_key(HEADER_GRPC_STATUS) => &initial_headers,
        _ => {
            return Err(A2aError::Internal {
                message: "gRPC unary response missing required grpc-status header/trailer"
                    .to_owned(),
            });
        }
    };
    check_grpc_status_headers(status_headers)?;
    decode_grpc_frame(&data_buf, max_bytes)
}

async fn open_grpc_stream(
    client: &A2aClient,
    iface: &SelectedInterface,
    method_name: &str,
    proto_bytes: &[u8],
) -> Result<ClientEventStream, A2aError> {
    let streamed = send_grpc_request(client, iface, method_name, proto_bytes).await?;
    check_grpc_http_status(streamed.status, client.config().max_response_bytes)?;
    // Check Trailers-Only immediate error header before returning the stream handle.
    let saw_initial_grpc_status = streamed.headers.contains_key(HEADER_GRPC_STATUS);
    if saw_initial_grpc_status {
        check_grpc_status_headers(&streamed.headers)?;
    }
    let reader = GrpcStreamReader::new(
        streamed,
        client.config().max_stream_frame_bytes,
        saw_initial_grpc_status,
    );
    Ok(ClientEventStream::from_grpc(
        reader,
        client.config().max_stream_events,
    ))
}

async fn send_grpc_request(
    client: &A2aClient,
    iface: &SelectedInterface,
    method_name: &str,
    proto_bytes: &[u8],
) -> Result<StreamingHttpResponse, A2aError> {
    let url = build_grpc_url(&iface.url, method_name)?;
    let framed = encode_grpc_frame(proto_bytes)?;

    let mut headers = client.build_service_headers(iface.protocol_version)?;
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    headers.insert(header::TE, HeaderValue::from_static("trailers"));

    let applied = client
        .config()
        .auth
        .apply_to_request(client.http_client(), &url, &mut headers)
        .await?;
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();

    client
        .http_client()
        .send_grpc(TransportRequest {
            method: Method::POST,
            url: &applied.url,
            purpose: UrlPurpose::A2aEndpoint,
            headers,
            body: framed,
            redirect_mode: None,
            timeout: None,
            extra_sensitive_headers: &applied.sensitive_headers,
            secrets_to_scrub: &secret_refs,
        })
        .await
}

/// Incremental gRPC server-streaming frame decoder over HTTP/2 yielding [`StreamResponse`] items
/// and checking trailing `grpc-status` / `grpc-status-details-bin` headers.
pub(crate) struct GrpcStreamReader {
    response: StreamingHttpResponse,
    buf: Vec<u8>,
    max_frame_bytes: usize,
    done: bool,
    saw_grpc_status: bool,
}

impl GrpcStreamReader {
    fn new(
        response: StreamingHttpResponse,
        max_frame_bytes: usize,
        saw_initial_grpc_status: bool,
    ) -> Self {
        Self {
            response,
            buf: Vec::new(),
            max_frame_bytes: max_frame_bytes.max(1_024),
            done: false,
            saw_grpc_status: saw_initial_grpc_status,
        }
    }

    pub(crate) async fn next_event(&mut self) -> Result<Option<StreamResponse>, A2aError> {
        loop {
            if let Some(proto_msg) = self.try_pop_frame()? {
                let decoded = decode_domain::<StreamResponse, ProtoStreamResponse>(&proto_msg)?;
                return Ok(Some(decoded));
            }
            if self.done {
                if !self.buf.is_empty() {
                    return Err(A2aError::codec("truncated gRPC frame at end of stream"));
                }
                return Ok(None);
            }

            match self.response.body.frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(chunk) => {
                        let next_len =
                            self.buf.len().checked_add(chunk.len()).ok_or_else(|| {
                                A2aError::payload_too_large(
                                    "gRPC stream buffer overflow",
                                    self.max_frame_bytes,
                                )
                            })?;
                        if next_len > self.max_frame_bytes.saturating_add(5) {
                            return Err(A2aError::payload_too_large(
                                "gRPC stream frame exceeds maximum permitted size",
                                self.max_frame_bytes,
                            ));
                        }
                        self.buf.extend_from_slice(&chunk);
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            self.done = true;
                            if trailers.contains_key(HEADER_GRPC_STATUS) {
                                self.saw_grpc_status = true;
                                check_grpc_status_headers(&trailers)?;
                            } else if !self.saw_grpc_status {
                                return Err(A2aError::Internal {
                                    message:
                                        "gRPC stream trailers missing required grpc-status header"
                                            .to_owned(),
                                });
                            }
                            if !self.buf.is_empty() {
                                return Err(A2aError::codec(
                                    "truncated gRPC frame before stream trailers",
                                ));
                            }
                        }
                    }
                },
                Some(Err(err)) => {
                    self.done = true;
                    return Err(A2aError::Internal {
                        message: format!("gRPC stream transport error: {err}"),
                    });
                }
                None => {
                    self.done = true;
                    if !self.buf.is_empty() {
                        return Err(A2aError::codec("truncated gRPC frame at end of stream"));
                    }
                    if !self.saw_grpc_status {
                        return Err(A2aError::Internal {
                            message: "gRPC stream terminated without required grpc-status trailer"
                                .to_owned(),
                        });
                    }
                    return Ok(None);
                }
            }
        }
    }

    fn try_pop_frame(&mut self) -> Result<Option<Vec<u8>>, A2aError> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let header_slice = self
            .buf
            .get(..5)
            .ok_or_else(|| A2aError::codec("gRPC frame buffer shorter than header"))?;
        let [compressed, len0, len1, len2, len3]: [u8; 5] = header_slice
            .try_into()
            .map_err(|_| A2aError::codec("gRPC frame header length error"))?;
        if compressed != 0 {
            return Err(A2aError::unsupported_operation(
                "compressed gRPC streaming frames are not supported",
            ));
        }
        let msg_len = u32::from_be_bytes([len0, len1, len2, len3]) as usize;
        if msg_len > self.max_frame_bytes {
            return Err(A2aError::payload_too_large(
                "gRPC streaming message exceeds maximum frame size",
                self.max_frame_bytes,
            ));
        }
        let total = msg_len.checked_add(5).ok_or_else(|| {
            A2aError::payload_too_large(
                "gRPC streaming frame length overflow",
                self.max_frame_bytes,
            )
        })?;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf.get(5..total).unwrap_or(&[]).to_vec();
        self.buf.drain(..total);
        Ok(Some(payload))
    }
}

fn check_grpc_http_status(status: StatusCode, max_bytes: usize) -> Result<(), A2aError> {
    if status == StatusCode::OK {
        return Ok(());
    }
    let code = status.as_u16();
    Err(match status {
        StatusCode::UNAUTHORIZED => A2aError::Unauthenticated {
            message: format!("gRPC endpoint returned HTTP {code}"),
            challenge: None,
        },
        StatusCode::FORBIDDEN => A2aError::PermissionDenied {
            message: format!("gRPC endpoint returned HTTP {code}"),
            required_scope: None,
        },
        StatusCode::TOO_MANY_REQUESTS => A2aError::RateLimited {
            message: format!("gRPC endpoint returned HTTP {code}"),
            retry_after_secs: None,
        },
        StatusCode::PAYLOAD_TOO_LARGE => {
            A2aError::payload_too_large(format!("gRPC endpoint returned HTTP {code}"), max_bytes)
        }
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            A2aError::content_type_not_supported(format!("HTTP {code}"))
        }
        StatusCode::BAD_REQUEST => A2aError::InvalidRequest {
            message: format!("gRPC endpoint returned HTTP {code}"),
        },
        _ => A2aError::Internal {
            message: format!("gRPC HTTP/2 endpoint returned unexpected HTTP status {code}"),
        },
    })
}

fn check_grpc_status_headers(headers: &HeaderMap) -> Result<(), A2aError> {
    let Some(status_raw) = headers
        .get(HEADER_GRPC_STATUS)
        .and_then(|val| val.to_str().ok())
    else {
        return Err(A2aError::Internal {
            message: "gRPC response missing required grpc-status header/trailer".to_owned(),
        });
    };
    let code_num: i32 = status_raw.trim().parse().map_err(|_| A2aError::Internal {
        message: format!("gRPC response contains non-integer grpc-status `{status_raw}`"),
    })?;
    if code_num == 0 {
        return Ok(());
    }

    if let Some(details_b64) = headers
        .get(HEADER_GRPC_STATUS_DETAILS_BIN)
        .and_then(|val| val.to_str().ok())
    {
        if let Ok(reconstructed) = A2aError::from_grpc_status_details_base64(details_b64.trim()) {
            return Err(reconstructed);
        }
    }

    let message = headers
        .get(HEADER_GRPC_MESSAGE)
        .and_then(|val| val.to_str().ok())
        .map_or_else(
            || format!("gRPC error code {code_num}"),
            |raw| percent_decode_str(raw).decode_utf8_lossy().into_owned(),
        );

    Err(match GrpcCode::from_i32(code_num) {
        Some(GrpcCode::NotFound) => A2aError::TaskNotFound {
            message,
            metadata: std::collections::BTreeMap::new(),
        },
        Some(GrpcCode::InvalidArgument) => A2aError::InvalidParams {
            message,
            violations: Vec::new(),
        },
        Some(GrpcCode::Unauthenticated) => A2aError::Unauthenticated {
            message,
            challenge: None,
        },
        Some(GrpcCode::PermissionDenied) => A2aError::PermissionDenied {
            message,
            required_scope: None,
        },
        Some(GrpcCode::Unimplemented) => A2aError::MethodNotFound { method: message },
        Some(GrpcCode::ResourceExhausted) => A2aError::RateLimited {
            message,
            retry_after_secs: None,
        },
        Some(GrpcCode::FailedPrecondition) => A2aError::UnsupportedOperation {
            message,
            metadata: std::collections::BTreeMap::new(),
        },
        _ => A2aError::Internal { message },
    })
}

fn build_grpc_url(base_url: &str, method_name: &str) -> Result<String, A2aError> {
    let mut parsed = url::Url::parse(base_url.trim()).map_err(|err| {
        A2aError::invalid_field("url", format!("invalid gRPC interface URL: {err}"))
    })?;
    parsed.set_path(&format!("{GRPC_SERVICE_PREFIX}{method_name}"));
    parsed.set_query(None);
    Ok(parsed.to_string())
}
