//! Regression tests for `A2A-Version` negotiation, `A2A-Extensions` echo/bounds, `ProtoJSON`
//! defaults & null handling, open `ErrorDetail` & flexible JSON-RPC `data`, protobuf decode
//! bounds, ID/extension validation, and v0.3.0 compatibility conversions.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use oms_a2a::{
    HEADER_A2A_EXTENSIONS, HEADER_A2A_VERSION,
    auth::{BearerTokenAuthenticator, TlsClientConfig},
    compat::{
        ProtocolVersion, V03AgentCard, V03Message, V03OAuthFlows, V03Part, V03Task, v1_card_to_v03,
        v03_card_to_v1,
    },
    error::{A2aError, ErrorDetail, HttpErrorBody, JsonRpcErrorObject},
    model::{
        AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AuthorizationCodeOAuthFlow,
        DeviceCodeOAuthFlow, ExtensionUri, ImplicitOAuthFlow, ListTasksResponse, Message,
        OAuth2SecurityScheme, OAuthFlows, PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON,
        PROTOCOL_BINDING_JSONRPC, Part, PushConfigId, SecretString, SecurityRequirement,
        SecurityScheme, SendMessageRequest, StringList, Task, TaskId, TaskState, TenantId,
    },
    net_policy::{
        NetPolicy, RedirectMode, UrlPurpose, negotiate_a2a_version, parse_a2a_extensions_headers,
    },
    proto::{
        ProtoAgentCard, ProtoAny, ProtoListValue, ProtoStruct, ProtoValue, ProtoValueKind,
        RpcStatus, proto_struct_to_metadata, proto_value_to_json,
    },
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{PrivateSigningKey, SigningOptions, sign_agent_card_in_place},
    transport::{PinnedHttpClient, TransportRequest, encode_grpc_frame},
};
use prost::Message as _;
use serde_json::json;

struct EchoExecutor;

#[async_trait]
impl A2aExecutor for EchoExecutor {
    async fn execute(
        &self,
        _ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(TaskState::Working, None, None)?;
        sink.update_status(
            TaskState::Completed,
            Some(Message::agent_text("done")),
            None,
        )?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

#[tokio::test]
async fn a2a_version_negotiation_and_extensions_echo_and_caps_follow_spec() {
    let both = [ProtocolVersion::V1_0, ProtocolVersion::V0_3];
    let v1_only = [ProtocolVersion::V1_0];

    // 1. Empty / absent header defaults to `0.3`, fails on `V1_0`-only server.
    let empty_hdrs = HeaderMap::new();
    assert_eq!(
        negotiate_a2a_version(&empty_hdrs, None, &both).unwrap(),
        ProtocolVersion::V0_3
    );
    assert!(matches!(
        negotiate_a2a_version(&empty_hdrs, None, &v1_only),
        Err(A2aError::VersionNotSupported { .. })
    ));

    let mut blank_hdrs = HeaderMap::new();
    blank_hdrs.insert(HEADER_A2A_VERSION, HeaderValue::from_static("   "));
    assert_eq!(
        negotiate_a2a_version(&blank_hdrs, None, &both).unwrap(),
        ProtocolVersion::V0_3
    );
    assert!(matches!(
        negotiate_a2a_version(&blank_hdrs, None, &v1_only),
        Err(A2aError::VersionNotSupported { .. })
    ));

    // 2. `?A2A-Version=` query parameter supported, patch numbers ignored, conflicts rejected.
    assert_eq!(
        negotiate_a2a_version(&empty_hdrs, Some("A2A-Version=1.0"), &v1_only).unwrap(),
        ProtocolVersion::V1_0
    );
    assert_eq!(
        negotiate_a2a_version(&empty_hdrs, Some("A2A-Version=1.0.1"), &v1_only).unwrap(),
        ProtocolVersion::V1_0
    );
    assert_eq!(
        negotiate_a2a_version(&empty_hdrs, Some("A2A-Version=0.3.0"), &both).unwrap(),
        ProtocolVersion::V0_3
    );
    let mut v1_hdrs = HeaderMap::new();
    v1_hdrs.insert(HEADER_A2A_VERSION, HeaderValue::from_static("1.0"));
    assert!(
        negotiate_a2a_version(&v1_hdrs, Some("A2A-Version=0.3"), &both).is_err(),
        "conflicting header vs query version must fail"
    );

    // 3. Excess comma segments in `A2A-Extensions` fail closed.
    let mut flood_hdrs = HeaderMap::new();
    let comma_flood = ",".repeat(200);
    flood_hdrs.insert(
        HEADER_A2A_EXTENSIONS,
        HeaderValue::from_str(&comma_flood).unwrap(),
    );
    assert!(parse_a2a_extensions_headers(&flood_hdrs).is_err());

    // 4. End-to-end server checks: `V1_0`-only server rejects absent `A2A-Version`, accepts
    //    `?A2A-Version=1.0.1` query param, and echoes activated `A2A-Extensions` in REST,
    //    JSON-RPC, SSE, and gRPC responses!
    let ext_uri = ExtensionUri::new("https://oms.example.com/ext/trace/v1").unwrap();
    let unknown_ext = "https://oms.example.com/ext/unsupported/v1";
    let token = SecretString::new("ver-test-token");
    let caller = CallerIdentity::new("ver-user", None, ["tasks:*"], "Bearer").unwrap();
    let card = AgentCard {
        name: "Version Echo Agent".to_owned(),
        description: "Tests version and extension negotiation".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: "http://127.0.0.1:0/rpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "http://127.0.0.1:0".to_owned(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "http://127.0.0.1:0".to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "1.0.1".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: vec![AgentExtension {
                uri: ext_uri.clone(),
                description: None,
                required: false,
                params: None,
            }],
            extended_agent_card: Some(false),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: Vec::new(),
        signatures: Vec::new(),
        icon_url: None,
    };

    let runtime = Arc::new(TaskRuntime::new(
        card,
        None,
        Arc::new(EchoExecutor),
        RuntimeLimits::default(),
    ));
    let server = A2aServer::new(
        runtime,
        Arc::new(BearerTokenAuthenticator::default().with_token(token, caller)),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            supported_versions: vec![ProtocolVersion::V1_0],
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base = server.base_url();

    let http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();

    // Absent `A2A-Version` on V1_0-only REST server -> VersionNotSupportedError (400)!
    let mut auth_hdrs = HeaderMap::new();
    auth_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer ver-test-token"),
    );
    let absent_resp = http
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &format!("{base}/tasks"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: auth_hdrs.clone(),
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(absent_resp.status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&absent_resp.body).contains("VERSION_NOT_SUPPORTED"));

    // REST with `?A2A-Version=1.0.1` query param + `A2A-Extensions` echoes ONLY supported ext!
    let mut ext_hdrs = auth_hdrs.clone();
    ext_hdrs.insert(
        HEADER_A2A_EXTENSIONS,
        HeaderValue::from_str(&format!("{},{}", ext_uri.as_str(), unknown_ext)).unwrap(),
    );
    let rest_resp = http
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &format!("{base}/tasks?A2A-Version=1.0.1"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: ext_hdrs.clone(),
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(rest_resp.status, StatusCode::OK);
    assert_eq!(
        rest_resp
            .headers
            .get(HEADER_A2A_EXTENSIONS)
            .and_then(|val| val.to_str().ok()),
        Some(ext_uri.as_str())
    );

    // JSON-RPC with `?A2A-Version=1.0` echoes activated `A2A-Extensions`!
    let mut rpc_hdrs = ext_hdrs.clone();
    rpc_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let rpc_resp = http
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &format!("{base}/rpc?A2A-Version=1.0"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: rpc_hdrs,
            body: Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":1,"method":"ListTasks","params":{}}"#,
            ),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(rpc_resp.status, StatusCode::OK);
    assert_eq!(
        rpc_resp
            .headers
            .get(HEADER_A2A_EXTENSIONS)
            .and_then(|val| val.to_str().ok()),
        Some(ext_uri.as_str())
    );

    // REST SSE stream echoes activated `A2A-Extensions`!
    let mut sse_hdrs = ext_hdrs.clone();
    sse_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/a2a+json"),
    );
    let sse_resp = http
        .send_streaming(TransportRequest {
            method: Method::POST,
            url: &format!("{base}/message:stream?A2A-Version=1.0"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: sse_hdrs,
            body: Bytes::from(
                serde_json::to_vec(&SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("stream-ext-check"),
                    configuration: None,
                    metadata: None,
                })
                .unwrap(),
            ),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(sse_resp.status, StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers
            .get(HEADER_A2A_EXTENSIONS)
            .and_then(|val| val.to_str().ok()),
        Some(ext_uri.as_str())
    );
    drop(sse_resp);

    // gRPC with `A2A-Version: 1.0.1` echoes activated `A2A-Extensions`!
    let mut grpc_hdrs = ext_hdrs;
    grpc_hdrs.insert(HEADER_A2A_VERSION, HeaderValue::from_static("1.0.1"));
    grpc_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    grpc_hdrs.insert(header::TE, HeaderValue::from_static("trailers"));
    let grpc_resp = http
        .send_grpc(TransportRequest {
            method: Method::POST,
            url: &format!("{base}/lf.a2a.v1.A2AService/ListTasks"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: grpc_hdrs,
            body: encode_grpc_frame(&[]).unwrap(),
            redirect_mode: None,
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(grpc_resp.status, StatusCode::OK);
    assert_eq!(
        grpc_resp
            .headers
            .get(HEADER_A2A_EXTENSIONS)
            .and_then(|val| val.to_str().ok()),
        Some(ext_uri.as_str())
    );
    drop(grpc_resp);

    server.shutdown();
}

#[test]
fn protojson_empty_optional_ids_null_defaults_open_error_details_and_decode_bounds_work() {
    // 1. Optional proto3 IDs accept `""` -> `None` (EmitDefaultValues parity).
    let req: SendMessageRequest = serde_json::from_value(json!({
        "tenant": "",
        "message": {
            "messageId": "m-empty-opt",
            "contextId": "",
            "taskId": "",
            "role": "ROLE_USER",
            "parts": [{"text": "hello"}],
            "extensions": null,
            "referenceTaskIds": null
        },
        "configuration": {
            "acceptedOutputModes": null,
            "returnImmediately": null,
            "taskPushNotificationConfig": {
                "tenant": "",
                "id": "",
                "taskId": "",
                "url": "https://hook.example.com/cb"
            }
        }
    }))
    .unwrap();
    assert_eq!(req.tenant, None);
    assert_eq!(req.message.context_id, None);
    assert_eq!(req.message.task_id, None);
    assert_eq!(req.message.extensions.len(), 0);
    let push_cfg = req
        .configuration
        .unwrap()
        .task_push_notification_config
        .unwrap();
    assert_eq!(push_cfg.id, None);
    assert_eq!(push_cfg.task_id, None);
    assert_eq!(push_cfg.tenant, None);

    // 2. `ListTasksResponse` deserializes from `{}` AND from explicit `null` defaults!
    let empty_list: ListTasksResponse = serde_json::from_str("{}").unwrap();
    assert_eq!(empty_list.tasks.len(), 0);
    assert_eq!(empty_list.page_size, 0);
    assert_eq!(empty_list.total_size, 0);
    assert_eq!(empty_list.next_page_token, "");

    let null_list: ListTasksResponse = serde_json::from_value(json!({
        "tasks": null,
        "nextPageToken": null,
        "pageSize": null,
        "totalSize": null
    }))
    .unwrap();
    assert_eq!(null_list.tasks.len(), 0);
    assert_eq!(null_list.total_size, 0);

    // Explicit `null` on `Task.status.timestamp` / `TaskPushNotificationConfig` fields.
    let task_with_nulls: Task = serde_json::from_value(json!({
        "id": "task-null-1",
        "contextId": "",
        "status": {
            "state": "TASK_STATE_WORKING",
            "timestamp": ""
        }
    }))
    .unwrap();
    assert_eq!(task_with_nulls.context_id, None);
    assert_eq!(task_with_nulls.status.timestamp, None);

    // 3. Open `ErrorDetail` accepts unknown `@type` (`RetryInfo`, `DebugInfo`), and
    //    `JsonRpcErrorObject.data` accepts `null`, single object, scalar, and array!
    let http_err: HttpErrorBody = serde_json::from_value(json!({
        "error": {
            "code": 429,
            "status": "RESOURCE_EXHAUSTED",
            "message": "rate limited",
            "details": [
                {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "5s"},
                {"@type": "type.googleapis.com/google.rpc.DebugInfo", "detail": "stack"}
            ]
        }
    }))
    .unwrap();
    assert_eq!(http_err.error.details.len(), 2);
    assert!(matches!(
        http_err.error.details[0],
        ErrorDetail::Unknown { .. }
    ));

    for raw_rpc_err in [
        json!({"code": -32001, "message": "not found", "data": null}),
        json!({"code": -32001, "message": "not found", "data": "plain string detail"}),
        json!({"code": -32001, "message": "not found", "data": {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "2s"}}),
        json!({"code": -32001, "message": "not found", "data": [{"@type": "type.googleapis.com/google.rpc.DebugInfo", "detail": "x"}]}),
    ] {
        let parsed: JsonRpcErrorObject = serde_json::from_value(raw_rpc_err.clone()).unwrap();
        assert_eq!(parsed.code, -32_001);
    }

    // 4. `PartContent::Raw` & `Url` & `data:` URLs redacted in `Debug`.
    let raw_part = Part::raw(b"top-secret-binary-bytes".to_vec());
    let raw_dbg = format!("{raw_part:?}");
    assert!(!raw_dbg.contains("top-secret"));
    assert!(raw_dbg.contains("REDACTED"));

    let url_part = Part::url("https://files.example.com/f?sig=secret-sig-val");
    let url_dbg = format!("{url_part:?}");
    assert!(!url_dbg.contains("secret-sig-val"));

    let data_part = Part::url("data:text/plain;base64,U0VDUkVUX0RBVEE=");
    let data_dbg = format!("{data_part:?}");
    assert!(!data_dbg.contains("U0VDUkVUX0RBVEE"));
    assert!(data_dbg.contains("data:"));

    // 5. `grpc-status-details-bin` size & item count bounds enforced.
    let huge_b64 = STANDARD_NO_PAD.encode(vec![0_u8; 70_000]);
    assert!(A2aError::from_grpc_status_details_base64(&huge_b64).is_err());

    let mut many_details_status = RpcStatus {
        code: 3,
        message: "too many".to_owned(),
        details: Vec::new(),
    };
    for _ in 0..80 {
        many_details_status.details.push(ProtoAny {
            type_url: "type.googleapis.com/google.rpc.ErrorInfo".to_owned(),
            value: Vec::new(),
        });
    }
    assert!(A2aError::from_grpc_status_details_bin(&many_details_status.encode_to_vec()).is_err());

    // 6. `ProtoValue` / `ProtoStruct` amplification budget (> 16,384 nodes) fails closed.
    let huge_list = ProtoValue {
        kind: Some(ProtoValueKind::ListValue(ProtoListValue {
            values: vec![
                ProtoValue {
                    kind: Some(ProtoValueKind::NullValue(0)),
                };
                20_000
            ],
        })),
    };
    assert!(proto_value_to_json(&huge_list).is_err());
    let mut big_struct = ProtoStruct {
        fields: BTreeMap::new(),
    };
    big_struct.fields.insert(
        "arr".to_owned(),
        ProtoValue {
            kind: Some(ProtoValueKind::ListValue(ProtoListValue {
                values: vec![
                    ProtoValue {
                        kind: Some(ProtoValueKind::BoolValue(true)),
                    };
                    20_000
                ],
            })),
        },
    );
    assert!(proto_struct_to_metadata(&big_struct).is_err());

    // 7. `validate_opaque_id` rejects whitespace-only, leading/trailing whitespace, `?`, `#`, `%`,
    //    `:` and `ExtensionUri` rejects `,`.
    for bad_id in ["   ", " leading", "trailing ", "a?b", "a#b", "a%20b", "a:b"] {
        assert!(
            TaskId::new(bad_id).is_err(),
            "TaskId must reject `{bad_id}`"
        );
        assert!(
            TenantId::new(bad_id).is_err(),
            "TenantId must reject `{bad_id}`"
        );
        assert!(
            PushConfigId::new(bad_id).is_err(),
            "PushConfigId must reject `{bad_id}`"
        );
    }
    assert!(ExtensionUri::new("https://example.com/a,https://example.com/b").is_err());

    // 8. `TryFrom<ProtoAgentCard>` rejects missing REQUIRED `capabilities`.
    let proto_card_no_caps = ProtoAgentCard {
        name: "NoCaps".to_owned(),
        description: "Missing required capabilities".to_owned(),
        supported_interfaces: Vec::new(),
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: None,
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: Vec::new(),
        signatures: Vec::new(),
        icon_url: None,
    };
    assert!(
        AgentCard::try_from(proto_card_no_caps).is_err(),
        "ProtoAgentCard missing REQUIRED capabilities must be rejected"
    );
}

#[test]
fn v03_compat_strips_signatures_selects_v03_interface_validates_kinds_data_context_and_multiflow() {
    // 1. `v1_card_to_v03`: strips signatures, prefers v0.3/JSONRPC over index 0, sets
    //    `protocolVersion: "0.3.0"`, deduplicates `additionalInterfaces`, strips `deviceCode`
    //    and `pkceRequired`.
    let mut v1_card = AgentCard {
        name: "Multi Binding Card".to_owned(),
        description: "Tests v1->v0.3 card export".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: "https://agent.example.com/grpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "https://agent.example.com/rpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "0.3".to_owned(),
            },
            // Duplicate of the same url + transport to test deduplication.
            AgentInterface {
                url: "https://agent.example.com/grpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "2.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities::default(),
        security_schemes: {
            let mut map = BTreeMap::new();
            map.insert(
                "auth_code".to_owned(),
                SecurityScheme::OAuth2(OAuth2SecurityScheme {
                    description: None,
                    flows: OAuthFlows::AuthorizationCode(AuthorizationCodeOAuthFlow {
                        authorization_url: "https://idp.example.com/auth".to_owned(),
                        token_url: "https://idp.example.com/token".to_owned(),
                        refresh_url: None,
                        scopes: BTreeMap::new(),
                        pkce_required: true,
                    }),
                    oauth2_metadata_url: None,
                }),
            );
            map.insert(
                "device_only".to_owned(),
                SecurityScheme::OAuth2(OAuth2SecurityScheme {
                    description: None,
                    flows: OAuthFlows::DeviceCode(DeviceCodeOAuthFlow {
                        device_authorization_url: "https://idp.example.com/device".to_owned(),
                        token_url: "https://idp.example.com/token".to_owned(),
                        refresh_url: None,
                        scopes: BTreeMap::new(),
                    }),
                    oauth2_metadata_url: None,
                }),
            );
            map
        },
        security_requirements: vec![
            SecurityRequirement {
                schemes: [(
                    "auth_code".to_owned(),
                    StringList {
                        list: vec!["read".to_owned()],
                    },
                )]
                .into_iter()
                .collect(),
            },
            SecurityRequirement {
                schemes: [(
                    "device_only".to_owned(),
                    StringList {
                        list: vec!["dev".to_owned()],
                    },
                )]
                .into_iter()
                .collect(),
            },
        ],
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: Vec::new(),
        signatures: Vec::new(),
        icon_url: None,
    };
    let signer = PrivateSigningKey::from_ed25519_seed("v1-sig", [11_u8; 32]).unwrap();
    let _sig = sign_agent_card_in_place(&mut v1_card, &signer, &SigningOptions::default()).unwrap();
    assert_eq!(v1_card.signatures.len(), 1);

    let v03 = v1_card_to_v03(&v1_card).unwrap();
    assert!(
        v03.signatures.is_empty(),
        "v1_card_to_v03 must strip v1 signatures"
    );
    assert_eq!(v03.url, "https://agent.example.com/rpc");
    assert_eq!(v03.preferred_transport.as_deref(), Some("JSONRPC"));
    assert_eq!(v03.protocol_version, "0.3.0");
    assert_eq!(
        v03.additional_interfaces.len(),
        2,
        "duplicate additionalInterfaces must be deduplicated (primary rpc + deduplicated grpc)"
    );
    let v03_json = serde_json::to_string(&v03).unwrap();
    assert!(
        !v03_json.contains("deviceCode"),
        "v0.3 card must not emit deviceCode"
    );
    assert!(
        !v03_json.contains("pkceRequired"),
        "v0.3 card must not emit pkceRequired"
    );
    assert!(!v03.security_schemes.contains_key("device_only"));
    assert_eq!(v03.security.len(), 1);

    // 2. `v03_card_to_v1` strips v0.3 signatures AND expands multi-flow `V03OAuthFlows` into
    //    distinct v1 securitySchemes & OR-expanded securityRequirements!
    let raw_v03_card: V03AgentCard = serde_json::from_value(json!({
        "protocolVersion": "0.3.0",
        "name": "Legacy MultiFlow Agent",
        "description": "Has multi-flow oauth2 and a signature",
        "url": "https://legacy.example.com/rpc",
        "version": "1.0.0",
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
        "securitySchemes": {
            "multi_oauth": {
                "type": "oauth2",
                "flows": {
                    "implicit": {
                        "authorizationUrl": "https://idp.example.com/auth",
                        "scopes": {"read": "Read"}
                    },
                    "clientCredentials": {
                        "tokenUrl": "https://idp.example.com/token",
                        "scopes": {"write": "Write"}
                    }
                }
            }
        },
        "security": [{"multi_oauth": ["read"]}],
        "signatures": [{"protected": "e30", "signature": "AAAA"}]
    }))
    .unwrap();
    let converted_v1 = v03_card_to_v1(raw_v03_card).unwrap();
    assert!(
        converted_v1.signatures.is_empty(),
        "v03_card_to_v1 must strip incompatible v0.3 signatures"
    );
    assert_eq!(
        converted_v1.security_schemes.len(),
        2,
        "multi-flow V03OAuthFlows must expand into distinct v1 securitySchemes"
    );
    assert_eq!(
        converted_v1.security_requirements.len(),
        2,
        "securityRequirements referencing multi-flow scheme must OR-expand across all flows"
    );

    // Direct `TryFrom<V03OAuthFlows> for OAuthFlows` rejects multi-flow instead of silently dropping.
    let multi_flows = V03OAuthFlows {
        implicit: Some(ImplicitOAuthFlow {
            authorization_url: "https://idp.example.com/auth".to_owned(),
            refresh_url: None,
            scopes: BTreeMap::new(),
        }),
        client_credentials: Some(oms_a2a::model::ClientCredentialsOAuthFlow {
            token_url: "https://idp.example.com/token".to_owned(),
            refresh_url: None,
            scopes: BTreeMap::new(),
        }),
        authorization_code: None,
        password: None,
    };
    assert!(OAuthFlows::try_from(multi_flows).is_err());

    // 3. `V03Part::Data` rejects non-object JSON (both deserialize and `TryFrom<&Part>`).
    assert!(
        serde_json::from_value::<V03Part>(json!({"kind": "data", "data": [1, 2, 3]})).is_err(),
        "V03Part::Data must reject array payload"
    );
    assert!(
        serde_json::from_value::<V03Part>(json!({"kind": "data", "data": "scalar"})).is_err(),
        "V03Part::Data must reject scalar payload"
    );
    let non_obj_v1_part = Part::data(json!([1, 2, 3]));
    assert!(V03Part::try_from(&non_obj_v1_part).is_err());

    // 4. `V03Message.kind` & `V03Task.kind` reject wrong `kind`, and `V03Task.contextId` is required!
    assert!(
        serde_json::from_value::<V03Message>(json!({
            "kind": "not-a-message",
            "messageId": "m1",
            "role": "user",
            "parts": [{"kind": "text", "text": "hi"}]
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<V03Task>(json!({
            "kind": "not-a-task",
            "id": "t1",
            "contextId": "c1",
            "status": {"state": "working"}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<V03Task>(json!({
            "kind": "task",
            "id": "t1",
            "status": {"state": "working"}
        }))
        .is_err(),
        "V03Task without required contextId must be rejected"
    );
}
