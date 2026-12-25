//! Integration tests verifying canonical `lf.a2a.v1` protobuf wire encoding/decoding, exact field
//! tag numbers from `a2a_v1.0.1.proto`, and Google well-known/RPC types without `protoc`.

use std::collections::BTreeMap;

use oms_a2a::{
    model::{
        AgentCapabilities, AgentCard, AgentCardSignature, AgentExtension, AgentInterface,
        AgentProvider, AgentSkill, ApiKeySecurityScheme, Artifact, ArtifactId, AuthenticationInfo,
        AuthorizationCodeOAuthFlow, CancelTaskRequest, ContextId,
        DeleteTaskPushNotificationConfigRequest, ExtensionUri, GetExtendedAgentCardRequest,
        GetTaskPushNotificationConfigRequest, GetTaskRequest, HttpAuthSecurityScheme,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, Message, MessageId, MetadataMap,
        MutualTlsSecurityScheme, OAuth2SecurityScheme, OAuthFlows, OpenIdConnectSecurityScheme,
        PROTOCOL_BINDING_GRPC, Part, PushConfigId, Role, SecretString, SecurityRequirement,
        SecurityScheme, SendMessageConfiguration, SendMessageRequest, SendMessageResponse,
        StreamResponse, StringList, SubscribeToTaskRequest, Task, TaskArtifactUpdateEvent, TaskId,
        TaskPushNotificationConfig, TaskState, TaskStatus, TaskStatusUpdateEvent, TenantId,
        Timestamp,
    },
    proto::{
        MAX_PROTO_STRUCT_DEPTH, ProtoAgentCard, ProtoAny, ProtoCancelTaskRequest,
        ProtoDeleteTaskPushNotificationConfigRequest, ProtoGetExtendedAgentCardRequest,
        ProtoGetTaskPushNotificationConfigRequest, ProtoGetTaskRequest,
        ProtoListTaskPushNotificationConfigsRequest, ProtoListTaskPushNotificationConfigsResponse,
        ProtoListTasksRequest, ProtoListTasksResponse, ProtoSendMessageRequest,
        ProtoSendMessageResponse, ProtoStreamResponse, ProtoSubscribeToTaskRequest, ProtoTask,
        ProtoTaskPushNotificationConfig, RpcBadRequest, RpcErrorInfo, RpcFieldViolation, RpcStatus,
        TYPE_URL_BAD_REQUEST, TYPE_URL_ERROR_INFO, decode_domain, encode_domain,
        json_to_proto_value, proto_value_to_json,
    },
};
use prost::Message as _;
use serde_json::{Value, json};

#[test]
fn protobuf_wire_round_trip_preserves_every_field_number_and_message_type() {
    let mut meta: MetadataMap = BTreeMap::new();
    meta.insert("traceId".to_owned(), json!("abc-123"));
    meta.insert(
        "nested".to_owned(),
        json!({"flag": true, "items": [1.0, null, "ok"]}),
    );

    let msg = Message {
        message_id: MessageId::new("msg-1").unwrap(),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        task_id: Some(TaskId::new("task-1").unwrap()),
        role: Role::User,
        parts: vec![
            Part::text("hello").with_media_type("text/plain"),
            Part::raw(vec![0, 1, 2, 255])
                .with_filename("blob.bin")
                .with_media_type("application/octet-stream"),
            Part::url("https://storage.example.com/f.txt"),
            Part::data(json!({"count": 3.0, "empty": null, "ok": true}))
                .with_metadata(meta.clone()),
        ],
        metadata: Some(meta.clone()),
        extensions: vec![ExtensionUri::new("https://example.com/ext/v1").unwrap()],
        reference_task_ids: vec![TaskId::new("ref-task-0").unwrap()],
    };

    let artifact = Artifact {
        artifact_id: ArtifactId::new("art-1").unwrap(),
        name: Some("Output".to_owned()),
        description: Some("Computed result".to_owned()),
        parts: vec![Part::text("result body")],
        metadata: Some(meta.clone()),
        extensions: vec![ExtensionUri::new("https://example.com/ext/v1").unwrap()],
    };

    let task = Task {
        id: TaskId::new("task-1").unwrap(),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        status: TaskStatus {
            state: TaskState::Working,
            message: Some(msg.clone()),
            timestamp: Some(Timestamp::parse_iso8601_utc("2025-11-09T10:30:00.125Z").unwrap()),
        },
        artifacts: Some(vec![artifact.clone()]),
        history: Some(vec![msg.clone()]),
        metadata: Some(meta.clone()),
    };

    let task_bytes = encode_domain::<Task, ProtoTask>(&task).unwrap();
    let decoded_task = decode_domain::<Task, ProtoTask>(&task_bytes).unwrap();
    assert_eq!(decoded_task, task);

    let push_cfg = TaskPushNotificationConfig {
        tenant: Some(TenantId::new("t-1").unwrap()),
        id: Some(PushConfigId::new("pc-1").unwrap()),
        task_id: Some(TaskId::new("task-1").unwrap()),
        url: "https://hooks.example.com/a2a".to_owned(),
        token: Some(SecretString::new("hook-secret")),
        authentication: Some(AuthenticationInfo {
            scheme: "Bearer".to_owned(),
            credentials: Some(SecretString::new("bearer-secret")),
        }),
    };
    let push_bytes =
        encode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&push_cfg)
            .unwrap();
    let decoded_push =
        decode_domain::<TaskPushNotificationConfig, ProtoTaskPushNotificationConfig>(&push_bytes)
            .unwrap();
    assert_eq!(decoded_push, push_cfg);

    let send_req = SendMessageRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        message: msg.clone(),
        configuration: Some(SendMessageConfiguration {
            accepted_output_modes: vec!["text/plain".to_owned()],
            task_push_notification_config: Some(push_cfg.clone()),
            history_length: Some(5),
            return_immediately: true,
        }),
        metadata: Some(meta.clone()),
    };
    let send_req_bytes =
        encode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&send_req).unwrap();
    assert_eq!(
        decode_domain::<SendMessageRequest, ProtoSendMessageRequest>(&send_req_bytes).unwrap(),
        send_req
    );

    let send_resp = SendMessageResponse::Task(task.clone());
    let send_resp_bytes =
        encode_domain::<SendMessageResponse, ProtoSendMessageResponse>(&send_resp).unwrap();
    assert_eq!(
        decode_domain::<SendMessageResponse, ProtoSendMessageResponse>(&send_resp_bytes).unwrap(),
        send_resp
    );

    let stream_events = [
        StreamResponse::Task(task.clone()),
        StreamResponse::Message(msg),
        StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
            task_id: task.id.clone(),
            context_id: ContextId::new("ctx-1").unwrap(),
            status: task.status.clone(),
            metadata: Some(meta.clone()),
        }),
        StreamResponse::ArtifactUpdate(TaskArtifactUpdateEvent {
            task_id: task.id.clone(),
            context_id: ContextId::new("ctx-1").unwrap(),
            artifact,
            append: true,
            last_chunk: true,
            metadata: Some(meta.clone()),
        }),
    ];
    for event in stream_events {
        let bytes = encode_domain::<StreamResponse, ProtoStreamResponse>(&event).unwrap();
        assert_eq!(
            decode_domain::<StreamResponse, ProtoStreamResponse>(&bytes).unwrap(),
            event
        );
    }

    // All task / push / extended-card request & response messages.
    let get_req = GetTaskRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        id: TaskId::new("task-1").unwrap(),
        history_length: Some(0),
    };
    assert_eq!(
        decode_domain::<GetTaskRequest, ProtoGetTaskRequest>(
            &ProtoGetTaskRequest::from(&get_req).encode_to_vec()
        )
        .unwrap(),
        get_req
    );

    let list_req = ListTasksRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        status: Some(TaskState::Working),
        page_size: Some(25),
        page_token: Some("cursor-abc".to_owned()),
        history_length: Some(2),
        status_timestamp_after: Some(Timestamp::parse_iso8601_utc("2025-01-01T00:00:00Z").unwrap()),
        include_artifacts: Some(true),
    };
    assert_eq!(
        decode_domain::<ListTasksRequest, ProtoListTasksRequest>(
            &ProtoListTasksRequest::from(&list_req).encode_to_vec()
        )
        .unwrap(),
        list_req
    );

    let list_resp = ListTasksResponse {
        tasks: vec![task],
        next_page_token: "next-tok".to_owned(),
        page_size: 25,
        total_size: 100,
    };
    let list_resp_bytes =
        encode_domain::<ListTasksResponse, ProtoListTasksResponse>(&list_resp).unwrap();
    assert_eq!(
        decode_domain::<ListTasksResponse, ProtoListTasksResponse>(&list_resp_bytes).unwrap(),
        list_resp
    );

    let cancel_req = CancelTaskRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        id: TaskId::new("task-1").unwrap(),
        metadata: Some(meta),
    };
    let cancel_bytes =
        encode_domain::<CancelTaskRequest, ProtoCancelTaskRequest>(&cancel_req).unwrap();
    assert_eq!(
        decode_domain::<CancelTaskRequest, ProtoCancelTaskRequest>(&cancel_bytes).unwrap(),
        cancel_req
    );

    let sub_req = SubscribeToTaskRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        id: TaskId::new("task-1").unwrap(),
    };
    assert_eq!(
        decode_domain::<SubscribeToTaskRequest, ProtoSubscribeToTaskRequest>(
            &ProtoSubscribeToTaskRequest::from(&sub_req).encode_to_vec()
        )
        .unwrap(),
        sub_req
    );

    let get_push = GetTaskPushNotificationConfigRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        task_id: TaskId::new("task-1").unwrap(),
        id: PushConfigId::new("pc-1").unwrap(),
    };
    assert_eq!(
        decode_domain::<
            GetTaskPushNotificationConfigRequest,
            ProtoGetTaskPushNotificationConfigRequest,
        >(&ProtoGetTaskPushNotificationConfigRequest::from(&get_push).encode_to_vec())
        .unwrap(),
        get_push
    );

    let del_push = DeleteTaskPushNotificationConfigRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
        task_id: TaskId::new("task-1").unwrap(),
        id: PushConfigId::new("pc-1").unwrap(),
    };
    assert_eq!(
        decode_domain::<
            DeleteTaskPushNotificationConfigRequest,
            ProtoDeleteTaskPushNotificationConfigRequest,
        >(&ProtoDeleteTaskPushNotificationConfigRequest::from(&del_push).encode_to_vec())
        .unwrap(),
        del_push
    );

    let list_push_resp = ListTaskPushNotificationConfigsResponse {
        configs: vec![push_cfg],
        next_page_token: String::new(),
    };
    assert_eq!(
        decode_domain::<
            ListTaskPushNotificationConfigsResponse,
            ProtoListTaskPushNotificationConfigsResponse,
        >(
            &ProtoListTaskPushNotificationConfigsResponse::from(&list_push_resp).encode_to_vec()
        )
        .unwrap(),
        list_push_resp
    );

    let ext_card_req = GetExtendedAgentCardRequest {
        tenant: Some(TenantId::new("t-1").unwrap()),
    };
    assert_eq!(
        decode_domain::<GetExtendedAgentCardRequest, ProtoGetExtendedAgentCardRequest>(
            &ProtoGetExtendedAgentCardRequest::from(&ext_card_req).encode_to_vec()
        )
        .unwrap(),
        ext_card_req
    );

    // Full AgentCard with all 5 security schemes and optional fields.
    let mut security_schemes = BTreeMap::new();
    security_schemes.insert(
        "k".to_owned(),
        SecurityScheme::ApiKey(ApiKeySecurityScheme {
            description: Some("key".to_owned()),
            location: "header".to_owned(),
            name: "X-Key".to_owned(),
        }),
    );
    security_schemes.insert(
        "h".to_owned(),
        SecurityScheme::HttpAuth(HttpAuthSecurityScheme {
            description: None,
            scheme: "Bearer".to_owned(),
            bearer_format: Some("JWT".to_owned()),
        }),
    );
    security_schemes.insert(
        "o".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::AuthorizationCode(AuthorizationCodeOAuthFlow {
                authorization_url: "https://idp/auth".to_owned(),
                token_url: "https://idp/tok".to_owned(),
                refresh_url: None,
                scopes: BTreeMap::from([("read".to_owned(), "Read".to_owned())]),
                pkce_required: true,
            }),
            oauth2_metadata_url: None,
        }),
    );
    security_schemes.insert(
        "i".to_owned(),
        SecurityScheme::OpenIdConnect(OpenIdConnectSecurityScheme {
            description: None,
            open_id_connect_url: "https://idp/.well-known/openid-configuration".to_owned(),
        }),
    );
    security_schemes.insert(
        "m".to_owned(),
        SecurityScheme::MutualTls(MutualTlsSecurityScheme {
            description: Some("mTLS".to_owned()),
        }),
    );
    let card = AgentCard {
        name: "Proto Agent".to_owned(),
        description: "gRPC capable".to_owned(),
        supported_interfaces: vec![AgentInterface {
            url: "https://grpc.example.com".to_owned(),
            protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
            tenant: Some(TenantId::new("t-1").unwrap()),
            protocol_version: "1.0".to_owned(),
        }],
        provider: Some(AgentProvider {
            url: "https://oms.dev".to_owned(),
            organization: "OMS".to_owned(),
        }),
        version: "1.0.1".to_owned(),
        documentation_url: Some("https://docs.oms.dev".to_owned()),
        capabilities: AgentCapabilities {
            streaming: Some(false),
            push_notifications: Some(true),
            extensions: vec![AgentExtension {
                uri: ExtensionUri::new("https://oms.dev/ext/1").unwrap(),
                description: None,
                required: true,
                params: None,
            }],
            extended_agent_card: None,
        },
        security_schemes,
        security_requirements: vec![SecurityRequirement {
            schemes: BTreeMap::from([("h".to_owned(), StringList::new(["read"]))]),
        }],
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "s1".to_owned(),
            name: "Skill".to_owned(),
            description: "Desc".to_owned(),
            tags: vec!["tag".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: vec![AgentCardSignature {
            protected: "cHJvdGVjdGVk".to_owned(),
            signature: "c2ln".to_owned(),
            header: None,
        }],
        icon_url: Some(String::new()),
    };
    let card_bytes = encode_domain::<AgentCard, ProtoAgentCard>(&card).unwrap();
    let decoded_card = decode_domain::<AgentCard, ProtoAgentCard>(&card_bytes).unwrap();
    assert_eq!(decoded_card, card);
}

#[test]
fn list_task_push_notification_configs_request_uses_proto_tag_4_for_tenant() {
    let req = ListTaskPushNotificationConfigsRequest {
        tenant: Some(TenantId::new("tenant-four").unwrap()),
        task_id: TaskId::new("task-one").unwrap(),
        page_size: Some(10),
        page_token: Some("tok-three".to_owned()),
    };
    let wire = ProtoListTaskPushNotificationConfigsRequest::from(&req).encode_to_vec();

    // Verify raw wire tags directly:
    // tag 1 (wire type 2 => 0x0a) = task_id
    // tag 2 (wire type 0 => 0x10) = page_size
    // tag 3 (wire type 2 => 0x1a) = page_token
    // tag 4 (wire type 2 => 0x22) = tenant
    assert!(wire.windows(2).any(|win| win == [0x0a, 8])); // "task-one" len 8
    assert!(wire.windows(2).any(|win| win == [0x10, 10])); // page_size 10
    assert!(wire.windows(2).any(|win| win == [0x1a, 9])); // "tok-three" len 9
    assert!(wire.windows(2).any(|win| win == [0x22, 11])); // "tenant-four" len 11

    let decoded = decode_domain::<
        ListTaskPushNotificationConfigsRequest,
        ProtoListTaskPushNotificationConfigsRequest,
    >(&wire)
    .unwrap();
    assert_eq!(decoded, req);
}

#[test]
fn well_known_struct_value_timestamp_and_rpc_any_round_trip() {
    let sample = json!({
        "null": null,
        "bool": true,
        "num": 42.5,
        "str": "hello",
        "arr": [1.0, "two", false, null]
    });
    let proto_val = json_to_proto_value(&sample).unwrap();
    let roundtrip = proto_value_to_json(&proto_val).unwrap();
    assert_eq!(roundtrip, sample);

    // Nesting beyond MAX_PROTO_STRUCT_DEPTH is rejected cleanly without stack overflow.
    let mut deep = Value::Null;
    for _ in 0..=MAX_PROTO_STRUCT_DEPTH {
        deep = Value::Array(vec![deep]);
    }
    assert!(json_to_proto_value(&deep).is_err());

    // google.rpc.Status packing ErrorInfo + BadRequest into Any.
    let info = RpcErrorInfo {
        reason: "TASK_NOT_FOUND".to_owned(),
        domain: "a2a-protocol.org".to_owned(),
        metadata: BTreeMap::from([("taskId".to_owned(), "t-9".to_owned())]),
    };
    let bad_req = RpcBadRequest {
        field_violations: vec![RpcFieldViolation {
            field: "message.parts".to_owned(),
            description: "required".to_owned(),
        }],
    };
    let status = RpcStatus {
        code: 5,
        message: "not found".to_owned(),
        details: vec![
            ProtoAny::pack(TYPE_URL_ERROR_INFO, &info),
            ProtoAny::pack(TYPE_URL_BAD_REQUEST, &bad_req),
        ],
    };
    let bytes = status.encode_to_vec();
    let decoded = RpcStatus::decode(bytes.as_slice()).unwrap();
    assert_eq!(
        decoded.details[0]
            .unpack::<RpcErrorInfo>(TYPE_URL_ERROR_INFO)
            .unwrap(),
        info
    );
    assert_eq!(
        decoded.details[1]
            .unpack::<RpcBadRequest>(TYPE_URL_BAD_REQUEST)
            .unwrap(),
        bad_req
    );
}
