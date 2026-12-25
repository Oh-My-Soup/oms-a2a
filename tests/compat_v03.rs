//! Integration tests for bidirectional A2A v0.3.0 <-> v1.0.1 compatibility across Agent Cards,
//! parts, enums, messages, tasks, streaming events, push configs, JSON-RPC methods, and version
//! negotiation.

use oms_a2a::{
    compat::{
        A2aMethod, DetectedCardVersion, ProtocolVersion, V03Message, V03MessageSendParams, V03Part,
        V03Role, V03StreamEvent, V03Task, V03TaskPushNotificationConfig, V03TaskState,
        map_v1_method_to_v03, map_v03_method_to_v1, parse_agent_card_any_version, v1_card_to_v03,
        v1_send_response_to_v03, v03_send_response_to_v1,
    },
    error::A2aError,
    model::{
        Message, Part, PartContent, Role, SecurityScheme, SendMessageRequest, SendMessageResponse,
        StreamResponse, Task, TaskPushNotificationConfig, TaskState,
    },
};
use serde_json::json;

#[test]
fn v03_agent_card_normalizes_to_v1_and_exports_back_to_v03() {
    let v03_json = json!({
        "protocolVersion": "0.3.0",
        "name": "Legacy Travel Agent",
        "description": "Books flights using A2A 0.3",
        "url": "https://travel.example.com/rpc",
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [
            {"url": "https://travel.example.com/rpc", "transport": "JSONRPC"},
            {"url": "https://travel.example.com/rest", "transport": "HTTP+JSON"}
        ],
        "version": "2.1.0",
        "capabilities": {
            "streaming": true,
            "pushNotifications": true,
            "stateTransitionHistory": true
        },
        "supportsAuthenticatedExtendedCard": true,
        "securitySchemes": {
            "apiKey": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Travel-Key",
                "description": "Partner key"
            },
            "bearer": {
                "type": "http",
                "scheme": "Bearer",
                "bearerFormat": "JWT"
            },
            "oidc": {
                "type": "openIdConnect",
                "openIdConnectUrl": "https://idp.example.com/.well-known/openid-configuration"
            },
            "mtls": {
                "type": "mutualTLS",
                "description": "mTLS cert"
            }
        },
        "security": [
            {"bearer": ["flights:book"]},
            {"apiKey": [], "mtls": []}
        ],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {
                "id": "book-flight",
                "name": "Book Flight",
                "description": "Books a flight itinerary",
                "tags": ["travel", "flights"],
                "security": [{"bearer": ["flights:book"]}]
            }
        ]
    });

    let (v1_card, detected) =
        parse_agent_card_any_version(&serde_json::to_string(&v03_json).unwrap()).unwrap();
    assert_eq!(detected, DetectedCardVersion::V03);
    assert_eq!(v1_card.supported_interfaces.len(), 2);
    assert_eq!(
        v1_card.supported_interfaces[0].url,
        "https://travel.example.com/rpc"
    );
    assert_eq!(v1_card.supported_interfaces[0].protocol_binding, "JSONRPC");
    assert_eq!(v1_card.supported_interfaces[0].protocol_version, "0.3");
    assert_eq!(
        v1_card.supported_interfaces[1].protocol_binding,
        "HTTP+JSON"
    );
    assert_eq!(v1_card.capabilities.extended_agent_card, Some(true));
    assert_eq!(v1_card.security_requirements.len(), 2);
    assert_eq!(
        v1_card.security_requirements[0].schemes["bearer"].list,
        vec!["flights:book"]
    );
    assert!(matches!(
        v1_card.security_schemes["apiKey"],
        SecurityScheme::ApiKey(_)
    ));
    assert!(matches!(
        v1_card.security_schemes["mtls"],
        SecurityScheme::MutualTls(_)
    ));
    assert_eq!(
        v1_card.skills[0].security_requirements[0].schemes["bearer"].list,
        vec!["flights:book"]
    );

    // Export back to v0.3.0 and verify structure.
    let exported = v1_card_to_v03(&v1_card).unwrap();
    assert_eq!(exported.url, "https://travel.example.com/rpc");
    assert_eq!(exported.preferred_transport.as_deref(), Some("JSONRPC"));
    assert_eq!(exported.supports_authenticated_extended_card, Some(true));
    assert_eq!(exported.additional_interfaces.len(), 2);
    assert_eq!(exported.security[0]["bearer"], vec!["flights:book"]);

    // Canonical v1.0.1 card is detected as V1.
    let v1_json = serde_json::to_string(&v1_card).unwrap();
    let (reparsed, detected_v1) = parse_agent_card_any_version(&v1_json).unwrap();
    assert_eq!(detected_v1, DetectedCardVersion::V1);
    assert_eq!(reparsed, v1_card);
}

#[test]
fn v03_parts_enums_and_messages_convert_bidirectionally() {
    let state_pairs = [
        ("submitted", TaskState::Submitted),
        ("working", TaskState::Working),
        ("input-required", TaskState::InputRequired),
        ("completed", TaskState::Completed),
        ("canceled", TaskState::Canceled),
        ("failed", TaskState::Failed),
        ("rejected", TaskState::Rejected),
        ("auth-required", TaskState::AuthRequired),
        ("unknown", TaskState::Unspecified),
    ];
    for (wire, expected_v1) in state_pairs {
        let v03_state: V03TaskState = serde_json::from_value(json!(wire)).unwrap();
        let v1_state = TaskState::from(v03_state);
        assert_eq!(v1_state, expected_v1);
        let back = V03TaskState::from(v1_state);
        assert_eq!(serde_json::to_value(back).unwrap(), json!(wire));
    }

    assert_eq!(
        Role::from(serde_json::from_value::<V03Role>(json!("user")).unwrap()),
        Role::User
    );
    assert_eq!(
        Role::from(serde_json::from_value::<V03Role>(json!("agent")).unwrap()),
        Role::Agent
    );

    // Text, FileWithBytes (`bytes` & Appendix A.2.1 `fileWithBytes`), FileWithUri, and Data parts.
    let parts_json = json!([
        {"kind": "text", "text": "hello"},
        {"kind": "file", "file": {"bytes": "AQID", "name": "bin.dat", "mimeType": "application/octet-stream"}},
        {"kind": "file", "file": {"fileWithBytes": "BAUG", "name": "alt.dat", "mimeType": "application/octet-stream"}},
        {"kind": "file", "file": {"uri": "https://files.example.com/a.pdf", "name": "a.pdf", "mimeType": "application/pdf"}},
        {"kind": "data", "data": {"k": 1}}
    ]);
    let v03_parts: Vec<V03Part> = serde_json::from_value(parts_json).unwrap();
    let v1_parts: Vec<Part> = v03_parts
        .into_iter()
        .map(Part::try_from)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(v1_parts[0].content, PartContent::Text("hello".to_owned()));
    assert_eq!(v1_parts[1].content, PartContent::Raw(vec![1, 2, 3]));
    assert_eq!(v1_parts[1].filename.as_deref(), Some("bin.dat"));
    assert_eq!(v1_parts[2].content, PartContent::Raw(vec![4, 5, 6]));
    assert_eq!(
        v1_parts[3].content,
        PartContent::Url("https://files.example.com/a.pdf".to_owned())
    );
    assert_eq!(v1_parts[4].content, PartContent::Data(json!({"k": 1})));

    // Converting back to v0.3 emits `kind` discriminators cleanly.
    let v03_roundtrip: Vec<V03Part> = v1_parts
        .iter()
        .map(V03Part::try_from)
        .collect::<Result<_, _>>()
        .unwrap();
    let rt_json = serde_json::to_value(&v03_roundtrip).unwrap();
    assert_eq!(rt_json[0]["kind"], json!("text"));
    assert_eq!(rt_json[1]["kind"], json!("file"));
    assert_eq!(rt_json[1]["file"]["bytes"], json!("AQID"));
    assert_eq!(
        rt_json[3]["file"]["uri"],
        json!("https://files.example.com/a.pdf")
    );
    assert_eq!(rt_json[4]["kind"], json!("data"));

    // Invalid FilePart with both bytes and uri is rejected.
    let bad_file: V03Part = serde_json::from_value(json!({
        "kind": "file",
        "file": {"bytes": "AQID", "uri": "https://example.com/dup"}
    }))
    .unwrap();
    assert!(Part::try_from(bad_file).is_err());

    // Message and Task round-trip.
    let v03_msg: V03Message = serde_json::from_value(json!({
        "kind": "message",
        "messageId": "m-1",
        "role": "user",
        "parts": [{"kind": "text", "text": "hi"}]
    }))
    .unwrap();
    let v1_msg = Message::try_from(v03_msg).unwrap();
    assert_eq!(v1_msg.role, Role::User);
    let back_msg = V03Message::try_from(&v1_msg).unwrap();
    assert_eq!(back_msg.kind, "message");
    assert_eq!(back_msg.role, V03Role::User);

    let v03_task: V03Task = serde_json::from_value(json!({
        "kind": "task",
        "id": "t-1",
        "contextId": "c-1",
        "status": {"state": "input-required", "timestamp": "2025-10-28T10:00:00Z"}
    }))
    .unwrap();
    let v1_task = Task::try_from(v03_task).unwrap();
    assert_eq!(v1_task.status.state, TaskState::InputRequired);
    let back_task = V03Task::try_from(&v1_task).unwrap();
    assert_eq!(back_task.kind, "task");
    assert_eq!(back_task.status.state, V03TaskState::InputRequired);
}

#[test]
fn v03_streaming_events_and_send_params_convert_bidirectionally() {
    let params_json = json!({
        "message": {
            "kind": "message",
            "messageId": "msg-v03",
            "role": "user",
            "parts": [{"kind": "text", "text": "run report"}]
        },
        "configuration": {
            "acceptedOutputModes": ["text/plain"],
            "blocking": false,
            "historyLength": 4,
            "pushNotificationConfig": {
                "url": "https://client.example.com/hook",
                "token": "tok-123",
                "authentication": {
                    "schemes": ["Bearer"],
                    "credentials": "cred-123"
                }
            }
        }
    });

    let v03_params: V03MessageSendParams = serde_json::from_value(params_json).unwrap();
    let v1_req = SendMessageRequest::try_from(v03_params).unwrap();
    let cfg = v1_req.configuration.as_ref().unwrap();
    assert!(cfg.return_immediately);
    assert_eq!(cfg.history_length, Some(4));
    let push = cfg.task_push_notification_config.as_ref().unwrap();
    assert_eq!(push.authentication.as_ref().unwrap().scheme, "Bearer");

    let back_params = V03MessageSendParams::try_from(&v1_req).unwrap();
    assert_eq!(back_params.configuration.unwrap().blocking, Some(false));

    // Push config wrapper round-trip.
    let v03_push: V03TaskPushNotificationConfig = serde_json::from_value(json!({
        "taskId": "task-9",
        "pushNotificationConfig": {
            "id": "cfg-9",
            "url": "https://client.example.com/hook",
            "authentication": {"schemes": ["Bearer"], "credentials": "tok"}
        }
    }))
    .unwrap();
    let v1_push = TaskPushNotificationConfig::try_from(v03_push).unwrap();
    assert_eq!(v1_push.task_id.as_ref().unwrap().as_str(), "task-9");
    let v03_push_back = V03TaskPushNotificationConfig::try_from(&v1_push).unwrap();
    assert_eq!(v03_push_back.task_id.as_str(), "task-9");

    // Streaming status update + SendMessageResponse round-trip.
    let v03_status: V03StreamEvent = serde_json::from_value(json!({
        "kind": "status-update",
        "taskId": "task-9",
        "contextId": "ctx-9",
        "status": {"state": "completed"},
        "final": true
    }))
    .unwrap();
    let v1_stream = StreamResponse::try_from(v03_status).unwrap();
    let v03_back = V03StreamEvent::try_from(&v1_stream).unwrap();
    assert_eq!(
        serde_json::to_value(&v03_back).unwrap()["final"],
        json!(true)
    );
    assert_eq!(
        serde_json::to_value(&v03_back).unwrap()["kind"],
        json!("status-update")
    );

    let send_resp = SendMessageResponse::Message(Message::agent_text("pong"));
    let v03_send_resp = v1_send_response_to_v03(&send_resp).unwrap();
    assert_eq!(v03_send_response_to_v1(v03_send_resp).unwrap(), send_resp);
}

#[test]
fn v03_and_v1_jsonrpc_methods_and_a2a_version_header_negotiate_bidirectionally() {
    let mappings = [
        ("message/send", "SendMessage", A2aMethod::SendMessage),
        (
            "message/stream",
            "SendStreamingMessage",
            A2aMethod::SendStreamingMessage,
        ),
        ("tasks/get", "GetTask", A2aMethod::GetTask),
        ("tasks/cancel", "CancelTask", A2aMethod::CancelTask),
        (
            "tasks/resubscribe",
            "SubscribeToTask",
            A2aMethod::SubscribeToTask,
        ),
        (
            "tasks/pushNotificationConfig/set",
            "CreateTaskPushNotificationConfig",
            A2aMethod::CreateTaskPushNotificationConfig,
        ),
        (
            "tasks/pushNotificationConfig/get",
            "GetTaskPushNotificationConfig",
            A2aMethod::GetTaskPushNotificationConfig,
        ),
        (
            "tasks/pushNotificationConfig/list",
            "ListTaskPushNotificationConfigs",
            A2aMethod::ListTaskPushNotificationConfigs,
        ),
        (
            "tasks/pushNotificationConfig/delete",
            "DeleteTaskPushNotificationConfig",
            A2aMethod::DeleteTaskPushNotificationConfig,
        ),
        (
            "agent/getAuthenticatedExtendedCard",
            "GetExtendedAgentCard",
            A2aMethod::GetExtendedAgentCard,
        ),
    ];

    for (v03, v1, expected) in mappings {
        assert_eq!(map_v03_method_to_v1(v03), Some(v1));
        assert_eq!(map_v1_method_to_v03(v1), Some(v03));
        assert_eq!(
            A2aMethod::parse_any_version(v03).unwrap(),
            (expected, ProtocolVersion::V0_3)
        );
        assert_eq!(
            A2aMethod::parse_any_version(v1).unwrap(),
            (expected, ProtocolVersion::V1_0)
        );
    }

    assert_eq!(
        A2aMethod::parse_any_version("ListTasks").unwrap(),
        (A2aMethod::ListTasks, ProtocolVersion::V1_0)
    );
    assert_eq!(map_v1_method_to_v03("ListTasks"), None);
    assert!(matches!(
        A2aMethod::parse_any_version("tasks/unknown"),
        Err(A2aError::MethodNotFound { .. })
    ));

    // Section 3.6.2: empty or omitted `A2A-Version` MUST default to `0.3`.
    let both = [ProtocolVersion::V0_3, ProtocolVersion::V1_0];
    assert_eq!(
        ProtocolVersion::negotiate(None, &both).unwrap(),
        ProtocolVersion::V0_3
    );
    assert_eq!(
        ProtocolVersion::negotiate(Some(""), &both).unwrap(),
        ProtocolVersion::V0_3
    );
    assert_eq!(
        ProtocolVersion::negotiate(Some("0.3"), &both).unwrap(),
        ProtocolVersion::V0_3
    );
    assert_eq!(
        ProtocolVersion::negotiate(Some("1.0"), &both).unwrap(),
        ProtocolVersion::V1_0
    );

    // Patch versions MUST be ignored per Section 3.6 (`1.0.1` -> `1.0`, `0.3.0` -> `0.3`).
    assert_eq!(
        ProtocolVersion::negotiate(Some("1.0.1"), &both).unwrap(),
        ProtocolVersion::V1_0
    );
    assert_eq!(
        ProtocolVersion::negotiate(Some("0.3.0"), &both).unwrap(),
        ProtocolVersion::V0_3
    );

    // Unsupported version returns VersionNotSupportedError.
    assert!(matches!(
        ProtocolVersion::negotiate(Some("0.5"), &both),
        Err(A2aError::VersionNotSupported { .. })
    ));
    assert!(matches!(
        ProtocolVersion::negotiate(None, &[ProtocolVersion::V1_0]),
        Err(A2aError::VersionNotSupported { .. })
    ));
}
