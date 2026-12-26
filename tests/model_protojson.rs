//! Integration tests for the canonical A2A v1.0.1 data model, `ProtoJSON` serialization, typed
//! validated IDs, ISO 8601 UTC timestamps, and secret redaction.

use std::collections::BTreeMap;

use oms_a2a::{
    model::{
        AgentCapabilities, AgentCard, AgentCardSignature, AgentExtension, AgentInterface,
        AgentProvider, AgentSkill, ApiKeySecurityScheme, Artifact, ArtifactId, AuthenticationInfo,
        AuthorizationCodeOAuthFlow, ClientCredentialsOAuthFlow, ContextId, DeviceCodeOAuthFlow,
        ExtensionUri, HttpAuthSecurityScheme, ImplicitOAuthFlow, ListTasksResponse,
        MAX_EXTENSION_URI_BYTES, MAX_IDENTIFIER_BYTES, Message, MessageId, MutualTlsSecurityScheme,
        OAuth2SecurityScheme, OAuthFlows, OpenIdConnectSecurityScheme, PROTOCOL_BINDING_GRPC,
        PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, Part, PartContent, PasswordOAuthFlow,
        PushConfigId, Role, SecretString, SecurityRequirement, SecurityScheme,
        SendMessageConfiguration, SendMessageRequest, SendMessageResponse, StreamResponse,
        StringList, Task, TaskArtifactUpdateEvent, TaskId, TaskPushNotificationConfig, TaskState,
        TaskStatus, TaskStatusUpdateEvent, TenantId, Timestamp, redact_secrets_in_text,
    },
    proto::{ProtoAuthenticationInfo, ProtoTaskPushNotificationConfig},
    runtime::CallerIdentity,
    signing::PrivateSigningKey,
};
use serde_json::{Value, json};

#[test]
fn task_state_and_role_serialize_as_screaming_snake_case_protojson() {
    let states = [
        (
            TaskState::Unspecified,
            "TASK_STATE_UNSPECIFIED",
            false,
            false,
            false,
        ),
        (
            TaskState::Submitted,
            "TASK_STATE_SUBMITTED",
            false,
            false,
            true,
        ),
        (TaskState::Working, "TASK_STATE_WORKING", false, false, true),
        (
            TaskState::Completed,
            "TASK_STATE_COMPLETED",
            true,
            false,
            false,
        ),
        (TaskState::Failed, "TASK_STATE_FAILED", true, false, false),
        (
            TaskState::Canceled,
            "TASK_STATE_CANCELED",
            true,
            false,
            false,
        ),
        (
            TaskState::InputRequired,
            "TASK_STATE_INPUT_REQUIRED",
            false,
            true,
            true,
        ),
        (
            TaskState::Rejected,
            "TASK_STATE_REJECTED",
            true,
            false,
            false,
        ),
        (
            TaskState::AuthRequired,
            "TASK_STATE_AUTH_REQUIRED",
            false,
            true,
            true,
        ),
    ];

    for (state, expected, terminal, interrupted, cancelable) in states {
        let serialized = serde_json::to_value(state).unwrap();
        assert_eq!(serialized, Value::String(expected.to_owned()));
        let parsed: TaskState = serde_json::from_value(serialized).unwrap();
        assert_eq!(parsed, state);
        assert_eq!(TaskState::from_proto_name(expected), Some(state));
        assert_eq!(state.is_terminal(), terminal);
        assert_eq!(state.is_interrupted(), interrupted);
        assert_eq!(state.is_cancelable(), cancelable);
    }

    let roles = [
        (Role::Unspecified, "ROLE_UNSPECIFIED"),
        (Role::User, "ROLE_USER"),
        (Role::Agent, "ROLE_AGENT"),
    ];
    for (role, expected) in roles {
        let serialized = serde_json::to_value(role).unwrap();
        assert_eq!(serialized, Value::String(expected.to_owned()));
        let parsed: Role = serde_json::from_value(serialized).unwrap();
        assert_eq!(parsed, role);
        assert_eq!(Role::from_proto_name(expected), Some(role));
    }
}

#[test]
fn part_oneof_enforces_exactly_one_content_variant() {
    let text_part = Part::text("hello world").with_media_type("text/plain");
    let text_json = serde_json::to_value(&text_part).unwrap();
    assert_eq!(
        text_json,
        json!({"text": "hello world", "mediaType": "text/plain"})
    );
    assert_eq!(
        serde_json::from_value::<Part>(text_json).unwrap(),
        text_part
    );

    let raw_part = Part::raw(vec![0x89, 0x50, 0x4e, 0x47])
        .with_filename("sample.png")
        .with_media_type("image/png");
    let raw_json = serde_json::to_value(&raw_part).unwrap();
    assert_eq!(raw_json["raw"], json!("iVBORw=="));
    assert_eq!(raw_json["filename"], json!("sample.png"));
    assert_eq!(raw_json["mediaType"], json!("image/png"));
    assert_eq!(serde_json::from_value::<Part>(raw_json).unwrap(), raw_part);

    // Lenient base64 without padding must also decode per ProtoJSON bytes rules.
    let unpadded: Part = serde_json::from_value(json!({"raw": "iVBORw"})).unwrap();
    assert_eq!(
        unpadded.content,
        PartContent::Raw(vec![0x89, 0x50, 0x4e, 0x47])
    );

    let url_part = Part::url("https://storage.example.com/file.pdf").with_filename("file.pdf");
    let url_json = serde_json::to_value(&url_part).unwrap();
    assert_eq!(serde_json::from_value::<Part>(url_json).unwrap(), url_part);

    // `data: null` is a valid `google.protobuf.Value` null variant.
    let null_data: Part = serde_json::from_value(json!({"data": null})).unwrap();
    assert_eq!(null_data.content, PartContent::Data(Value::Null));

    // Structured data round-trip + unknown field tolerance (Section 5.7).
    let with_unknown: Part = serde_json::from_value(json!({
        "data": {"score": 42, "tags": ["a", "b"]},
        "mediaType": "application/json",
        "futureField": "ignored-safely"
    }))
    .unwrap();
    assert_eq!(
        with_unknown.content,
        PartContent::Data(json!({"score": 42, "tags": ["a", "b"]}))
    );

    // Zero variants must be rejected.
    assert!(serde_json::from_value::<Part>(json!({"mediaType": "text/plain"})).is_err());
    // Multiple content variants must be rejected.
    assert!(
        serde_json::from_value::<Part>(json!({"text": "hi", "url": "https://a.test"})).is_err()
    );
    assert!(serde_json::from_value::<Part>(json!({"text": "hi", "data": null})).is_err());
    assert!(
        serde_json::from_value::<Part>(json!({"raw": "AQID", "url": "https://a.test"})).is_err()
    );
}

#[test]
fn send_message_response_and_stream_response_enforce_single_oneof_variant() {
    let task = Task {
        id: TaskId::new("task-1").unwrap(),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        status: TaskStatus {
            state: TaskState::Completed,
            message: None,
            timestamp: Some(Timestamp::parse_iso8601_utc("2025-10-28T10:30:00.000Z").unwrap()),
        },
        artifacts: None,
        history: None,
        metadata: None,
    };
    let msg = Message::agent_text("direct answer");

    let send_task = SendMessageResponse::Task(task.clone());
    let send_task_json = serde_json::to_value(&send_task).unwrap();
    assert!(send_task_json.get("task").is_some());
    assert_eq!(
        serde_json::from_value::<SendMessageResponse>(send_task_json).unwrap(),
        send_task
    );

    let send_msg = SendMessageResponse::Message(msg.clone());
    let send_msg_json = serde_json::to_value(&send_msg).unwrap();
    assert!(send_msg_json.get("message").is_some());
    assert_eq!(
        serde_json::from_value::<SendMessageResponse>(send_msg_json).unwrap(),
        send_msg
    );

    // Empty or dual-populated SendMessageResponse fails closed.
    assert!(serde_json::from_value::<SendMessageResponse>(json!({})).is_err());
    assert!(
        serde_json::from_value::<SendMessageResponse>(json!({"task": task, "message": msg}))
            .is_err()
    );

    // All 4 StreamResponse variants round-trip cleanly.
    let status_ev = StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
        task_id: TaskId::new("task-1").unwrap(),
        context_id: ContextId::new("ctx-1").unwrap(),
        status: TaskStatus {
            state: TaskState::Working,
            message: None,
            timestamp: Some(Timestamp::parse_iso8601_utc("2025-10-28T10:31:00Z").unwrap()),
        },
        metadata: None,
    });
    let status_json = serde_json::to_value(&status_ev).unwrap();
    assert!(status_json.get("statusUpdate").is_some());
    assert_eq!(
        serde_json::from_value::<StreamResponse>(status_json).unwrap(),
        status_ev
    );

    let artifact_ev = StreamResponse::ArtifactUpdate(TaskArtifactUpdateEvent {
        task_id: TaskId::new("task-1").unwrap(),
        context_id: ContextId::new("ctx-1").unwrap(),
        artifact: Artifact {
            artifact_id: ArtifactId::new("art-1").unwrap(),
            name: Some("report".to_owned()),
            description: None,
            parts: vec![Part::text("chunk-1")],
            metadata: None,
            extensions: Vec::new(),
        },
        append: true,
        last_chunk: true,
        metadata: None,
    });
    let artifact_json = serde_json::to_value(&artifact_ev).unwrap();
    assert!(artifact_json.get("artifactUpdate").is_some());
    assert_eq!(artifact_json["artifactUpdate"]["lastChunk"], json!(true));
    assert_eq!(
        serde_json::from_value::<StreamResponse>(artifact_json).unwrap(),
        artifact_ev
    );

    assert!(serde_json::from_value::<StreamResponse>(json!({})).is_err());
    assert!(
        serde_json::from_value::<StreamResponse>(json!({
            "task": task,
            "message": msg
        }))
        .is_err()
    );
}

#[test]
fn agent_card_with_all_five_security_schemes_and_oauth_flows_round_trips() {
    let mut scopes = BTreeMap::new();
    scopes.insert("tasks:read".to_owned(), "Read tasks".to_owned());

    let mut security_schemes = BTreeMap::new();
    security_schemes.insert(
        "apiKey".to_owned(),
        SecurityScheme::ApiKey(ApiKeySecurityScheme {
            description: Some("Header API key".to_owned()),
            location: "header".to_owned(),
            name: "X-API-Key".to_owned(),
        }),
    );
    security_schemes.insert(
        "bearer".to_owned(),
        SecurityScheme::HttpAuth(HttpAuthSecurityScheme {
            description: Some("Bearer JWT".to_owned()),
            scheme: "Bearer".to_owned(),
            bearer_format: Some("JWT".to_owned()),
        }),
    );
    security_schemes.insert(
        "oauthAuthCode".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: Some("OAuth2 PKCE".to_owned()),
            flows: OAuthFlows::AuthorizationCode(AuthorizationCodeOAuthFlow {
                authorization_url: "https://auth.example.com/authorize".to_owned(),
                token_url: "https://auth.example.com/token".to_owned(),
                refresh_url: Some("https://auth.example.com/refresh".to_owned()),
                scopes: scopes.clone(),
                pkce_required: true,
            }),
            oauth2_metadata_url: Some(
                "https://auth.example.com/.well-known/oauth-authorization-server".to_owned(),
            ),
        }),
    );
    security_schemes.insert(
        "oauthClientCreds".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::ClientCredentials(ClientCredentialsOAuthFlow {
                token_url: "https://auth.example.com/token".to_owned(),
                refresh_url: None,
                scopes: scopes.clone(),
            }),
            oauth2_metadata_url: None,
        }),
    );
    security_schemes.insert(
        "oauthDevice".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::DeviceCode(DeviceCodeOAuthFlow {
                device_authorization_url: "https://auth.example.com/device".to_owned(),
                token_url: "https://auth.example.com/token".to_owned(),
                refresh_url: None,
                scopes: scopes.clone(),
            }),
            oauth2_metadata_url: None,
        }),
    );
    security_schemes.insert(
        "oauthImplicit".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::Implicit(ImplicitOAuthFlow {
                authorization_url: "https://auth.example.com/implicit".to_owned(),
                refresh_url: None,
                scopes: scopes.clone(),
            }),
            oauth2_metadata_url: None,
        }),
    );
    security_schemes.insert(
        "oauthPassword".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::Password(PasswordOAuthFlow {
                token_url: "https://auth.example.com/password".to_owned(),
                refresh_url: None,
                scopes,
            }),
            oauth2_metadata_url: None,
        }),
    );
    security_schemes.insert(
        "oidc".to_owned(),
        SecurityScheme::OpenIdConnect(OpenIdConnectSecurityScheme {
            description: Some("OIDC discovery".to_owned()),
            open_id_connect_url: "https://idp.example.com/.well-known/openid-configuration"
                .to_owned(),
        }),
    );
    security_schemes.insert(
        "mtls".to_owned(),
        SecurityScheme::MutualTls(MutualTlsSecurityScheme {
            description: Some("Client certificate mTLS".to_owned()),
        }),
    );

    let mut req_schemes = BTreeMap::new();
    req_schemes.insert("oauthAuthCode".to_owned(), StringList::new(["tasks:read"]));

    let card = AgentCard {
        name: "OMS Route Agent".to_owned(),
        description: "Plans multi-hop routes".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: "https://agent.example.com/a2a/rpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: Some(TenantId::new("tenant-alpha").unwrap()),
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "https://agent.example.com/a2a/grpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "https://agent.example.com/a2a/rest".to_owned(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: Some(AgentProvider {
            url: "https://oms.example.com".to_owned(),
            organization: "OMS".to_owned(),
        }),
        version: "1.0.1".to_owned(),
        documentation_url: Some("https://docs.oms.example.com".to_owned()),
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions: vec![AgentExtension {
                uri: ExtensionUri::new("https://oms.example.com/ext/audit/v1").unwrap(),
                description: Some("Audit metadata".to_owned()),
                required: false,
                params: None,
            }],
            extended_agent_card: Some(true),
        },
        security_schemes,
        security_requirements: vec![SecurityRequirement {
            schemes: req_schemes,
        }],
        default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "route-plan".to_owned(),
            name: "Route Planner".to_owned(),
            description: "Computes optimal routes".to_owned(),
            tags: vec!["routing".to_owned()],
            examples: vec!["Route from A to B".to_owned()],
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: vec![AgentCardSignature {
            protected: "eyJhbGciOiJFZERTQSJ9".to_owned(),
            signature: "c2ln".to_owned(),
            header: None,
        }],
        icon_url: Some("https://oms.example.com/icon.png".to_owned()),
    };

    let json = serde_json::to_value(&card).unwrap();
    assert_eq!(
        json["securitySchemes"]["oauthAuthCode"]["oauth2SecurityScheme"]["flows"]["authorizationCode"]
            ["pkceRequired"],
        json!(true)
    );
    assert_eq!(
        json["securityRequirements"][0]["schemes"]["oauthAuthCode"]["list"],
        json!(["tasks:read"])
    );
    let decoded: AgentCard = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, card);

    // Multi-variant SecurityScheme and OAuthFlows fail closed.
    assert!(
        serde_json::from_value::<SecurityScheme>(json!({
            "mtlsSecurityScheme": {},
            "httpAuthSecurityScheme": {"scheme": "Bearer"}
        }))
        .is_err()
    );
    assert!(serde_json::from_value::<OAuthFlows>(json!({})).is_err());
}

#[test]
fn typed_ids_enforce_bounds_and_reject_control_chars_and_path_separators() {
    let max_id = "a".repeat(MAX_IDENTIFIER_BYTES);
    let over_id = "a".repeat(MAX_IDENTIFIER_BYTES + 1);

    assert!(TaskId::new(max_id).is_ok());
    assert!(TaskId::new(over_id).is_err());
    assert!(TaskId::new("").is_err());
    assert!(TaskId::new("bad/id").is_err());
    assert!(TaskId::new("bad\\id").is_err());
    assert!(TaskId::new("..").is_err());
    assert!(TaskId::new("foo..bar").is_err());
    assert!(TaskId::new("bad\0id").is_err());
    assert!(TaskId::new("bad\nid").is_err());
    assert!(TaskId::new("bad\tid").is_err());

    assert!(ContextId::new("ctx-valid_123").is_ok());
    assert!(ContextId::new("../escape").is_err());
    assert!(MessageId::new("msg-1").is_ok());
    assert!(ArtifactId::new("art-1").is_ok());
    assert!(PushConfigId::new("cfg-1").is_ok());
    assert!(TenantId::new("tenant-1").is_ok());

    assert!(ExtensionUri::new("https://example.com/ext/v1").is_ok());
    assert!(ExtensionUri::new("urn:oms:a2a:ext:v1").is_ok());
    assert!(ExtensionUri::new("not-a-uri").is_err());
    assert!(ExtensionUri::new("https://example.com/bad space").is_err());
    assert!(ExtensionUri::new("https://example.com/bad\0null").is_err());
    let over_uri = format!(
        "https://example.com/{}",
        "x".repeat(MAX_EXTENSION_URI_BYTES)
    );
    assert!(ExtensionUri::new(over_uri).is_err());

    // Deserialization via serde also enforces boundary validation.
    let bad_req = json!({
        "message": {
            "messageId": "../evil",
            "role": "ROLE_USER",
            "parts": [{"text": "hello"}]
        }
    });
    assert!(serde_json::from_value::<SendMessageRequest>(bad_req).is_err());
}

#[test]
fn timestamp_enforces_iso8601_utc_z_and_leap_year_validation() {
    let cases = [
        ("1970-01-01T00:00:00Z", 0, 0, "1970-01-01T00:00:00Z"),
        (
            "2025-10-28T10:30:00.000Z",
            1_761_647_400,
            0,
            "2025-10-28T10:30:00Z",
        ),
        (
            "2025-10-28T14:25:33.142Z",
            1_761_661_533,
            142_000_000,
            "2025-10-28T14:25:33.142Z",
        ),
        (
            "2024-02-29T23:59:59.680794Z",
            1_709_251_199,
            680_794_000,
            "2024-02-29T23:59:59.680794Z",
        ),
        (
            "2024-02-29T23:59:59.123456789Z",
            1_709_251_199,
            123_456_789,
            "2024-02-29T23:59:59.123456789Z",
        ),
    ];

    for (raw, expected_secs, expected_nanos, expected_canonical) in cases {
        let parsed = Timestamp::parse_iso8601_utc(raw).unwrap();
        assert_eq!(parsed.seconds(), expected_secs);
        assert_eq!(parsed.nanos(), expected_nanos);
        assert_eq!(parsed.to_iso8601_utc(), expected_canonical);
    }

    // Non-UTC timezone offsets and non-leap-year Feb 29 must be rejected per Section 5.6.1.
    assert!(Timestamp::parse_iso8601_utc("2025-10-28T10:30:00+02:00").is_err());
    assert!(Timestamp::parse_iso8601_utc("2025-10-28T10:30:00-05:00").is_err());
    assert!(Timestamp::parse_iso8601_utc("2025-02-29T00:00:00Z").is_err());
    assert!(Timestamp::parse_iso8601_utc("2025-13-01T00:00:00Z").is_err());
    assert!(Timestamp::parse_iso8601_utc("2025-10-28 10:30:00Z").is_err());
}

#[test]
fn credential_bearing_structs_redact_secrets_and_url_queries_in_debug() {
    let token_val = "super-secret-webhook-token-9999";
    let bearer_val = "eyJhbGciOiJSUzI1NiJ9.super-secret-bearer-token";
    let query_secret = "query-api-key-7777";
    let user_secret = "webhook-pass-8888";

    let secret = SecretString::new(token_val);
    assert!(!format!("{secret:?}").contains(token_val));
    assert!(!format!("{secret}").contains(token_val));

    let auth = AuthenticationInfo {
        scheme: "Bearer".to_owned(),
        credentials: Some(SecretString::new(bearer_val)),
    };
    let auth_dbg = format!("{auth:?}");
    assert!(auth_dbg.contains("Bearer"));
    assert!(auth_dbg.contains("<REDACTED>"));
    assert!(!auth_dbg.contains(bearer_val));

    let push_cfg = TaskPushNotificationConfig {
        tenant: Some(TenantId::new("tenant-1").unwrap()),
        id: Some(PushConfigId::new("cfg-1").unwrap()),
        task_id: Some(TaskId::new("task-1").unwrap()),
        url: format!("https://user:{user_secret}@hooks.example.com/cb?apiKey={query_secret}#frag"),
        token: Some(SecretString::new(token_val)),
        authentication: Some(auth),
    };
    let push_dbg = format!("{push_cfg:?}");
    assert!(!push_dbg.contains(token_val));
    assert!(!push_dbg.contains(bearer_val));
    assert!(!push_dbg.contains(query_secret));
    assert!(!push_dbg.contains(user_secret));
    assert!(push_dbg.contains("hooks.example.com/cb"));
    assert!(push_dbg.contains("<REDACTED>"));

    // Wire protobuf structs also redact credentials and tokens in Debug!
    let proto_auth = ProtoAuthenticationInfo {
        scheme: "Bearer".to_owned(),
        credentials: bearer_val.to_owned(),
    };
    assert!(!format!("{proto_auth:?}").contains(bearer_val));

    let proto_push = ProtoTaskPushNotificationConfig {
        tenant: "tenant-1".to_owned(),
        id: "cfg-1".to_owned(),
        task_id: "task-1".to_owned(),
        url: push_cfg.url.clone(),
        token: token_val.to_owned(),
        authentication: Some(proto_auth),
    };
    let proto_push_dbg = format!("{proto_push:?}");
    assert!(!proto_push_dbg.contains(token_val));
    assert!(!proto_push_dbg.contains(bearer_val));
    assert!(!proto_push_dbg.contains(query_secret));
    assert!(!proto_push_dbg.contains(user_secret));

    // SendMessageConfiguration debug redacts nested push config.
    let send_cfg = SendMessageConfiguration {
        accepted_output_modes: vec!["text/plain".to_owned()],
        task_push_notification_config: Some(push_cfg),
        history_length: Some(5),
        return_immediately: false,
    };
    let send_cfg_dbg = format!("{send_cfg:?}");
    assert!(!send_cfg_dbg.contains(token_val));
    assert!(!send_cfg_dbg.contains(bearer_val));

    // PrivateSigningKey debug redacts key material.
    let signer = PrivateSigningKey::from_ed25519_seed("key-ed", [0x42; 32]).unwrap();
    let signer_dbg = format!("{signer:?}");
    assert!(signer_dbg.contains("key-ed"));
    assert!(signer_dbg.contains("<REDACTED>"));

    // CallerIdentity debug never exposes arbitrary secrets.
    let caller = CallerIdentity::new("alice", None, ["tasks:read"], "Bearer").unwrap();
    assert!(format!("{caller:?}").contains("alice"));

    // Verus-backed runtime text redaction helper scrubs embedded secrets.
    let secret_a = SecretString::new(token_val);
    let scrubbed = redact_secrets_in_text(&format!("leak={token_val} ok"), &[&secret_a]);
    assert_eq!(scrubbed, "leak=<REDACTED> ok");
}

#[test]
fn list_tasks_response_omits_artifacts_when_none_and_includes_empty_array_when_some() {
    let task_without = Task {
        id: TaskId::new("task-1").unwrap(),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        status: TaskStatus {
            state: TaskState::Completed,
            message: None,
            timestamp: None,
        },
        artifacts: None,
        history: None,
        metadata: None,
    };
    let task_with_empty = Task {
        id: TaskId::new("task-2").unwrap(),
        context_id: Some(ContextId::new("ctx-1").unwrap()),
        status: TaskStatus {
            state: TaskState::Completed,
            message: None,
            timestamp: None,
        },
        artifacts: Some(Vec::new()),
        history: None,
        metadata: None,
    };

    let resp = ListTasksResponse {
        tasks: vec![task_without, task_with_empty],
        next_page_token: String::new(),
        page_size: 50,
        total_size: 2,
    };
    let json = serde_json::to_value(&resp).unwrap();
    assert_eq!(json["nextPageToken"], json!(""));
    assert!(json["tasks"][0].get("artifacts").is_none());
    assert_eq!(json["tasks"][1]["artifacts"], json!([]));
}

#[test]
fn oms_module_manifest_validates_against_oms_contracts() {
    use oms_contracts::{ContractSlot, ModuleManifest, ModuleTransport, TrustClass};

    let manifest_str = include_str!("../oms-module.toml");
    let manifest = ModuleManifest::from_toml_str(manifest_str)
        .expect("oms-module.toml must validate against oms-contracts ModuleManifest");
    assert_eq!(manifest.module_id.as_str(), "oms/a2a");
    assert_eq!(manifest.transport, ModuleTransport::StaticRust);
    assert_eq!(manifest.trust_class, TrustClass::TrustedStatic);
    assert_eq!(manifest.interfaces.len(), 2);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Frontend);
    assert_eq!(manifest.interfaces[1].slot, ContractSlot::Tool);
}
