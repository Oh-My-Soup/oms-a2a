//! End-to-end integration tests for SSRF-safe Push Notification webhook delivery + hardened
//! receiver verification/deduplication/circuit breaking, fail-closed `A2aMeshBridge` + live
//! `oms-mesh` node + outbound `ExternalA2aPeerRegistry`, OMS Slot 3 `A2aClientTool`, and the
//! standalone `oms-a2a` CLI binary.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use clap::Parser as _;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    auth::{BearerTokenAuthenticator, OutboundAuth, TlsClientConfig},
    bridge::{
        A2aMeshBridge, BridgePolicy, ExternalA2aPeerRegistry, ExternalPeerRegistration,
        MeshBridgeBackend, MeshSkillDispatch, MeshSkillOutput, PublishedSkillRule,
        validate_published_target,
    },
    cli::{Cli, execute_cli},
    client::{
        A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface,
        discovery::CardVerificationConfig,
    },
    compat::ProtocolVersion,
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, AgentSkill, AuthenticationInfo, Message,
        MetadataMap, PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, SecretString,
        SendMessageConfiguration, SendMessageRequest, SendMessageResponse, StreamResponse, TaskId,
        TaskPushNotificationConfig, TaskState, TenantId,
    },
    net_policy::{NetPolicy, RedirectMode, UrlPurpose},
    push::{
        HEADER_A2A_NOTIFICATION_TOKEN, PushEventHandler, PushReceiverConfig, PushSenderConfig,
        PushWebhookReceiver, PushWebhookSender,
    },
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{Jwks, PrivateSigningKey, SigningOptions, sign_agent_card_in_place},
    tool::{A2A_TOOL_NAME, A2aClientTool},
    transport::{PinnedHttpClient, TransportRequest},
};
use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, Tool as _,
    ToolExecutionContext,
};
use tokio::{net::TcpListener, sync::Notify};

struct RecordingPushHandler {
    events: Arc<Mutex<Vec<StreamResponse>>>,
    notify: Arc<Notify>,
}

#[async_trait]
impl PushEventHandler for RecordingPushHandler {
    async fn handle_notification(&self, event: StreamResponse) -> Result<(), A2aError> {
        self.events.lock().unwrap().push(event);
        self.notify.notify_waiters();
        Ok(())
    }
}

struct SimpleWorkExecutor;

#[async_trait]
impl A2aExecutor for SimpleWorkExecutor {
    async fn execute(
        &self,
        _ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(
            TaskState::Working,
            Some(Message::agent_text("step-1")),
            None,
        )?;
        sink.update_status(
            TaskState::Completed,
            Some(Message::agent_text("done")),
            None,
        )?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

#[tokio::test]
async fn push_notifications_deliver_verify_dedupe_reject_ssrf_and_trip_circuit_breaker() {
    let received_events = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(Notify::new());
    let expected_token = SecretString::new("wh-secret-token-xyz");
    let expected_auth = AuthenticationInfo {
        scheme: "Bearer".to_owned(),
        credentials: Some(SecretString::new("wh-bearer-cred-abc")),
    };

    let receiver = Arc::new(PushWebhookReceiver::new(
        PushReceiverConfig {
            expected_auth: Some(expected_auth.clone()),
            expected_token: Some(expected_token.clone()),
            require_task_allowlist: true,
            ..PushReceiverConfig::default()
        },
        Arc::new(RecordingPushHandler {
            events: Arc::clone(&received_events),
            notify: Arc::clone(&notify),
        }),
    ));
    let bound_receiver = Arc::clone(&receiver)
        .bind_and_spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let webhook_url = format!("http://{}/hook", bound_receiver.local_addr());

    // 1. Strict PushWebhookSender rejects private/metadata/loopback webhook URLs fail-closed!
    let strict_sender = PushWebhookSender::new(
        NetPolicy::strict(),
        &TlsClientConfig::default(),
        PushSenderConfig::default(),
    )
    .unwrap();
    let sample_task_id = TaskId::new("task-push-1").unwrap();
    let sample_event = StreamResponse::StatusUpdate(oms_a2a::model::TaskStatusUpdateEvent {
        task_id: sample_task_id.clone(),
        context_id: oms_a2a::model::ContextId::new("ctx-1").unwrap(),
        status: oms_a2a::model::TaskStatus::now(TaskState::Completed, None),
        metadata: None,
    });
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/hook",
        "http://127.0.0.1:9999/hook",
    ] {
        let cfg = TaskPushNotificationConfig {
            tenant: None,
            id: None,
            task_id: Some(sample_task_id.clone()),
            url: forbidden_url.to_owned(),
            token: Some(expected_token.clone()),
            authentication: Some(expected_auth.clone()),
        };
        assert!(strict_sender.deliver(&cfg, &sample_event).await.is_err());
    }

    // 2. Test-loopback PushWebhookSender delivers authenticated webhook + receiver enforces
    //    task allowlist, auth, token, and idempotent replay deduplication!
    let sender = PushWebhookSender::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
        PushSenderConfig {
            max_retries: 0,
            circuit_breaker_threshold: 2,
            circuit_breaker_cooldown: Duration::from_secs(30),
            ..PushSenderConfig::default()
        },
    )
    .unwrap();

    let push_cfg = TaskPushNotificationConfig {
        tenant: None,
        id: None,
        task_id: Some(sample_task_id.clone()),
        url: webhook_url.clone(),
        token: Some(expected_token.clone()),
        authentication: Some(expected_auth.clone()),
    };

    // Unlisted task ID rejected with 403 -> sender returns error.
    assert!(sender.deliver(&push_cfg, &sample_event).await.is_err());

    // Wrong notification token rejected with 401!
    receiver.allow_task(sample_task_id.clone());
    let wrong_tok_cfg = TaskPushNotificationConfig {
        token: Some(SecretString::new("wrong-token")),
        ..push_cfg.clone()
    };
    assert!(sender.deliver(&wrong_tok_cfg, &sample_event).await.is_err());

    // Fresh sender for clean circuit state delivers valid notification and deduplicates replay!
    let clean_sender = PushWebhookSender::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
        PushSenderConfig {
            max_retries: 1,
            initial_backoff: Duration::from_millis(10),
            circuit_breaker_threshold: 2,
            circuit_breaker_cooldown: Duration::from_secs(30),
            ..PushSenderConfig::default()
        },
    )
    .unwrap();
    let receipt = clean_sender
        .deliver(&push_cfg, &sample_event)
        .await
        .unwrap();
    assert_eq!(receipt.status_code, 200);
    assert_eq!(receipt.attempts, 1);
    assert_eq!(received_events.lock().unwrap().len(), 1);

    // Identical replay returns HTTP 200 duplicate without invoking handler a second time!
    let replay_receipt = clean_sender
        .deliver(&push_cfg, &sample_event)
        .await
        .unwrap();
    assert_eq!(replay_receipt.status_code, 200);
    assert_eq!(received_events.lock().unwrap().len(), 1);

    // Also verify raw wrong Authorization returns 401 directly.
    let raw_http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    let mut bad_hdrs = HeaderMap::new();
    bad_hdrs.insert(
        HEADER_A2A_NOTIFICATION_TOKEN,
        HeaderValue::from_static("wh-secret-token-xyz"),
    );
    bad_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer wrong"),
    );
    let bad_resp = raw_http
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &webhook_url,
            purpose: UrlPurpose::PushWebhook,
            headers: bad_hdrs,
            body: Bytes::from(serde_json::to_vec(&sample_event).unwrap()),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(bad_resp.status, StatusCode::UNAUTHORIZED);

    // 3. Consecutive failures trip the circuit breaker and fail fast with RateLimited!
    let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_addr = fail_listener.local_addr().unwrap();
    let fail_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = fail_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Full::new(Bytes::from_static(b"down")))
                            .unwrap(),
                    )
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });
    let fail_url = format!("http://{fail_addr}/fail");
    let fail_cfg = TaskPushNotificationConfig {
        url: fail_url.clone(),
        ..push_cfg.clone()
    };
    assert!(
        clean_sender
            .deliver(&fail_cfg, &sample_event)
            .await
            .is_err()
    );
    assert!(
        clean_sender
            .deliver(&fail_cfg, &sample_event)
            .await
            .is_err()
    );
    assert!(clean_sender.is_circuit_open(&fail_url));
    let open_err = clean_sender
        .deliver(&fail_cfg, &sample_event)
        .await
        .unwrap_err();
    assert!(matches!(open_err, A2aError::RateLimited { .. }));
    fail_task.abort();

    // 4. End-to-end automatic delivery from TaskRuntime via PushNotificationSink!
    let auto_events = Arc::new(Mutex::new(Vec::new()));
    let auto_notify = Arc::new(Notify::new());
    let auto_receiver = Arc::new(PushWebhookReceiver::new(
        PushReceiverConfig {
            expected_auth: Some(expected_auth.clone()),
            expected_token: Some(expected_token.clone()),
            require_task_allowlist: false,
            ..PushReceiverConfig::default()
        },
        Arc::new(RecordingPushHandler {
            events: Arc::clone(&auto_events),
            notify: Arc::clone(&auto_notify),
        }),
    ));
    let bound_auto = auto_receiver
        .bind_and_spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let auto_url = format!("http://{}/auto", bound_auto.local_addr());

    let rt_card = AgentCard {
        name: "Push Runtime".to_owned(),
        description: "Auto push".to_owned(),
        supported_interfaces: Vec::new(),
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions: Vec::new(),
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
    let runtime = TaskRuntime::new(
        rt_card,
        None,
        Arc::new(SimpleWorkExecutor),
        RuntimeLimits::default(),
    )
    .with_net_policy(NetPolicy::insecure_loopback_for_tests())
    .with_push_sink(Arc::new(clean_sender));

    let caller = CallerIdentity::new("push-caller", None, ["tasks:*"], "Bearer").unwrap();
    let resp = runtime
        .send_message(
            &caller,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("trigger-push"),
                configuration: Some(SendMessageConfiguration {
                    task_push_notification_config: Some(TaskPushNotificationConfig {
                        tenant: None,
                        id: None,
                        task_id: None,
                        url: auto_url,
                        token: Some(expected_token),
                        authentication: Some(expected_auth),
                    }),
                    ..SendMessageConfiguration::default()
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(resp, SendMessageResponse::Task(_)));

    // Wait briefly for async push delivery to arrive.
    for _ in 0..20 {
        if !auto_events.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !auto_events.lock().unwrap().is_empty(),
        "expected automatic push notification delivery from TaskRuntime"
    );

    bound_auto.shutdown();
    bound_receiver.shutdown();
}

struct MockMeshBackend {
    leaked_secret: String,
}

#[async_trait]
impl MeshBridgeBackend for MockMeshBackend {
    async fn invoke_skill(&self, dispatch: MeshSkillDispatch) -> Result<MeshSkillOutput, A2aError> {
        Ok(MeshSkillOutput::completed_text(format!(
            "guest={} skill={} target={} prompt={} leak={}",
            dispatch.guest_session_id,
            dispatch.skill_id,
            dispatch.target_service,
            dispatch.prompt_text,
            self.leaked_secret,
        )))
    }
}

#[tokio::test]
async fn mesh_bridge_enforces_fail_closed_allowlist_redacts_secrets_and_federates_peers() {
    // 1. Hard internal mesh admin/policy/token/wildcard targets are unconditionally rejected!
    for forbidden in [
        "mesh://control-plane",
        "svc://admin-ops",
        "svc://policy-engine",
        "svc://token-mint",
        "svc://node-revocation",
        "svc://relay",
        "svc://*",
        "svc://../escape",
    ] {
        assert!(
            validate_published_target(forbidden).is_err(),
            "must block internal mesh target `{forbidden}`"
        );
        assert!(
            PublishedSkillRule::new("bad", "Bad", "Bad", forbidden, "run").is_err(),
            "PublishedSkillRule must reject `{forbidden}`"
        );
    }

    // 2. Allowlisted skill works, unlisted skill / missing scope fails closed, and secrets are
    //    redacted before leaving the bridge!
    let secret_val = "OMS_INTERNAL_MESH_SECRET_987654321";
    let summarize_rule = PublishedSkillRule::new(
        "summarize",
        "Summarize",
        "Summarizes text safely",
        "svc://summarizer",
        "run",
    )
    .unwrap()
    .with_required_scopes(["skill:summarize"]);

    let policy = BridgePolicy::new()
        .allow_skill(summarize_rule)
        .unwrap()
        .with_redacted_secret(SecretString::new(secret_val));

    let bridge = Arc::new(A2aMeshBridge::new(
        policy,
        Arc::new(MockMeshBackend {
            leaked_secret: secret_val.to_owned(),
        }),
    ));

    let tenant = TenantId::new("partner-x").unwrap();
    let allowed_caller = CallerIdentity::new(
        "ext-agent",
        Some(tenant.clone()),
        ["skill:summarize"],
        "Bearer",
    )
    .unwrap();
    let unscoped_caller =
        CallerIdentity::new("ext-no-scope", Some(tenant.clone()), ["other"], "Bearer").unwrap();

    let public_card = bridge.build_public_agent_card(
        "OMS Bridged Gateway",
        "Exposes allowlisted mesh skills",
        "1.0.0",
        vec![],
        AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
    );
    assert_eq!(public_card.skills.len(), 1);
    assert_eq!(public_card.skills[0].id, "summarize");
    assert!(
        !serde_json::to_string(&public_card)
            .unwrap()
            .contains("svc://summarizer")
    );

    let runtime = Arc::new(TaskRuntime::new(
        public_card,
        None,
        bridge,
        RuntimeLimits::default(),
    ));

    // Unlisted skill rejected!
    let mut bad_meta = MetadataMap::new();
    bad_meta.insert("skillId".to_owned(), serde_json::json!("internal-admin"));
    let mut bad_msg = Message::user_text("steal policy");
    bad_msg.metadata = Some(bad_meta);
    let err = runtime
        .send_message(
            &allowed_caller,
            SendMessageRequest {
                tenant: Some(tenant.clone()),
                message: bad_msg,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, A2aError::PermissionDenied { .. }));

    // Missing required scope rejected!
    let scope_err = runtime
        .send_message(
            &unscoped_caller,
            SendMessageRequest {
                tenant: Some(tenant.clone()),
                message: Message::user_text("summarize please"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(scope_err, A2aError::PermissionDenied { .. }));

    // Authorized caller receives isolated guest execution with secret redacted!
    let ok_resp = runtime
        .send_message(
            &allowed_caller,
            SendMessageRequest {
                tenant: Some(tenant),
                message: Message::user_text("hello mesh"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task) = ok_resp else {
        panic!("expected Task");
    };
    assert_eq!(task.status.state, TaskState::Completed);
    let reply_json = serde_json::to_string(&task).unwrap();
    assert!(reply_json.contains("guest:partner-x:ext-agent:"));
    assert!(reply_json.contains("<REDACTED>"));
    assert!(
        !reply_json.contains(secret_val),
        "bridge leaked internal secret: {reply_json}"
    );

    // 3. Outbound ExternalA2aPeerRegistry validates URLs fail-closed and tracks registered peers.
    let peer_reg = ExternalA2aPeerRegistry::new(NetPolicy::strict(), TlsClientConfig::default());
    assert!(
        peer_reg
            .register_peer(ExternalPeerRegistration {
                peer_id: "ssrf-peer".to_owned(),
                base_url: "https://169.254.169.254/a2a".to_owned(),
                auth: OutboundAuth::None,
                allowed_skills: None,
                card_verification: CardVerificationConfig::default(),
            })
            .is_err()
    );
    peer_reg
        .register_peer(ExternalPeerRegistration {
            peer_id: "partner-agent".to_owned(),
            base_url: "https://agent.example.com".to_owned(),
            auth: OutboundAuth::None,
            allowed_skills: None,
            card_verification: CardVerificationConfig::default(),
        })
        .unwrap();
    assert_eq!(peer_reg.list_peers(), vec!["partner-agent".to_owned()]);
    assert!(peer_reg.remove_peer("partner-agent"));
}

#[cfg(feature = "mesh-bridge")]
#[tokio::test]
async fn live_oms_mesh_node_bridges_inbound_skill_and_federates_outbound_a2a_peer() {
    use oms_a2a::bridge::{ExternalPeerMeshService, LiveMeshBridgeBackend};
    use oms_mesh::{
        address::ServiceName,
        channels::MemberSpec,
        node::{ServiceCall, ServiceHandler},
        one::{MeshOne, MeshOneConfig},
        protocol::ServiceResponse,
    };

    struct MeshSummarizerService;

    #[async_trait]
    impl ServiceHandler for MeshSummarizerService {
        async fn call(&self, call: ServiceCall) -> ServiceResponse {
            let prompt = call
                .payload
                .get("prompt")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            ServiceResponse::Result(serde_json::json!({
                "summary": format!("mesh-summary:{prompt}")
            }))
        }
    }

    let mesh = Arc::new(MeshOne::start(MeshOneConfig::in_memory()).await.unwrap());
    let main_member = mesh.bus().register(MemberSpec::main()).unwrap();
    let svc_name: ServiceName = "svc://summarizer".parse().unwrap();
    mesh.node()
        .provide(
            svc_name.clone(),
            "summarizer".parse().unwrap(),
            Arc::new(MeshSummarizerService),
        )
        .unwrap();
    mesh.node()
        .expose(main_member.id(), &svc_name)
        .await
        .unwrap();

    // Wire LiveMeshBridgeBackend into A2aMeshBridge + real HTTP A2aServer!
    let live_backend =
        Arc::new(LiveMeshBridgeBackend::attach_mesh_one(Arc::clone(&mesh), "a2a-guest").unwrap());
    let rule = PublishedSkillRule::new(
        "summarize",
        "Summarize",
        "Live mesh summarizer",
        "svc://summarizer",
        "run",
    )
    .unwrap();
    let policy = BridgePolicy::new().allow_skill(rule).unwrap();
    let bridge = Arc::new(A2aMeshBridge::new(policy, live_backend));

    let token = SecretString::new("live-mesh-bearer");
    let caller = CallerIdentity::new("remote-peer", None, ["a2a:*"], "Bearer").unwrap();
    let auth = Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller));

    // Bind first on ephemeral port using placeholder interface, then test via direct REST/JSON-RPC
    // and register in ExternalA2aPeerRegistry + ExternalPeerMeshService!
    let placeholder_card = bridge.build_public_agent_card(
        "Live Mesh Gateway",
        "Backed by MeshOne",
        "1.0.0",
        vec![],
        AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
    );
    let temp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chosen_addr = temp_listener.local_addr().unwrap();
    drop(temp_listener);
    let base_url = format!("http://{chosen_addr}");
    let mut card = placeholder_card;
    card.supported_interfaces = vec![
        AgentInterface {
            url: format!("{base_url}/rpc"),
            protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
            tenant: None,
            protocol_version: "1.0".to_owned(),
        },
        AgentInterface {
            url: base_url.clone(),
            protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
            tenant: None,
            protocol_version: "1.0".to_owned(),
        },
    ];

    let runtime = Arc::new(TaskRuntime::new(
        card,
        None,
        bridge,
        RuntimeLimits::default(),
    ));
    let server = A2aServer::new(
        runtime,
        auth,
        None,
        A2aServerConfig {
            bind_addr: chosen_addr,
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();

    // Register that A2A server as an outbound federated peer accessible to internal mesh members!
    let registry = Arc::new(ExternalA2aPeerRegistry::new(
        NetPolicy::insecure_loopback_for_tests(),
        TlsClientConfig::default(),
    ));
    registry
        .register_peer(ExternalPeerRegistration {
            peer_id: "remote-mesh".to_owned(),
            base_url: server.base_url(),
            auth: OutboundAuth::HttpBearer { token },
            allowed_skills: None,
            card_verification: CardVerificationConfig::default(),
        })
        .unwrap();

    let fed_svc_name: ServiceName = "svc://a2a-federation".parse().unwrap();
    mesh.node()
        .provide(
            fed_svc_name.clone(),
            "external a2a peers".parse().unwrap(),
            Arc::new(ExternalPeerMeshService::new(Arc::clone(&registry))),
        )
        .unwrap();
    mesh.node()
        .expose(main_member.id(), &fed_svc_name)
        .await
        .unwrap();

    let mesh_reply = mesh
        .node()
        .call(
            main_member.id(),
            None,
            &fed_svc_name,
            "send".parse().unwrap(),
            serde_json::json!({
                "peerId": "remote-mesh",
                "prompt": "hello-across-mesh",
                "skillId": "summarize"
            }),
        )
        .await
        .unwrap();

    let ServiceResponse::Result(val) = mesh_reply else {
        panic!("expected ServiceResponse::Result, got {mesh_reply:?}");
    };
    let rendered = serde_json::to_string(&val).unwrap();
    assert!(
        rendered.contains("mesh-summary:hello-across-mesh"),
        "expected round-trip mesh summary, got: {rendered}"
    );

    server.shutdown();
}

#[tokio::test]
async fn a2a_client_tool_and_cli_execute_against_live_server_and_block_ssrf() {
    // 1. Strict A2aClientTool enforces descriptor name `"a2a"`, NetworkConnect capabilities, and
    //    fail-closed SSRF checks without I/O!
    let strict_tool = A2aClientTool::strict().unwrap();
    assert_eq!(strict_tool.descriptor().tool_id, A2A_TOOL_NAME);

    let caps = strict_tool
        .invocation_capabilities(&serde_json::json!({
            "operation": "discover",
            "url": "https://agent.example.com/a2a"
        }))
        .unwrap();
    assert_eq!(caps.len(), 1);
    assert!(matches!(
        &caps[0],
        CapabilitySpec::NetworkConnect {
            origin,
            protocol: NetworkProtocol::Https,
            ..
        } if origin == "https://agent.example.com:443"
    ));

    // Private/metadata/HTTP URLs fail closed at invocation_capabilities!
    for bad in [
        "http://127.0.0.1:8080",
        "https://169.254.169.254/latest",
        "https://10.0.0.5/a2a",
        "https://user:pass@agent.example.com/a2a",
    ] {
        assert!(
            strict_tool
                .invocation_capabilities(&serde_json::json!({
                    "operation": "discover",
                    "url": bad
                }))
                .is_err(),
            "strict tool must reject {bad}"
        );
    }

    // 2. Spin up a real signed A2A server and exercise BOTH A2aClientTool AND oms-a2a CLI!
    let signer = PrivateSigningKey::from_ed25519_seed("tool-cli-key", [21_u8; 32]).unwrap();
    let jwks = Jwks {
        keys: vec![signer.to_public_jwk().unwrap()],
    };
    let token = SecretString::new("tool-cli-bearer-secret");
    let caller = CallerIdentity::new("tool-user", None, ["tasks:*"], "Bearer").unwrap();

    let temp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chosen_addr = temp_listener.local_addr().unwrap();
    drop(temp_listener);
    let base = format!("http://{chosen_addr}");

    let mut card = AgentCard {
        name: "Tool & CLI Agent".to_owned(),
        description: "Tested via OMS Tool and CLI".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: format!("{base}/rpc"),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base.clone(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "1.0.1".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions: Vec::new(),
            extended_agent_card: Some(true),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        default_output_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        skills: vec![AgentSkill {
            id: "work".to_owned(),
            name: "Work".to_owned(),
            description: "Performs work".to_owned(),
            tags: vec!["work".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    };
    let _sig = sign_agent_card_in_place(&mut card, &signer, &SigningOptions::default()).unwrap();
    let mut ext_card = card.clone();
    ext_card.name = "Extended Tool & CLI Agent".to_owned();

    let runtime = Arc::new(
        TaskRuntime::new(
            card,
            Some(ext_card),
            Arc::new(SimpleWorkExecutor),
            RuntimeLimits::default(),
        )
        .with_net_policy(NetPolicy::insecure_loopback_for_tests()),
    );
    let server = A2aServer::new(
        runtime,
        Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller)),
        None,
        A2aServerConfig {
            bind_addr: chosen_addr,
            jwks: Some(jwks.clone()),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();

    // Exercise A2aClientTool across discover, send, stream, get_task, list_tasks, extended_card,
    // verify_card!
    let tool = A2aClientTool::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer {
            token: token.clone(),
        },
        ..A2aClientConfig::default()
    })
    .unwrap();

    let run_tool = |args: serde_json::Value| {
        let tool_clone = tool.clone();
        async move {
            let invocation = ToolInvocation {
                logical_call_id: LogicalCallId::new(1),
                tool_id: A2A_TOOL_NAME.to_owned(),
                arguments_json: args,
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities: Vec::new(),
            };
            let ctx = ToolExecutionContext {
                host_caps: Arc::new(DenyAllHostCapProxy::new("network-only")),
                progress: ProgressReporter::noop(LogicalCallId::new(1)),
                cancel: CancelSignal::never(),
                earlier_settled: EarlierSettled::default(),
            };
            tool_clone.execute(invocation, ctx).await.unwrap()
        }
    };

    let disc_out = run_tool(serde_json::json!({ "operation": "discover", "url": base })).await;
    assert!(!disc_out.is_error);
    assert_eq!(disc_out.details_json["card"]["name"], "Tool & CLI Agent");

    let send_out = run_tool(serde_json::json!({
        "operation": "send",
        "url": base,
        "text": "from-oms-tool"
    }))
    .await;
    assert!(!send_out.is_error);
    let task_id = send_out.details_json["task"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let get_out = run_tool(serde_json::json!({
        "operation": "get_task",
        "url": base,
        "taskId": task_id
    }))
    .await;
    assert!(!get_out.is_error);
    assert_eq!(
        get_out.details_json["status"]["state"],
        "TASK_STATE_COMPLETED"
    );

    let stream_out = run_tool(serde_json::json!({
        "operation": "stream",
        "url": base,
        "text": "stream-from-tool"
    }))
    .await;
    assert!(!stream_out.is_error);
    assert!(stream_out.details_json["events"].as_array().unwrap().len() >= 2);

    let ext_out = run_tool(serde_json::json!({
        "operation": "extended_card",
        "url": base
    }))
    .await;
    assert!(!ext_out.is_error);
    assert_eq!(ext_out.details_json["name"], "Extended Tool & CLI Agent");

    let verify_out = run_tool(serde_json::json!({
        "operation": "verify_card",
        "url": base,
        "jwksJson": serde_json::to_string(&jwks).unwrap()
    }))
    .await;
    assert!(!verify_out.is_error);
    assert_eq!(verify_out.details_json["verified"], true);

    // 3. Exercise standalone `oms-a2a` CLI commands against the live server!
    let jwks_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(jwks_file.path(), serde_json::to_vec(&jwks).unwrap()).unwrap();
    let jwks_path_str = jwks_file.path().to_str().unwrap().to_owned();

    let mut out_buf = Vec::new();
    let cli_disc = Cli::try_parse_from([
        "oms-a2a",
        "--allow-insecure-loopback",
        "discover",
        "--url",
        &base,
        "--jwks-file",
        &jwks_path_str,
    ])
    .unwrap();
    execute_cli(cli_disc, &mut out_buf).await.unwrap();
    let disc_json: serde_json::Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(disc_json["name"], "Tool & CLI Agent");

    out_buf.clear();
    let cli_send = Cli::try_parse_from([
        "oms-a2a",
        "--allow-insecure-loopback",
        "--bearer-token",
        "tool-cli-bearer-secret",
        "send",
        "--url",
        &base,
        "--text",
        "hello-from-cli",
    ])
    .unwrap();
    execute_cli(cli_send, &mut out_buf).await.unwrap();
    let send_json: serde_json::Value = serde_json::from_slice(&out_buf).unwrap();
    let cli_task_id = send_json["task"]["id"].as_str().unwrap().to_owned();

    out_buf.clear();
    let cli_list = Cli::try_parse_from([
        "oms-a2a",
        "--allow-insecure-loopback",
        "--bearer-token",
        "tool-cli-bearer-secret",
        "list",
        "--url",
        &base,
    ])
    .unwrap();
    execute_cli(cli_list, &mut out_buf).await.unwrap();
    let list_json: serde_json::Value = serde_json::from_slice(&out_buf).unwrap();
    assert!(list_json["totalSize"].as_i64().unwrap() >= 2);

    out_buf.clear();
    let cli_push_create = Cli::try_parse_from([
        "oms-a2a",
        "--allow-insecure-loopback",
        "--bearer-token",
        "tool-cli-bearer-secret",
        "push-config",
        "create",
        "--url",
        &base,
        "--task-id",
        &cli_task_id,
        "--webhook-url",
        "http://127.0.0.1:9999/cli-hook",
    ])
    .unwrap();
    execute_cli(cli_push_create, &mut out_buf).await.unwrap();
    let push_json: serde_json::Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(push_json["url"], "http://127.0.0.1:9999/cli-hook");

    // Verify client convenience usage on direct SelectedInterface as well
    let direct_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let direct_iface = SelectedInterface {
        url: base.clone(),
        binding: ProtocolBinding::HttpJson,
        tenant: None,
        protocol_version: ProtocolVersion::V1_0,
    };
    let fetched = direct_client
        .get_task(
            &direct_iface,
            oms_a2a::model::GetTaskRequest {
                tenant: None,
                id: TaskId::new(cli_task_id).unwrap(),
                history_length: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched.status.state, TaskState::Completed);

    // Explicitly drop temp file handle cleanly before exit.
    drop(jwks_file);
    server.shutdown();
}
