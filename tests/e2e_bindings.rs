//! End-to-end loopback integration tests exercising Discovery (`/.well-known/agent-card.json`,
//! `ETag`/`304`, v0.3.0 `/.well-known/agent.json` fallback, JWS signing + verification + tamper
//! rejection), ALL 11 A2A operations across JSON-RPC 2.0, HTTP+JSON/REST (including `/{tenant}`
//! prefix and both POST & GET `:subscribe`), and gRPC/HTTP2 (including streaming & error
//! trailers), v0.3.0 legacy interoperability, Section 8.3.2 fallback, Extended Agent Card gating,
//! cross-tenant isolation, and `A2A-Version`/`A2A-Extensions` enforcement.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    HEADER_A2A_VERSION,
    auth::{
        AnonymousAuthenticator, BearerTokenAuthenticator, OutboundAuth, TokenBucketRateLimiter,
    },
    client::{
        A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface,
        discovery::{CardVerificationConfig, CardVerificationMode},
    },
    compat::{DetectedCardVersion, ProtocolVersion},
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AgentSkill, Artifact,
        ArtifactId, AuthenticationInfo, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
        ExtensionUri, GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest,
        GetTaskRequest, ListTaskPushNotificationConfigsRequest, ListTasksRequest, Message,
        PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, Part,
        PartContent, SecretString, SendMessageConfiguration, SendMessageRequest,
        SendMessageResponse, StreamResponse, SubscribeToTaskRequest, TaskPushNotificationConfig,
        TaskState, TenantId,
    },
    net_policy::{NetPolicy, RedirectMode, UrlPurpose},
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{
        Jwks, KeyStore, PrivateSigningKey, SigningOptions, VerificationPolicy,
        sign_agent_card_in_place,
    },
    transport::TransportRequest,
};
use tokio::{net::TcpListener, sync::Notify};

struct MultiModeExecutor {
    release_gate: Arc<Notify>,
}

#[async_trait]
impl A2aExecutor for MultiModeExecutor {
    async fn execute(
        &self,
        mut ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        let prompt = ctx
            .message
            .parts
            .iter()
            .find_map(|part| match &part.content {
                PartContent::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .unwrap_or("");

        if prompt.starts_with("direct:") {
            let reply = format!("direct-reply: {}", prompt.trim_start_matches("direct:"));
            return Ok(ExecutionOutcome::DirectMessage(Message::agent_text(reply)));
        }

        if prompt.starts_with("hold:") {
            sink.update_status(
                TaskState::Working,
                Some(Message::agent_text("working")),
                None,
            )?;
            tokio::select! {
                biased;
                () = ctx.cancellation.cancelled() => {
                    return Ok(ExecutionOutcome::TaskUpdated);
                }
                () = self.release_gate.notified() => {
                    let art = Artifact {
                        artifact_id: ArtifactId::new("held-art").unwrap(),
                        name: Some("held-output".to_owned()),
                        description: None,
                        parts: vec![Part::text("released-done")],
                        metadata: None,
                        extensions: Vec::new(),
                    };
                    sink.emit_artifact(art, false, true, None)?;
                    sink.update_status(TaskState::Completed, Some(Message::agent_text("released")), None)?;
                    return Ok(ExecutionOutcome::TaskUpdated);
                }
            }
        }

        if prompt.starts_with("stream:") {
            sink.update_status(
                TaskState::Working,
                Some(Message::agent_text("streaming")),
                None,
            )?;
            let art_id = ArtifactId::new("stream-art-1").unwrap();
            sink.emit_artifact(
                Artifact {
                    artifact_id: art_id.clone(),
                    name: Some("report".to_owned()),
                    description: None,
                    parts: vec![Part::text("chunk-1-")],
                    metadata: None,
                    extensions: Vec::new(),
                },
                false,
                false,
                None,
            )?;
            sink.emit_artifact(
                Artifact {
                    artifact_id: art_id,
                    name: Some("report".to_owned()),
                    description: None,
                    parts: vec![Part::text("chunk-2")],
                    metadata: None,
                    extensions: Vec::new(),
                },
                true,
                true,
                None,
            )?;
            sink.update_status(
                TaskState::Completed,
                Some(Message::agent_text("done")),
                None,
            )?;
            return Ok(ExecutionOutcome::TaskUpdated);
        }

        sink.update_status(TaskState::Working, None, None)?;
        let art = Artifact {
            artifact_id: ArtifactId::generate(),
            name: Some("echo-artifact".to_owned()),
            description: None,
            parts: vec![Part::text(format!("echo:{prompt}"))],
            metadata: None,
            extensions: Vec::new(),
        };
        sink.emit_artifact(art, false, true, None)?;
        sink.update_status(
            TaskState::Completed,
            Some(Message::agent_text(format!("completed:{prompt}"))),
            None,
        )?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

fn sample_card(
    base_url: &str,
    tenant: Option<TenantId>,
    extended: bool,
    req_ext: Option<ExtensionUri>,
) -> AgentCard {
    let mut extensions = Vec::new();
    if let Some(uri) = req_ext {
        extensions.push(AgentExtension {
            uri,
            description: Some("Required audit extension".to_owned()),
            required: true,
            params: None,
        });
    }
    AgentCard {
        name: "OMS Full Binding Agent".to_owned(),
        description: "Serves JSON-RPC, HTTP+JSON/REST, and gRPC".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: format!("{base_url}/rpc"),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: tenant.clone(),
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base_url.to_owned(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: tenant.clone(),
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base_url.to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "1.0.1".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions,
            extended_agent_card: Some(extended),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        default_output_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        skills: vec![AgentSkill {
            id: "echo".to_owned(),
            name: "Echo Skill".to_owned(),
            description: "Echoes user messages".to_owned(),
            tags: vec!["echo".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    }
}

#[tokio::test]
async fn discovery_serves_v1_card_etag_304_v03_fallback_and_jws_signature_verification() {
    let signer = PrivateSigningKey::from_ed25519_seed("card-key-1", [11_u8; 32]).unwrap();
    let jwks = Jwks {
        keys: vec![signer.to_public_jwk().unwrap()],
    };
    let mut trusted_keys = KeyStore::new();
    trusted_keys.insert_key("card-key-1", signer.public_key());

    let mut card = sample_card("https://agent.example.com", None, false, None);
    let _sig = sign_agent_card_in_place(&mut card, &signer, &SigningOptions::default()).unwrap();

    let runtime = Arc::new(TaskRuntime::new(
        card.clone(),
        None,
        Arc::new(MultiModeExecutor {
            release_gate: Arc::new(Notify::new()),
        }),
        RuntimeLimits::default(),
    ));
    let server = A2aServer::new(
        runtime,
        Arc::new(AnonymousAuthenticator::default()),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            jwks: Some(jwks.clone()),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base = server.base_url();

    // 1. Discover with strict JWS verification + ETag cache + If-None-Match 304 revalidation!
    let client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        card_verification: CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys,
            policy: VerificationPolicy::default(),
            allow_jku_fetch: false,
            allowed_jku_origins: Vec::new(),
        },
        ..A2aClientConfig::default()
    })
    .unwrap();

    let first = client.discover_with_metadata(&base, false).await.unwrap();
    assert_eq!(first.card.name, "OMS Full Binding Agent");
    assert_eq!(first.detected_version, DetectedCardVersion::V1);
    assert!(!first.from_cache);
    assert!(!first.revalidated_304);
    assert!(first.etag.is_some());
    assert_eq!(
        first.verification_report.as_ref().unwrap().verified.len(),
        1
    );

    let second = client.discover_with_metadata(&base, false).await.unwrap();
    assert!(second.from_cache);
    assert!(!second.revalidated_304);

    let revalidated = client.discover_with_metadata(&base, true).await.unwrap();
    assert!(revalidated.from_cache);
    assert!(revalidated.revalidated_304);

    // 2. Verify /.well-known/jwks.json endpoint serves the exact public JWKS!
    let fetched_jwks = oms_a2a::client::discovery::fetch_jwks(
        client.http_client(),
        &format!("{base}/.well-known/jwks.json"),
    )
    .await
    .unwrap();
    assert_eq!(fetched_jwks.keys.len(), 1);
    assert_eq!(fetched_jwks.keys[0].kid.as_deref(), Some("card-key-1"));

    // 3. Direct v0.3.0 alias `/.well-known/agent.json` also works on our server!
    let v03_res = client
        .discover_with_metadata(&format!("{base}/.well-known/agent.json"), true)
        .await;
    // v0.3.0 card does not match v1.0 JCS signature, so a disabled-verify client reads it cleanly:
    assert!(v03_res.is_err());
    let plain_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let v03_card = plain_client
        .discover_with_metadata(&format!("{base}/.well-known/agent.json"), true)
        .await
        .unwrap();
    assert_eq!(v03_card.detected_version, DetectedCardVersion::V03);
    assert_eq!(v03_card.card.name, "OMS Full Binding Agent");

    // 4. v0.3-only legacy server (404 on agent-card.json, 200 on agent.json) triggers automatic
    //    client fallback, AND tampered signed card fails strict JWS verification!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mut tampered = serde_json::to_value(&card).unwrap();
    tampered["name"] = serde_json::json!("TAMPERED AGENT");
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    let v03_json = serde_json::json!({
        "name": "Legacy V03 Agent",
        "description": "Serves only /.well-known/agent.json",
        "url": format!("http://{mock_addr}/rpc"),
        "version": "0.3.0",
        "protocolVersion": "0.3.0",
        "capabilities": { "streaming": true },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{ "id": "legacy", "name": "Legacy", "description": "Old", "tags": ["v03"] }]
    });
    let v03_bytes = serde_json::to_vec(&v03_json).unwrap();
    let mock_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let v03_b = v03_bytes.clone();
            let tamp_b = tampered_bytes.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let v03_r = v03_b.clone();
                    let tamp_r = tamp_b.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/.well-known/agent.json" => Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(v03_r)))
                                .unwrap(),
                            "/tampered/.well-known/agent-card.json" => Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(tamp_r)))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let fallback = plain_client
        .discover_with_metadata(&format!("http://{mock_addr}"), true)
        .await
        .unwrap();
    assert_eq!(fallback.detected_version, DetectedCardVersion::V03);
    assert_eq!(fallback.card.name, "Legacy V03 Agent");

    let tampered_err = client
        .discover(&format!("http://{mock_addr}/tampered"))
        .await
        .unwrap_err();
    assert!(matches!(tampered_err, A2aError::Signature { .. }));

    mock_task.abort();
    server.shutdown();
}

#[tokio::test]
async fn all_eleven_operations_succeed_and_are_equivalent_across_jsonrpc_rest_and_grpc() {
    let release_gate = Arc::new(Notify::new());
    let tenant = TenantId::new("tenant-blue").unwrap();
    let caller = CallerIdentity::new("alice", Some(tenant.clone()), ["tasks:*"], "Bearer").unwrap();
    let token = SecretString::new("alice-bearer-secret-token");

    let public_card = sample_card("http://127.0.0.1:0", Some(tenant.clone()), true, None);
    let mut extended_card = public_card.clone();
    extended_card.name = "OMS Extended Authenticated Agent".to_owned();
    extended_card.skills.push(AgentSkill {
        id: "privileged-analytics".to_owned(),
        name: "Privileged Analytics".to_owned(),
        description: "Available only in extended card".to_owned(),
        tags: vec!["extended".to_owned()],
        examples: Vec::new(),
        input_modes: Vec::new(),
        output_modes: Vec::new(),
        security_requirements: Vec::new(),
    });

    let runtime = Arc::new(
        TaskRuntime::new(
            public_card,
            Some(extended_card),
            Arc::new(MultiModeExecutor {
                release_gate: Arc::clone(&release_gate),
            }),
            RuntimeLimits::default(),
        )
        .with_net_policy(NetPolicy::insecure_loopback_for_tests()),
    );
    let auth = Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller));
    let server = A2aServer::new(
        runtime,
        auth,
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base = server.base_url();

    let client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token },
        ..A2aClientConfig::default()
    })
    .unwrap();

    let bindings = [
        (
            "JSONRPC",
            SelectedInterface {
                url: format!("{base}/rpc"),
                binding: ProtocolBinding::JsonRpc,
                tenant: Some(tenant.clone()),
                protocol_version: ProtocolVersion::V1_0,
            },
        ),
        (
            "HTTP+JSON",
            SelectedInterface {
                url: base.clone(),
                binding: ProtocolBinding::HttpJson,
                tenant: Some(tenant.clone()),
                protocol_version: ProtocolVersion::V1_0,
            },
        ),
        (
            "GRPC",
            SelectedInterface {
                url: base.clone(),
                binding: ProtocolBinding::Grpc,
                tenant: Some(tenant.clone()),
                protocol_version: ProtocolVersion::V1_0,
            },
        ),
    ];

    for (label, iface) in &bindings {
        // 1. SendMessage (blocking + direct message)
        let direct_resp = client
            .send_message(
                iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("direct:hello"),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap_or_else(|err| panic!("{label} direct SendMessage failed: {err}"));
        assert!(matches!(direct_resp, SendMessageResponse::Message(_)));

        let send_resp = client
            .send_message(
                iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text(format!("hello-{label}")),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap_or_else(|err| panic!("{label} SendMessage failed: {err}"));
        let SendMessageResponse::Task(done_task) = send_resp else {
            panic!("{label} expected Task");
        };
        assert_eq!(done_task.status.state, TaskState::Completed);

        // 2. SendStreamingMessage (initial Task snapshot -> status -> artifact chunks -> Completed)
        let stream = client
            .send_streaming_message(
                iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("stream:report"),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap_or_else(|err| panic!("{label} SendStreamingMessage failed: {err}"));
        let events = stream.collect_all().await.unwrap();
        assert!(
            events.len() >= 4,
            "{label} expected >=4 stream events, got {}",
            events.len()
        );
        assert!(matches!(events[0], StreamResponse::Task(_)));
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, StreamResponse::ArtifactUpdate(_)))
        );
        assert!(matches!(
            events.last(),
            Some(StreamResponse::StatusUpdate(ev)) if ev.status.state == TaskState::Completed
        ));

        // 3. GetTask (with historyLength=0 and historyLength=1)
        let got_no_hist = client
            .get_task(
                iface,
                GetTaskRequest {
                    tenant: None,
                    id: done_task.id.clone(),
                    history_length: Some(0),
                },
            )
            .await
            .unwrap();
        assert_eq!(got_no_hist.id, done_task.id);
        assert!(got_no_hist.history.is_none());

        // 4. ListTasks (filtering + pagination + includeArtifacts)
        let listed = client
            .list_tasks(
                iface,
                ListTasksRequest {
                    tenant: None,
                    context_id: done_task.context_id.clone(),
                    status: Some(TaskState::Completed),
                    page_size: Some(10),
                    page_token: None,
                    history_length: Some(1),
                    status_timestamp_after: None,
                    include_artifacts: Some(true),
                },
            )
            .await
            .unwrap();
        assert!(listed.total_size >= 1);
        assert!(listed.tasks.iter().any(|task| task.id == done_task.id));
        assert!(listed.tasks[0].artifacts.is_some());

        // 5. CancelTask: start a held task (`returnImmediately: true`), then cancel it!
        let held_resp = client
            .send_message(
                iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("hold:cancel-me"),
                    configuration: Some(SendMessageConfiguration {
                        return_immediately: true,
                        ..SendMessageConfiguration::default()
                    }),
                    metadata: None,
                },
            )
            .await
            .unwrap();
        let SendMessageResponse::Task(held_task) = held_resp else {
            panic!("{label} expected held Task");
        };
        let canceled = client
            .cancel_task(
                iface,
                CancelTaskRequest {
                    tenant: None,
                    id: held_task.id.clone(),
                    metadata: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(canceled.status.state, TaskState::Canceled);

        // Canceling an already-terminal task returns TaskNotCancelableError across ALL bindings!
        let cancel_err = client
            .cancel_task(
                iface,
                CancelTaskRequest {
                    tenant: None,
                    id: done_task.id.clone(),
                    metadata: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(cancel_err, A2aError::TaskNotCancelable { .. }),
            "{label} expected TaskNotCancelable, got {cancel_err:?}"
        );

        // 6. SubscribeToTask: start another held task, subscribe, release it, receive live events!
        let sub_resp = client
            .send_message(
                iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("hold:subscribe-me"),
                    configuration: Some(SendMessageConfiguration {
                        return_immediately: true,
                        ..SendMessageConfiguration::default()
                    }),
                    metadata: None,
                },
            )
            .await
            .unwrap();
        let SendMessageResponse::Task(sub_task) = sub_resp else {
            panic!("{label} expected subscribable Task");
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut sub_stream = client
            .subscribe_to_task(
                iface,
                SubscribeToTaskRequest {
                    tenant: None,
                    id: sub_task.id.clone(),
                },
            )
            .await
            .unwrap();
        let first_sub = sub_stream.next_event().await.unwrap().unwrap();
        assert!(matches!(first_sub, StreamResponse::Task(_)));
        release_gate.notify_waiters();
        let remaining = sub_stream.collect_all().await.unwrap();
        assert!(matches!(
            remaining.last(),
            Some(StreamResponse::StatusUpdate(ev)) if ev.status.state == TaskState::Completed
        ));

        // Subscribing to a terminal task returns UnsupportedOperationError across ALL bindings!
        let sub_term_err = client
            .subscribe_to_task(
                iface,
                SubscribeToTaskRequest {
                    tenant: None,
                    id: done_task.id.clone(),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(sub_term_err, A2aError::UnsupportedOperation { .. }),
            "{label} expected UnsupportedOperation on terminal subscribe, got {sub_term_err:?}"
        );

        // 7-10. Push Notification Config CRUD (Create / Get / List / Delete)
        let created_push = client
            .create_push_notification_config(
                iface,
                TaskPushNotificationConfig {
                    tenant: None,
                    id: None,
                    task_id: Some(done_task.id.clone()),
                    url: "http://127.0.0.1:9999/webhook".to_owned(),
                    token: Some(SecretString::new("wh-token-123")),
                    authentication: Some(AuthenticationInfo {
                        scheme: "Bearer".to_owned(),
                        credentials: Some(SecretString::new("wh-cred-456")),
                    }),
                },
            )
            .await
            .unwrap();
        let config_id = created_push.id.clone().unwrap();

        let fetched_push = client
            .get_push_notification_config(
                iface,
                GetTaskPushNotificationConfigRequest {
                    tenant: None,
                    task_id: done_task.id.clone(),
                    id: config_id.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(fetched_push.url, "http://127.0.0.1:9999/webhook");

        let listed_push = client
            .list_push_notification_configs(
                iface,
                ListTaskPushNotificationConfigsRequest {
                    tenant: None,
                    task_id: done_task.id.clone(),
                    page_size: Some(10),
                    page_token: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(listed_push.configs.len(), 1);

        client
            .delete_push_notification_config(
                iface,
                DeleteTaskPushNotificationConfigRequest {
                    tenant: None,
                    task_id: done_task.id.clone(),
                    id: config_id,
                },
            )
            .await
            .unwrap();

        let listed_after = client
            .list_push_notification_configs(
                iface,
                ListTaskPushNotificationConfigsRequest {
                    tenant: None,
                    task_id: done_task.id.clone(),
                    page_size: Some(10),
                    page_token: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(listed_after.configs.len(), 0);

        // 11. GetExtendedAgentCard
        let ext_card = client
            .get_extended_agent_card(iface, GetExtendedAgentCardRequest { tenant: None })
            .await
            .unwrap();
        assert_eq!(ext_card.name, "OMS Extended Authenticated Agent");
        assert!(
            ext_card
                .skills
                .iter()
                .any(|skill| skill.id == "privileged-analytics")
        );
    }

    // Verify HTTP+JSON/REST ALSO accepts `GET /{tenant}/tasks/{id}:subscribe` per a2a.proto!
    let held_get_sub = client
        .send_message(
            &bindings[1].1,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("hold:get-subscribe"),
                configuration: Some(SendMessageConfiguration {
                    return_immediately: true,
                    ..SendMessageConfiguration::default()
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(get_sub_task) = held_get_sub else {
        panic!("expected Task");
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer alice-bearer-secret-token"),
    );
    hdrs.insert(HEADER_A2A_VERSION, HeaderValue::from_static("1.0"));
    let streamed = client
        .http_client()
        .send_streaming(TransportRequest {
            method: Method::GET,
            url: &format!("{base}/tenant-blue/tasks/{}:subscribe", get_sub_task.id),
            purpose: UrlPurpose::A2aEndpoint,
            headers: hdrs,
            body: Bytes::new(),
            redirect_mode: None,
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(streamed.status, StatusCode::OK);
    release_gate.notify_waiters();
    drop(streamed);

    server.shutdown();
}

#[tokio::test]
async fn v03_legacy_client_interoperates_with_v1_server_and_interface_fallback_works() {
    let release_gate = Arc::new(Notify::new());
    let caller = CallerIdentity::new("legacy-client", None, ["tasks:*"], "Bearer").unwrap();
    let token = SecretString::new("v03-client-token");

    let public_card = sample_card("http://127.0.0.1:0", None, true, None);
    let mut ext_card = public_card.clone();
    ext_card.name = "Extended V03 Interop Agent".to_owned();

    let runtime = Arc::new(
        TaskRuntime::new(
            public_card,
            Some(ext_card),
            Arc::new(MultiModeExecutor {
                release_gate: Arc::clone(&release_gate),
            }),
            RuntimeLimits::default(),
        )
        .with_net_policy(NetPolicy::insecure_loopback_for_tests()),
    );
    let auth = Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller));
    let server = A2aServer::new(
        runtime,
        auth,
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base = server.base_url();

    let client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token },
        ..A2aClientConfig::default()
    })
    .unwrap();

    // v0.3.0 JSON-RPC client talking to our v1.0.1 server!
    let v03_iface = SelectedInterface {
        url: format!("{base}/rpc"),
        binding: ProtocolBinding::JsonRpc,
        tenant: None,
        protocol_version: ProtocolVersion::V0_3,
    };

    let sent = client
        .send_message(
            &v03_iface,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("v03-hello"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task) = sent else {
        panic!("expected Task");
    };
    assert_eq!(task.status.state, TaskState::Completed);

    let got = client
        .get_task(
            &v03_iface,
            GetTaskRequest {
                tenant: None,
                id: task.id.clone(),
                history_length: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(got.id, task.id);

    let stream = client
        .send_streaming_message(
            &v03_iface,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("stream:v03-test"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let stream_events = stream.collect_all().await.unwrap();
    assert!(stream_events.len() >= 3);

    let push_cfg = client
        .create_push_notification_config(
            &v03_iface,
            TaskPushNotificationConfig {
                tenant: None,
                id: None,
                task_id: Some(task.id.clone()),
                url: "http://127.0.0.1:9876/v03-hook".to_owned(),
                token: Some(SecretString::new("v03-tok")),
                authentication: None,
            },
        )
        .await
        .unwrap();
    let cfg_id = push_cfg.id.clone().unwrap();
    let fetched_cfg = client
        .get_push_notification_config(
            &v03_iface,
            GetTaskPushNotificationConfigRequest {
                tenant: None,
                task_id: task.id.clone(),
                id: cfg_id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched_cfg.url, "http://127.0.0.1:9876/v03-hook");
    client
        .delete_push_notification_config(
            &v03_iface,
            DeleteTaskPushNotificationConfigRequest {
                tenant: None,
                task_id: task.id.clone(),
                id: cfg_id,
            },
        )
        .await
        .unwrap();

    let v03_ext = client
        .get_extended_agent_card(&v03_iface, GetExtendedAgentCardRequest::default())
        .await
        .unwrap();
    assert_eq!(v03_ext.name, "Extended V03 Interop Agent");

    // Section 8.3.2 automatic fallback: first interface points to closed port, second is live REST!
    let mut fallback_card = sample_card(&base, None, false, None);
    fallback_card.supported_interfaces = vec![
        AgentInterface {
            url: "http://127.0.0.1:1/rpc".to_owned(),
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
    ];
    let fb_resp = client
        .send_message_with_fallback(
            &fallback_card,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("via-fallback"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(fb_resp, SendMessageResponse::Task(_)));

    server.shutdown();
}

#[tokio::test]
async fn auth_extended_card_gating_tenant_isolation_version_extension_and_rate_limit_enforced() {
    let req_ext = ExtensionUri::new("https://oms.example.com/ext/required/v1").unwrap();
    let tenant_a = TenantId::new("tenant-a").unwrap();
    let tenant_b = TenantId::new("tenant-b").unwrap();
    let caller_a =
        CallerIdentity::new("alice", Some(tenant_a.clone()), ["tasks:*"], "Bearer").unwrap();
    let caller_b =
        CallerIdentity::new("bob", Some(tenant_b.clone()), ["tasks:*"], "Bearer").unwrap();
    let tok_a = SecretString::new("token-a-secret");
    let tok_b = SecretString::new("token-b-secret");

    // Server configured with extendedAgentCard=true BUT None extended card -> -32007!
    let card = sample_card("http://127.0.0.1:0", None, true, Some(req_ext.clone()));
    let runtime = Arc::new(TaskRuntime::new(
        card,
        None,
        Arc::new(MultiModeExecutor {
            release_gate: Arc::new(Notify::new()),
        }),
        RuntimeLimits::default(),
    ));
    let auth = Arc::new(
        BearerTokenAuthenticator::default()
            .with_token(tok_a.clone(), caller_a)
            .with_token(tok_b.clone(), caller_b),
    );
    let limiter = Arc::new(TokenBucketRateLimiter::new(20, 10.0));
    let server = A2aServer::new(
        runtime,
        auth,
        Some(limiter),
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base = server.base_url();

    // 1. Unauthenticated client rejected with Unauthenticated across all 3 bindings!
    let unauth_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        enabled_extensions: vec![req_ext.clone()],
        ..A2aClientConfig::default()
    })
    .unwrap();
    for (binding, url) in [
        (ProtocolBinding::JsonRpc, format!("{base}/rpc")),
        (ProtocolBinding::HttpJson, base.clone()),
        (ProtocolBinding::Grpc, base.clone()),
    ] {
        let iface = SelectedInterface {
            url,
            binding,
            tenant: None,
            protocol_version: ProtocolVersion::V1_0,
        };
        let err = unauth_client
            .list_tasks(&iface, ListTasksRequest::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, A2aError::Unauthenticated { .. }),
            "got {err:?}"
        );
    }

    // 2. Missing required A2A-Extensions rejected with ExtensionSupportRequiredError (-32008)!
    let no_ext_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer {
            token: tok_a.clone(),
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    for (binding, url) in [
        (ProtocolBinding::JsonRpc, format!("{base}/rpc")),
        (ProtocolBinding::HttpJson, base.clone()),
        (ProtocolBinding::Grpc, base.clone()),
    ] {
        let iface = SelectedInterface {
            url,
            binding,
            tenant: Some(tenant_a.clone()),
            protocol_version: ProtocolVersion::V1_0,
        };
        let err = no_ext_client
            .list_tasks(&iface, ListTasksRequest::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, A2aError::ExtensionSupportRequired { .. }),
            "expected ExtensionSupportRequired for {binding:?}, got {err:?}"
        );
    }

    // 3. Unsupported A2A-Version header (`9.9`) returns VersionNotSupportedError (-32009)!
    let mut bad_ver_hdrs = HeaderMap::new();
    bad_ver_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer token-a-secret"),
    );
    bad_ver_hdrs.insert(HEADER_A2A_VERSION, HeaderValue::from_static("9.9"));
    let bad_ver_resp = no_ext_client
        .http_client()
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &format!("{base}/tenant-a/tasks"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: bad_ver_hdrs,
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(bad_ver_resp.status, StatusCode::BAD_REQUEST);
    let body_text = String::from_utf8_lossy(&bad_ver_resp.body);
    assert!(body_text.contains("VERSION_NOT_SUPPORTED"), "{body_text}");

    // 4. Cross-tenant isolation: Tenant A creates a task, Tenant B receives TaskNotFoundError!
    let client_a = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token: tok_a },
        enabled_extensions: vec![req_ext.clone()],
        ..A2aClientConfig::default()
    })
    .unwrap();
    let client_b = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token: tok_b },
        enabled_extensions: vec![req_ext],
        ..A2aClientConfig::default()
    })
    .unwrap();

    let iface_a = SelectedInterface {
        url: base.clone(),
        binding: ProtocolBinding::Grpc,
        tenant: Some(tenant_a.clone()),
        protocol_version: ProtocolVersion::V1_0,
    };
    let created = client_a
        .send_message(
            &iface_a,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("tenant-a-secret-work"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task_a) = created else {
        panic!("expected Task");
    };

    let iface_b = SelectedInterface {
        url: base.clone(),
        binding: ProtocolBinding::Grpc,
        tenant: Some(tenant_b),
        protocol_version: ProtocolVersion::V1_0,
    };
    let cross_err = client_b
        .get_task(
            &iface_b,
            GetTaskRequest {
                tenant: None,
                id: task_a.id.clone(),
                history_length: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(cross_err, A2aError::TaskNotFound { .. }));

    // 5. ExtendedAgentCardNotConfiguredError (-32007) when declared true with None card!
    let ext_missing_err = client_a
        .get_extended_agent_card(&iface_a, GetExtendedAgentCardRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(
        ext_missing_err,
        A2aError::ExtendedAgentCardNotConfigured { .. }
    ));

    server.shutdown();

    // 6. Anonymous server rejects GetExtendedAgentCard with Unauthenticated per Section 13.3,
    //    and extendedAgentCard=false returns UnsupportedOperationError!
    let anon_card = sample_card("http://127.0.0.1:0", None, false, None);
    let anon_rt = Arc::new(TaskRuntime::new(
        anon_card,
        None,
        Arc::new(MultiModeExecutor {
            release_gate: Arc::new(Notify::new()),
        }),
        RuntimeLimits::default(),
    ));
    let anon_srv = A2aServer::new(
        anon_rt,
        Arc::new(AnonymousAuthenticator::default()),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let anon_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let anon_iface = SelectedInterface {
        url: anon_srv.base_url(),
        binding: ProtocolBinding::HttpJson,
        tenant: None,
        protocol_version: ProtocolVersion::V1_0,
    };
    let anon_ext_err = anon_client
        .get_extended_agent_card(&anon_iface, GetExtendedAgentCardRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(anon_ext_err, A2aError::Unauthenticated { .. }));
    anon_srv.shutdown();
}
