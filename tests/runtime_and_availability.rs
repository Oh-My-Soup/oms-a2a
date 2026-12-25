//! Regression tests for runtime cross-scheme & anonymous isolation, direct `TaskRuntime`
//! defense-in-depth (extended card auth/scopes & push URL SSRF), state machine & idempotency
//! invariants, streaming error/panic supervision, concurrency/eviction bounds, and server/push/gRPC
//! timeouts and status validation.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    auth::{
        AnonymousAuthenticator, AuthContext, BearerTokenAuthenticator, ClientAuthMode,
        InboundAuthenticator, TlsClientConfig, TlsServerConfig,
    },
    client::{A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface},
    compat::ProtocolVersion,
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, AgentSkill, Artifact, ArtifactId,
        AuthenticationInfo, CancelTaskRequest, GetExtendedAgentCardRequest,
        GetTaskPushNotificationConfigRequest, GetTaskRequest, HttpAuthSecurityScheme,
        ListTaskPushNotificationConfigsRequest, ListTasksRequest, Message, MessageId,
        PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, Part, Role,
        SecretString, SecurityRequirement, SecurityScheme, SendMessageConfiguration,
        SendMessageRequest, SendMessageResponse, StreamResponse, StringList,
        SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TaskState, TenantId,
    },
    net_policy::{NetPolicy, RedirectMode, UrlPurpose},
    push::{
        HEADER_A2A_NOTIFICATION_TOKEN, PushEventHandler, PushReceiverConfig, PushWebhookReceiver,
    },
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    transport::{PinnedHttpClient, TransportRequest, encode_grpc_frame},
};
use rcgen::{CertificateParams, Issuer, KeyPair};
use tokio::{
    io::AsyncWriteExt as _,
    net::{TcpListener, TcpStream},
    sync::{Barrier, Notify},
};

fn build_card(push_enabled: bool, extended: bool) -> AgentCard {
    let mut security_schemes = BTreeMap::new();
    security_schemes.insert(
        "oauth".to_owned(),
        SecurityScheme::HttpAuth(HttpAuthSecurityScheme {
            description: None,
            scheme: "bearer".to_owned(),
            bearer_format: None,
        }),
    );
    let mut req_map = BTreeMap::new();
    req_map.insert(
        "oauth".to_owned(),
        StringList {
            list: vec!["cards:extended".to_owned()],
        },
    );

    AgentCard {
        name: "Runtime Hardening Agent".to_owned(),
        description: "Tests runtime defense-in-depth and state machine".to_owned(),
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
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(push_enabled),
            extensions: Vec::new(),
            extended_agent_card: Some(extended),
        },
        security_schemes,
        security_requirements: vec![SecurityRequirement { schemes: req_map }],
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "json-skill".to_owned(),
            name: "JSON Skill".to_owned(),
            description: "Accepts application/json and outputs application/json".to_owned(),
            tags: vec!["json".to_owned()],
            examples: Vec::new(),
            input_modes: vec!["application/json".to_owned()],
            output_modes: vec!["application/json".to_owned()],
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    }
}

struct FlexibleExecutor {
    gate: Arc<Notify>,
    cancel_hang: bool,
    active_count: Arc<AtomicUsize>,
    max_observed_active: Arc<AtomicUsize>,
    barrier: Option<Arc<Barrier>>,
}

impl FlexibleExecutor {
    fn new() -> Self {
        Self {
            gate: Arc::new(Notify::new()),
            cancel_hang: false,
            active_count: Arc::new(AtomicUsize::new(0)),
            max_observed_active: Arc::new(AtomicUsize::new(0)),
            barrier: None,
        }
    }
}

#[async_trait]
impl A2aExecutor for FlexibleExecutor {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        let current = self.active_count.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_observed_active
            .fetch_max(current, Ordering::SeqCst);
        let result = self.run_inner(ctx, sink).await;
        self.active_count.fetch_sub(1, Ordering::SeqCst);
        result
    }

    async fn on_cancel(&self, _task_id: &TaskId, _caller: &CallerIdentity) -> Result<(), A2aError> {
        if self.cancel_hang {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        Ok(())
    }
}

impl FlexibleExecutor {
    async fn run_inner(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        let prompt = match ctx.message.parts.first().map(|part| &part.content) {
            Some(oms_a2a::model::PartContent::Text(txt)) => txt.as_str(),
            _ => "",
        };

        if let Some(ref barrier) = self.barrier {
            barrier.wait().await;
        }

        match prompt {
            "panic" => panic!("simulated executor panic"),
            "direct" => Ok(ExecutionOutcome::DirectMessage(Message::agent_text(
                "direct-reply",
            ))),
            "fail-immediate" => Err(A2aError::Internal {
                message: "immediate execution error".to_owned(),
            }),
            "fail-after-working" => {
                sink.update_status(TaskState::Working, None, None)?;
                Err(A2aError::Internal {
                    message: "failed after working".to_owned(),
                })
            }
            "need-input" => {
                sink.update_status(TaskState::Working, None, None)?;
                sink.update_status(
                    TaskState::InputRequired,
                    Some(Message::agent_text("provide more info")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "continue-artifact-first" => {
                // Emit artifact BEFORE status update on a continued `INPUT_REQUIRED` task!
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("art-first")?,
                        name: None,
                        description: None,
                        parts: vec![Part::text("intermediate artifact")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    false,
                    true,
                    None,
                )?;
                tokio::time::sleep(Duration::from_millis(30)).await;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text("finished after artifact")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "continue-fail" => Err(A2aError::Internal {
                message: "continuation failure".to_owned(),
            }),
            "slow-complete" => {
                sink.update_status(TaskState::Working, None, None)?;
                tokio::time::sleep(Duration::from_millis(80)).await;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text("slowly done")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "wait-gate" => {
                sink.update_status(TaskState::Working, None, None)?;
                self.gate.notified().await;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text("released")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "hang-stream" => {
                sink.update_status(TaskState::Working, None, None)?;
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "replace-oversized-artifact" => {
                sink.update_status(TaskState::Working, None, None)?;
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("a1")?,
                        name: None,
                        description: None,
                        parts: vec![Part::text("p1")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    false,
                    false,
                    None,
                )?;
                // `append: false` replacement with > `max_parts_per_artifact` MUST be rejected!
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("a1")?,
                        name: None,
                        description: None,
                        parts: vec![Part::text("1"), Part::text("2"), Part::text("3")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    false,
                    true,
                    None,
                )?;
                sink.update_status(TaskState::Completed, None, None)?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            _ => {
                sink.update_status(TaskState::Working, None, None)?;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text(format!("ok:{prompt}"))),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
        }
    }
}

#[tokio::test]
async fn runtime_isolates_cross_scheme_and_anonymous_principals_and_enforces_direct_defense_in_depth()
 {
    let public_card = build_card(true, true);
    let mut ext_card = public_card.clone();
    ext_card.name = "Extended Private Card".to_owned();
    let runtime = TaskRuntime::new(
        public_card,
        Some(ext_card),
        Arc::new(FlexibleExecutor::new()),
        RuntimeLimits::default(),
    );

    // 1. Cross-scheme isolation: same principal `alice` under `Bearer` vs `ApiKey` MUST NOT share
    //    tasks, idempotency entries, or push configs!
    let bearer_alice = CallerIdentity::new("alice", None, ["tasks:*"], "Bearer").unwrap();
    let apikey_alice = CallerIdentity::new("alice", None, ["tasks:*"], "ApiKey").unwrap();

    let shared_msg_id = MessageId::new("idem-cross-scheme").unwrap();
    let mut msg = Message::user_text("bearer-work");
    msg.message_id = shared_msg_id.clone();

    let resp_bearer = runtime
        .send_message(
            &bearer_alice,
            SendMessageRequest {
                tenant: None,
                message: msg.clone(),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task_bearer) = resp_bearer else {
        panic!("expected Task");
    };

    // `ApiKey` alice cannot get `Bearer` alice's task!
    assert!(matches!(
        runtime.get_task(
            &apikey_alice,
            &GetTaskRequest {
                tenant: None,
                id: task_bearer.id.clone(),
                history_length: None,
            }
        ),
        Err(A2aError::TaskNotFound { .. })
    ));

    // `ApiKey` alice sending the same `messageId` creates an independent task (no idempotency collision).
    let resp_apikey = runtime
        .send_message(
            &apikey_alice,
            SendMessageRequest {
                tenant: None,
                message: msg,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task_apikey) = resp_apikey else {
        panic!("expected Task");
    };
    assert_ne!(task_bearer.id, task_apikey.id);

    // 2. Anonymous callers get unique principals and CANNOT access/list each other's tasks!
    let anon_auth = AnonymousAuthenticator::default();
    let hdrs = HeaderMap::new();
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let anon1 = anon_auth
        .authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .unwrap();
    let anon2 = anon_auth
        .authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .unwrap();
    assert_ne!(anon1.principal(), anon2.principal());

    let anon_resp = runtime
        .send_message(
            &anon1,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("anon-work"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(anon_task) = anon_resp else {
        panic!("expected Task");
    };
    // Neither `anon2` nor even `anon1` may read/list tasks via anonymous bucket.
    assert!(matches!(
        runtime.get_task(
            &anon2,
            &GetTaskRequest {
                tenant: None,
                id: anon_task.id.clone(),
                history_length: None,
            }
        ),
        Err(A2aError::TaskNotFound { .. })
    ));
    let anon_list = runtime
        .list_tasks(&anon2, &ListTasksRequest::default())
        .unwrap();
    assert_eq!(anon_list.tasks.len(), 0);

    // 3. Direct `TaskRuntime::get_extended_agent_card` enforces authentication AND
    //    `security_requirements` scopes!
    assert!(matches!(
        runtime.get_extended_agent_card(&anon1, &GetExtendedAgentCardRequest::default()),
        Err(A2aError::Unauthenticated { .. })
    ));
    // Authenticated caller WITHOUT `cards:extended` scope -> PermissionDenied!
    assert!(matches!(
        runtime.get_extended_agent_card(&bearer_alice, &GetExtendedAgentCardRequest::default()),
        Err(A2aError::PermissionDenied { .. })
    ));
    // Authenticated caller WITH `cards:extended` scope -> succeeds!
    let scoped_caller = CallerIdentity::new("scoped", None, ["cards:extended"], "Bearer").unwrap();
    let fetched_ext = runtime
        .get_extended_agent_card(&scoped_caller, &GetExtendedAgentCardRequest::default())
        .unwrap();
    assert_eq!(fetched_ext.name, "Extended Private Card");

    // 4. Direct `TaskStore::create_push_config` rejects `http://`, loopback, RFC 1918,
    //    `169.254.169.254`, and userinfo under default `NetPolicy::strict()`!
    for bad_url in [
        "http://public.example.com/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pass@public.example.com/hook",
    ] {
        let err = runtime
            .create_push_notification_config(
                &bearer_alice,
                TaskPushNotificationConfig {
                    tenant: None,
                    id: None,
                    task_id: Some(task_bearer.id.clone()),
                    url: bad_url.to_owned(),
                    token: None,
                    authentication: None,
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, A2aError::InvalidParams { .. }),
            "direct TaskRuntime must reject unsafe push URL `{bad_url}`, got {err:?}"
        );
    }

    // 5. Push credentials scrubbed once task is terminal!
    let terminal_push = runtime
        .create_push_notification_config(
            &bearer_alice,
            TaskPushNotificationConfig {
                tenant: None,
                id: None,
                task_id: Some(task_bearer.id.clone()),
                url: "https://public.example.com/hook".to_owned(),
                token: Some(SecretString::new("terminal-tok")),
                authentication: Some(AuthenticationInfo {
                    scheme: "Bearer".to_owned(),
                    credentials: Some(SecretString::new("terminal-cred")),
                }),
            },
        )
        .unwrap();
    let stored_push = runtime
        .get_push_notification_config(
            &bearer_alice,
            &GetTaskPushNotificationConfigRequest {
                tenant: None,
                task_id: task_bearer.id,
                id: terminal_push.id.unwrap(),
            },
        )
        .unwrap();
    assert!(stored_push.token.is_none());
    assert!(stored_push.authentication.is_none());
}

#[tokio::test]
async fn server_rejects_disabled_push_notifications_before_outbound_dns_across_all_bindings() {
    let token = SecretString::new("no-push-token");
    let caller = CallerIdentity::new("u1", None, ["tasks:*"], "Bearer").unwrap();
    // `capabilities.push_notifications = false`!
    let card = build_card(false, false);
    let runtime = Arc::new(TaskRuntime::new(
        card,
        None,
        Arc::new(FlexibleExecutor::new()),
        RuntimeLimits::default(),
    ));
    let server = A2aServer::new(
        runtime,
        Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller)),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::strict(),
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
        auth: oms_a2a::auth::OutboundAuth::HttpBearer { token },
        ..A2aClientConfig::default()
    })
    .unwrap();

    // Use a guaranteed unresolvable domain (`https://nonexistent.invalid/hook`): if server checked
    // DNS before capability, it would return `InvalidParams`/DNS error instead of
    // `PushNotificationNotSupported`!
    let unresolvable_push = TaskPushNotificationConfig {
        tenant: None,
        id: None,
        task_id: Some(TaskId::new("t-nonexistent").unwrap()),
        url: "https://nonexistent.invalid/hook".to_owned(),
        token: None,
        authentication: None,
    };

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
        let err = client
            .create_push_notification_config(&iface, unresolvable_push.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(err, A2aError::PushNotificationNotSupported { .. }),
            "binding {binding:?} must return PushNotificationNotSupported before DNS lookup, got {err:?}"
        );

        let send_err = client
            .send_message(
                &iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("hi"),
                    configuration: Some(SendMessageConfiguration {
                        accepted_output_modes: Vec::new(),
                        task_push_notification_config: Some(unresolvable_push.clone()),
                        history_length: None,
                        return_immediately: false,
                    }),
                    metadata: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(send_err, A2aError::PushNotificationNotSupported { .. }),
            "binding {binding:?} SendMessage must return PushNotificationNotSupported before DNS lookup, got {send_err:?}"
        );
    }

    server.shutdown();
}

#[tokio::test]
async fn runtime_state_machine_idempotency_streaming_errors_panics_and_validation_work() {
    let executor = Arc::new(FlexibleExecutor::new());
    let gate = Arc::clone(&executor.gate);
    let tenant_a = TenantId::new("tenant-a").unwrap();
    let tenant_b = TenantId::new("tenant-b").unwrap();
    let caller_a =
        CallerIdentity::new("alice", Some(tenant_a.clone()), ["tasks:*"], "Bearer").unwrap();

    let runtime = TaskRuntime::new(
        build_card(true, false),
        None,
        executor,
        RuntimeLimits {
            max_parts_per_artifact: 2,
            max_idempotency_entries: 2,
            ..RuntimeLimits::default()
        },
    )
    .with_net_policy(NetPolicy::insecure_loopback_for_tests());

    // 1. Idempotency replay checks tenant FIRST, rejects payload mismatch, and waits on blocking
    //    `return_immediately: false` replay!
    let mut slow_msg = Message::user_text("slow-complete");
    slow_msg.message_id = MessageId::new("idem-slow-1").unwrap();
    let first_non_blocking = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: slow_msg.clone(),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(first_task) = first_non_blocking else {
        panic!("expected Task");
    };

    // Wrong request tenant on replay MUST fail tenant check (PermissionDenied), NOT replay!
    assert!(matches!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_b),
                    message: slow_msg.clone(),
                    configuration: None,
                    metadata: None,
                },
            )
            .await,
        Err(A2aError::PermissionDenied { .. })
    ));

    // Reusing `messageId` with different payload MUST return InvalidParams!
    let mut altered = slow_msg.clone();
    altered.parts = vec![Part::text("mutated-payload")];
    assert!(matches!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: altered,
                    configuration: None,
                    metadata: None,
                },
            )
            .await,
        Err(A2aError::InvalidParams { .. })
    ));

    // Replaying with `return_immediately: false` MUST wait for completion!
    let blocking_replay = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: slow_msg.clone(),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: Some(1),
                    return_immediately: false,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(completed_replay) = blocking_replay else {
        panic!("expected Task");
    };
    assert_eq!(completed_replay.id, first_task.id);
    assert_eq!(completed_replay.status.state, TaskState::Completed);

    // Streaming replay on an already-terminal task succeeds without UnsupportedOperation race
    // and respects `history_length`!
    let mut replay_stream = runtime
        .send_streaming_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: slow_msg,
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: Some(0),
                    return_immediately: false,
                }),
                metadata: None,
            },
        )
        .unwrap();
    let first_ev = replay_stream.next_event().await.unwrap().unwrap();
    let StreamResponse::Task(snap) = first_ev else {
        panic!("expected Task snapshot");
    };
    assert_eq!(snap.status.state, TaskState::Completed);
    assert!(
        snap.history.is_none(),
        "history_length=0 must be respected on streaming replay"
    );
    assert!(replay_stream.next_event().await.unwrap().is_none());

    // 2. Artifact emitted BEFORE status update on continued `INPUT_REQUIRED` task MUST NOT
    //    prematurely return stale `InputRequired` state — AND inline push config on continuation
    //    is registered!
    let need_input_resp = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("need-input"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(interrupted) = need_input_resp else {
        panic!("expected Task");
    };
    assert_eq!(interrupted.status.state, TaskState::InputRequired);

    let mut cont_msg = Message::user_text("continue-artifact-first");
    cont_msg.task_id = Some(interrupted.id.clone());
    cont_msg.context_id = interrupted.context_id.clone();
    let cont_resp = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: cont_msg,
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: Some(TaskPushNotificationConfig {
                        tenant: Some(tenant_a.clone()),
                        id: None,
                        task_id: None,
                        url: "http://127.0.0.1:9999/cont-hook".to_owned(),
                        token: None,
                        authentication: None,
                    }),
                    history_length: None,
                    return_immediately: false,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(cont_done) = cont_resp else {
        panic!("expected Task");
    };
    assert_eq!(
        cont_done.status.state,
        TaskState::Completed,
        "artifact before status update must NOT cause premature return of stale InputRequired"
    );
    let cont_pushes = runtime
        .list_push_notification_configs(
            &caller_a,
            &ListTaskPushNotificationConfigsRequest {
                tenant: Some(tenant_a.clone()),
                task_id: interrupted.id,
                page_size: None,
                page_token: None,
            },
        )
        .unwrap();
    assert_eq!(
        cont_pushes.configs.len(),
        1,
        "inline push config on continuation must be registered"
    );

    // 3. `SendStreamingMessage` surfaces:
    //    (a) post-event initial error (transitions to Failed, no deadlock in Working),
    //    (b) continuation error,
    //    (c) executor panic (transitions to Failed, never 0-event Ok(None) or zombie task).
    let mut post_err_stream = runtime
        .send_streaming_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("fail-after-working"),
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();
    let mut saw_failed = false;
    while let Some(ev) = post_err_stream.next_event().await.unwrap() {
        if let StreamResponse::StatusUpdate(st) = ev {
            if st.status.state == TaskState::Failed {
                saw_failed = true;
            }
        }
    }
    assert!(
        saw_failed,
        "post-event initial error must transition streaming task to Failed"
    );

    // (b) Continuation error on streaming.
    let need_input_2 = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("need-input"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(inp2) = need_input_2 else {
        panic!("expected Task");
    };
    let mut cont_fail_msg = Message::user_text("continue-fail");
    cont_fail_msg.task_id = Some(inp2.id.clone());
    cont_fail_msg.context_id = inp2.context_id.clone();
    let mut cont_fail_stream = runtime
        .send_streaming_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: cont_fail_msg,
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();
    let mut saw_cont_failed = false;
    while let Some(ev) = cont_fail_stream.next_event().await.unwrap() {
        if let StreamResponse::StatusUpdate(st) = ev {
            if st.status.state == TaskState::Failed {
                saw_cont_failed = true;
            }
        }
    }
    assert!(
        saw_cont_failed,
        "streaming continuation error must transition task to Failed"
    );

    // (c) Executor panic on streaming: MUST yield error or Failed event, NEVER 0-event Ok(None) or zombie!
    let mut panic_stream = runtime
        .send_streaming_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("panic"),
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();
    let panic_first = panic_stream.next_event().await;
    assert!(
        panic_first.is_err()
            || matches!(
                panic_first,
                Ok(Some(
                    StreamResponse::Task(_) | StreamResponse::StatusUpdate(_)
                ))
            ),
        "executor panic must NOT yield 0-event Ok(None): {panic_first:?}"
    );
    // Drain remaining events if initial snapshot came first, ensuring Failed state is reached.
    if let Ok(Some(StreamResponse::Task(task_snap))) = panic_first {
        let mut saw_panic_fail = false;
        loop {
            match panic_stream.next_event().await {
                Ok(Some(StreamResponse::StatusUpdate(st)))
                    if st.status.state == TaskState::Failed =>
                {
                    saw_panic_fail = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    saw_panic_fail = true;
                    break;
                }
            }
        }
        assert!(saw_panic_fail);
        let stored = runtime
            .get_task(
                &caller_a,
                &GetTaskRequest {
                    tenant: Some(tenant_a.clone()),
                    id: task_snap.id,
                    history_length: None,
                },
            )
            .unwrap();
        assert_eq!(stored.status.state, TaskState::Failed);
    }

    // 4. `return_immediately: true` retains task on `DirectMessage` or error (transitions to
    //    Completed / Failed instead of deleting the already-returned taskId!).
    let ret_direct = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("direct"),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(direct_task) = ret_direct else {
        panic!("expected Task for return_immediately");
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    let fetched_direct = runtime
        .get_task(
            &caller_a,
            &GetTaskRequest {
                tenant: Some(tenant_a.clone()),
                id: direct_task.id,
                history_length: None,
            },
        )
        .unwrap();
    assert_eq!(fetched_direct.status.state, TaskState::Completed);

    let ret_fail = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("fail-immediate"),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(fail_task) = ret_fail else {
        panic!("expected Task for return_immediately");
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    let fetched_fail = runtime
        .get_task(
            &caller_a,
            &GetTaskRequest {
                tenant: Some(tenant_a.clone()),
                id: fail_task.id,
                history_length: None,
            },
        )
        .unwrap();
    assert_eq!(fetched_fail.status.state, TaskState::Failed);

    // 5. Validation checks: client `Role::Agent` rejected; per-skill `input_modes` (`application/json`)
    //    accepted; unsupported `accepted_output_modes` rejected; `append: false` artifact
    //    replacement enforces `max_parts_per_artifact`.
    let agent_role_msg = Message {
        message_id: MessageId::generate(),
        context_id: None,
        task_id: None,
        role: Role::Agent,
        parts: vec![Part::text("spoofed agent")],
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    };
    assert!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: agent_role_msg,
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .is_err()
    );

    let skill_json_msg = Message {
        message_id: MessageId::generate(),
        context_id: None,
        task_id: None,
        role: Role::User,
        parts: vec![Part::data(serde_json::json!({"ok": true}))],
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    };
    assert!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: skill_json_msg,
                    configuration: Some(SendMessageConfiguration {
                        accepted_output_modes: vec!["application/json".to_owned()],
                        task_push_notification_config: None,
                        history_length: None,
                        return_immediately: false,
                    }),
                    metadata: None,
                },
            )
            .await
            .is_ok(),
        "per-skill input_modes and output_modes must be accepted"
    );

    assert!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: Message::user_text("hi"),
                    configuration: Some(SendMessageConfiguration {
                        accepted_output_modes: vec!["image/png".to_owned()],
                        task_push_notification_config: None,
                        history_length: None,
                        return_immediately: false,
                    }),
                    metadata: None,
                },
            )
            .await
            .is_err(),
        "unsupported acceptedOutputModes must be rejected"
    );

    // `append: false` exceeding `max_parts_per_artifact = 2` fails!
    assert!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: Message::user_text("replace-oversized-artifact"),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .is_err()
    );

    // 6. Concurrent continuation on the same active task is rejected without overwriting `cancel_tx`.
    let wait_resp = runtime
        .send_message(
            &caller_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("wait-gate"),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(active_task) = wait_resp else {
        panic!("expected Task");
    };
    let mut dup_cont = Message::user_text("second-concurrent-turn");
    dup_cont.task_id = Some(active_task.id.clone());
    dup_cont.context_id = active_task.context_id.clone();
    assert!(
        runtime
            .send_message(
                &caller_a,
                SendMessageRequest {
                    tenant: Some(tenant_a.clone()),
                    message: dup_cont,
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .is_err(),
        "concurrent continuation on active task must be rejected"
    );
    gate.notify_waiters();

    // 7. Signed/HMAC `ListTasksCursor` rejects tampered, unsigned plaintext, and cross-caller tokens.
    let page1 = runtime
        .list_tasks(
            &caller_a,
            &ListTasksRequest {
                tenant: Some(tenant_a.clone()),
                page_size: Some(1),
                ..ListTasksRequest::default()
            },
        )
        .unwrap();
    assert_ne!(page1.next_page_token, "");
    // Tampered token rejected.
    let mut tampered = page1.next_page_token.clone();
    tampered.push('X');
    assert!(
        runtime
            .list_tasks(
                &caller_a,
                &ListTasksRequest {
                    tenant: Some(tenant_a.clone()),
                    page_size: Some(1),
                    page_token: Some(tampered),
                    ..ListTasksRequest::default()
                },
            )
            .is_err()
    );
    // Unsigned legacy plaintext base64 JSON rejected.
    let unsigned = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        r#"{"ts_sec":1,"ts_nanos":0,"seq":1,"id":"x"}"#,
    );
    assert!(
        runtime
            .list_tasks(
                &caller_a,
                &ListTasksRequest {
                    tenant: Some(tenant_a.clone()),
                    page_size: Some(1),
                    page_token: Some(unsigned),
                    ..ListTasksRequest::default()
                },
            )
            .is_err()
    );
    // Different caller cannot reuse `caller_a`'s cursor.
    let caller_a2 =
        CallerIdentity::new("bob", Some(tenant_a.clone()), ["tasks:*"], "Bearer").unwrap();
    assert!(
        runtime
            .list_tasks(
                &caller_a2,
                &ListTasksRequest {
                    tenant: Some(tenant_a),
                    page_size: Some(1),
                    page_token: Some(page1.next_page_token),
                    ..ListTasksRequest::default()
                },
            )
            .is_err()
    );
}

#[tokio::test]
async fn runtime_enforces_concurrency_cap_per_tenant_eviction_rollback_cleanup_and_timeouts() {
    // 1. Per-tenant cap + terminal-task eviction + rollback `idempotency_order` cleanup.
    let mut exec = FlexibleExecutor::new();
    exec.cancel_hang = true;
    let exec = Arc::new(exec);
    let runtime = TaskRuntime::new(
        build_card(false, false),
        None,
        exec,
        RuntimeLimits {
            max_tasks: 3,
            max_tasks_per_tenant: 2,
            max_concurrent_executions: 1,
            max_idempotency_entries: 2,
            stream_idle_timeout: Duration::from_millis(80),
            on_cancel_timeout: Duration::from_millis(80),
            ..RuntimeLimits::default()
        },
    );

    let t1 = TenantId::new("t1").unwrap();
    let t2 = TenantId::new("t2").unwrap();
    let c1 = CallerIdentity::new("u1", Some(t1.clone()), ["tasks:*"], "Bearer").unwrap();
    let c2 = CallerIdentity::new("u2", Some(t2.clone()), ["tasks:*"], "Bearer").unwrap();

    // Create 3 sequential terminal tasks for `t1` (with `max_tasks_per_tenant = 2`): oldest terminal
    // task is evicted cleanly instead of permanently exhausting the store!
    for i in 0..3 {
        let resp = runtime
            .send_message(
                &c1,
                SendMessageRequest {
                    tenant: Some(t1.clone()),
                    message: Message::user_text(format!("t1-job-{i}")),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap();
        assert!(matches!(resp, SendMessageResponse::Task(_)));
    }
    // `t2` can still create its own tasks cleanly.
    let resp_t2 = runtime
        .send_message(
            &c2,
            SendMessageRequest {
                tenant: Some(t2.clone()),
                message: Message::user_text("t2-job"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(resp_t2, SendMessageResponse::Task(_)));

    // Rollback cleanup: trigger multiple `fail-immediate` (which roll back provisional tasks)
    // and ensure a previously recorded idempotency entry (`idem-keep`) is NOT prematurely evicted!
    let mut keep_msg = Message::user_text("keep-me");
    keep_msg.message_id = MessageId::new("idem-keep").unwrap();
    let keep_resp = runtime
        .send_message(
            &c1,
            SendMessageRequest {
                tenant: Some(t1.clone()),
                message: keep_msg.clone(),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(keep_task) = keep_resp else {
        panic!("expected Task");
    };
    for idx in 0..5 {
        let mut fail_msg = Message::user_text("fail-immediate");
        fail_msg.message_id = MessageId::new(format!("rolled-back-{idx}")).unwrap();
        assert!(
            runtime
                .send_message(
                    &c1,
                    SendMessageRequest {
                        tenant: Some(t1.clone()),
                        message: fail_msg,
                        configuration: None,
                        metadata: None,
                    },
                )
                .await
                .is_err()
        );
    }
    // `idem-keep` MUST still replay to `keep_task.id`!
    let replay_keep = runtime
        .send_message(
            &c1,
            SendMessageRequest {
                tenant: Some(t1.clone()),
                message: keep_msg,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(replayed_task) = replay_keep else {
        panic!("expected Task");
    };
    assert_eq!(replayed_task.id, keep_task.id);

    // 2. `TaskStream` enforces `stream_idle_timeout` and `cancel_task` enforces `on_cancel_timeout`!
    let mut hang_stream = runtime
        .send_streaming_message(
            &c1,
            SendMessageRequest {
                tenant: Some(t1.clone()),
                message: Message::user_text("hang-stream"),
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();
    let first_snap = hang_stream.next_event().await.unwrap().unwrap();
    let StreamResponse::Task(hung_task) = first_snap else {
        panic!("expected Task");
    };
    // Next event is Working; then subsequent event times out after 80ms!
    let _working = hang_stream.next_event().await.unwrap().unwrap();
    let idle_err = hang_stream.next_event().await.unwrap_err();
    assert!(
        idle_err.public_message().contains("timed out"),
        "expected stream idle timeout error, got {idle_err:?}"
    );

    // `cancel_task` must finish promptly (~80ms) even though `on_cancel` sleeps for 30s,
    // returning a timeout error while the task has transitioned to Canceled!
    let cancel_start = tokio::time::Instant::now();
    let cancel_res = runtime
        .cancel_task(
            &c1,
            CancelTaskRequest {
                tenant: Some(t1.clone()),
                id: hung_task.id.clone(),
                metadata: None,
            },
        )
        .await;
    assert!(
        cancel_start.elapsed() < Duration::from_secs(2),
        "cancel_task must bound on_cancel via on_cancel_timeout"
    );
    assert!(
        cancel_res.is_err(),
        "hanging on_cancel hook must surface timeout error"
    );
    let stored_canceled = runtime
        .get_task(
            &c1,
            &GetTaskRequest {
                tenant: Some(t1),
                id: hung_task.id,
                history_length: None,
            },
        )
        .unwrap();
    assert_eq!(stored_canceled.status.state, TaskState::Canceled);

    // 3. `max_concurrent_executions = 1` semaphore strictly bounds concurrent executor runs!
    let gate_exec = Arc::new(FlexibleExecutor::new());
    let gate_notify = Arc::clone(&gate_exec.gate);
    let max_seen = Arc::clone(&gate_exec.max_observed_active);
    let bounded_rt = Arc::new(TaskRuntime::new(
        build_card(false, false),
        None,
        gate_exec,
        RuntimeLimits {
            max_concurrent_executions: 1,
            ..RuntimeLimits::default()
        },
    ));
    let caller_sem = CallerIdentity::new("sem", None, ["tasks:*"], "Bearer").unwrap();
    let _first = bounded_rt
        .send_message(
            &caller_sem,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("wait-gate"),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    // Second execution attempt while the semaphore is saturated fails closed with RateLimited.
    let overloaded_err = bounded_rt
        .send_message(
            &caller_sem,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("should-fail-closed"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(overloaded_err, A2aError::RateLimited { .. }),
        "max_concurrent_executions=1 must fail closed with RateLimited, got {overloaded_err:?}"
    );
    assert_eq!(
        max_seen.load(Ordering::SeqCst),
        1,
        "max_concurrent_executions=1 must prevent concurrent executor execution"
    );
    // Once the first execution completes and releases its permit, new executions succeed.
    gate_notify.notify_waiters();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        bounded_rt
            .send_message(
                &caller_sem,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("quick-after-gate"),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .is_ok()
    );
}

struct NoopPushHandler;

#[async_trait]
impl PushEventHandler for NoopPushHandler {
    async fn handle_notification(&self, _event: StreamResponse) -> Result<(), A2aError> {
        Ok(())
    }
}

#[tokio::test]
async fn server_tls_and_body_timeouts_push_receiver_bounds_and_grpc_status_checks_work() {
    // 1. `A2aServer` TLS handshake timeout releases slowloris connection slot!
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_kp);
    let srv_kp = KeyPair::generate().unwrap();
    let srv_cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&srv_kp, &issuer)
        .unwrap();
    let tls_cfg = TlsServerConfig::new(srv_cert.pem(), SecretString::new(srv_kp.serialize_pem()))
        .with_client_ca(ca_cert.pem(), ClientAuthMode::None);

    let token = SecretString::new("avail-token");
    let caller = CallerIdentity::new("avail", None, ["tasks:*"], "Bearer").unwrap();
    let rt_tls = Arc::new(TaskRuntime::new(
        build_card(false, false),
        None,
        Arc::new(FlexibleExecutor::new()),
        RuntimeLimits::default(),
    ));
    let tls_server = A2aServer::new(
        rt_tls,
        Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller.clone())),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_concurrent_connections: 1,
            tls_handshake_timeout: Duration::from_millis(120),
            tls: Some(tls_cfg),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();

    // Open a raw TCP socket and never send ClientHello: server MUST close it after ~120ms.
    let mut stalled = TcpStream::connect(tls_server.local_addr()).await.unwrap();
    let mut probe = [0_u8; 16];
    let read_res = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut stalled, &mut probe),
    )
    .await
    .unwrap();
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "server must terminate stalled TLS handshake after tls_handshake_timeout"
    );
    tls_server.shutdown();

    // 2. `A2aServer` `body_read_timeout` aborts slowloris POST bodies cleanly.
    let rt_plain = Arc::new(TaskRuntime::new(
        build_card(false, false),
        None,
        Arc::new(FlexibleExecutor::new()),
        RuntimeLimits::default(),
    ));
    let plain_server = A2aServer::new(
        rt_plain,
        Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller)),
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            body_read_timeout: Duration::from_millis(150),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let mut slow_tcp = TcpStream::connect(plain_server.local_addr()).await.unwrap();
    slow_tcp
        .write_all(
            b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer avail-token\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"jsonrpc\":\"2.0\"",
        )
        .await
        .unwrap();
    let mut resp_buf = vec![0_u8; 1024];
    let n = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut slow_tcp, &mut resp_buf),
    )
    .await
    .unwrap()
    .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.contains("timed out"),
        "expected body read timeout error, got: {resp_str}"
    );
    plain_server.shutdown();

    // 3. `PushWebhookReceiver` enforces `max_concurrent_connections` and `body_read_timeout` (408)!
    let receiver = Arc::new(PushWebhookReceiver::new(
        PushReceiverConfig {
            max_concurrent_connections: 2,
            body_read_timeout: Duration::from_millis(150),
            require_task_allowlist: false,
            ..PushReceiverConfig::default()
        },
        Arc::new(NoopPushHandler),
    ));
    let bound_recv = receiver
        .bind_and_spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let mut slow_wh = TcpStream::connect(bound_recv.local_addr()).await.unwrap();
    slow_wh
        .write_all(
            b"POST /hook HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{",
        )
        .await
        .unwrap();
    let mut wh_buf = vec![0_u8; 512];
    let wh_n = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut slow_wh, &mut wh_buf),
    )
    .await
    .unwrap()
    .unwrap();
    let wh_resp = String::from_utf8_lossy(&wh_buf[..wh_n]);
    assert!(
        wh_resp.contains("408"),
        "PushWebhookReceiver must return 408 Request Timeout on stalled body, got: {wh_resp}"
    );
    bound_recv.shutdown();

    // 4. `client/grpc.rs`: rejects non-200 HTTP proxy responses (e.g. 502), rejects missing
    //    `grpc-status` trailer on BOTH unary and streaming, and enforces unary body-read timeout!
    let mock_grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_grpc_addr = mock_grpc_listener.local_addr().unwrap();
    let mock_grpc_task = tokio::spawn(async move {
        while let Ok((stream, _)) = mock_grpc_listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let resp = match req.uri().path() {
                        "/lf.a2a.v1.A2AService/ListTasks" => {
                            // HTTP 502 Bad Gateway from a broken proxy (no grpc-status).
                            Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(Full::new(Bytes::from_static(b"bad gateway")))
                                .unwrap()
                        }
                        "/lf.a2a.v1.A2AService/GetTask" => {
                            // HTTP 200 OK with valid framed empty body, but MISSING `grpc-status` trailer!
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/grpc")
                                .body(Full::new(encode_grpc_frame(&[]).unwrap()))
                                .unwrap()
                        }
                        "/lf.a2a.v1.A2AService/SubscribeToTask" => {
                            // HTTP 200 OK empty stream MISSING `grpc-status` trailer!
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/grpc")
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        }
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let mut h2_builder = AutoConnBuilder::new(TokioExecutor::new());
                h2_builder.http2();
                drop(h2_builder.serve_connection(io, svc).await);
            });
        }
    });

    let grpc_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        request_timeout: Duration::from_secs(2),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let grpc_iface = SelectedInterface {
        url: format!("http://{mock_grpc_addr}"),
        binding: ProtocolBinding::Grpc,
        tenant: None,
        protocol_version: ProtocolVersion::V1_0,
    };

    // (a) HTTP 502 on unary gRPC -> error!
    let err_502 = grpc_client
        .list_tasks(&grpc_iface, ListTasksRequest::default())
        .await
        .unwrap_err();
    assert!(
        err_502.public_message().contains("502"),
        "expected non-200 HTTP 502 error, got {err_502:?}"
    );

    // (b) HTTP 200 without `grpc-status` on unary gRPC -> error!
    let err_missing_unary = grpc_client
        .get_task(
            &grpc_iface,
            GetTaskRequest {
                tenant: None,
                id: TaskId::new("t1").unwrap(),
                history_length: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_missing_unary.public_message().contains("grpc-status"),
        "expected missing grpc-status error on unary, got {err_missing_unary:?}"
    );

    // (c) HTTP 200 without `grpc-status` on streaming gRPC -> error (NOT silent Ok(None))!
    let mut bad_stream = grpc_client
        .subscribe_to_task(
            &grpc_iface,
            SubscribeToTaskRequest {
                tenant: None,
                id: TaskId::new("t1").unwrap(),
            },
        )
        .await
        .unwrap();
    let err_missing_stream = bad_stream.next_event().await.unwrap_err();
    assert!(
        err_missing_stream.public_message().contains("grpc-status"),
        "expected missing grpc-status error on stream, got {err_missing_stream:?}"
    );

    mock_grpc_task.abort();
}

#[tokio::test]
async fn continuation_429_permit_saturation_leaves_state_and_idempotency_clean_for_retry() {
    let executor = Arc::new(FlexibleExecutor::new());
    let gate = Arc::clone(&executor.gate);
    let active_count = Arc::clone(&executor.active_count);
    let runtime = Arc::new(
        TaskRuntime::new(
            build_card(true, false),
            None,
            executor,
            RuntimeLimits {
                max_concurrent_executions: 1,
                ..RuntimeLimits::default()
            },
        )
        .with_net_policy(NetPolicy::insecure_loopback_for_tests()),
    );

    let caller = CallerIdentity::new("retry-owner", None, ["tasks:*"], "Bearer").unwrap();

    // 1. Create two tasks that pause in `InputRequired`: one for unary retry, one for streaming.
    let initial_msg_1 = Message::user_text("need-input");
    let SendMessageResponse::Task(task_unary) = runtime
        .send_message(
            &caller,
            SendMessageRequest {
                tenant: None,
                message: initial_msg_1.clone(),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(task_unary.status.state, TaskState::InputRequired);
    let initial_history_len = task_unary.history.as_ref().map_or(0, Vec::len);

    let SendMessageResponse::Task(task_stream) = runtime
        .send_message(
            &caller,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("need-input"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(task_stream.status.state, TaskState::InputRequired);

    // 2. Occupy the sole execution permit with a gated task.
    let SendMessageResponse::Task(blocker) = runtime
        .send_message(
            &caller,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("wait-gate"),
                configuration: Some(SendMessageConfiguration {
                    accepted_output_modes: Vec::new(),
                    task_push_notification_config: None,
                    history_length: None,
                    return_immediately: true,
                }),
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    while active_count.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Already-committed idempotent replay MUST still succeed while permit is saturated!
    let replay = runtime
        .send_message(
            &caller,
            SendMessageRequest {
                tenant: None,
                message: initial_msg_1,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(replayed_task) = replay else {
        panic!("expected Task replay");
    };
    assert_eq!(replayed_task.id, task_unary.id);

    // 3. Submit unary and streaming continuations with inline push configs while saturated ->
    //    both MUST fail with 429 RateLimited WITHOUT poisoning idempotency, history, or push cfg!
    let mut unary_cont = Message::user_text("continue-artifact-first");
    unary_cont.message_id = MessageId::new("cont-retry-unary").unwrap();
    unary_cont.task_id = Some(task_unary.id.clone());
    unary_cont.context_id = task_unary.context_id.clone();
    let unary_cont_req = SendMessageRequest {
        tenant: None,
        message: unary_cont,
        configuration: Some(SendMessageConfiguration {
            accepted_output_modes: Vec::new(),
            task_push_notification_config: Some(TaskPushNotificationConfig {
                tenant: None,
                id: None,
                task_id: None,
                url: "http://127.0.0.1:9999/retry-unary-hook".to_owned(),
                token: None,
                authentication: None,
            }),
            history_length: None,
            return_immediately: false,
        }),
        metadata: None,
    };
    assert!(matches!(
        runtime.send_message(&caller, unary_cont_req.clone()).await,
        Err(A2aError::RateLimited { .. })
    ));

    let mut stream_cont = Message::user_text("continue-artifact-first");
    stream_cont.message_id = MessageId::new("cont-retry-stream").unwrap();
    stream_cont.task_id = Some(task_stream.id.clone());
    stream_cont.context_id = task_stream.context_id.clone();
    let stream_cont_req = SendMessageRequest {
        tenant: None,
        message: stream_cont,
        configuration: Some(SendMessageConfiguration {
            accepted_output_modes: Vec::new(),
            task_push_notification_config: Some(TaskPushNotificationConfig {
                tenant: None,
                id: None,
                task_id: None,
                url: "http://127.0.0.1:9999/retry-stream-hook".to_owned(),
                token: None,
                authentication: None,
            }),
            history_length: None,
            return_immediately: false,
        }),
        metadata: None,
    };
    assert!(matches!(
        runtime.send_streaming_message(&caller, stream_cont_req.clone()),
        Err(A2aError::RateLimited { .. })
    ));

    // Verify neither task had history mutated or inline push configs persisted.
    let inspect_unary = runtime
        .get_task(
            &caller,
            &GetTaskRequest {
                tenant: None,
                id: task_unary.id.clone(),
                history_length: None,
            },
        )
        .unwrap();
    assert_eq!(inspect_unary.status.state, TaskState::InputRequired);
    assert_eq!(
        inspect_unary.history.as_ref().map_or(0, Vec::len),
        initial_history_len,
        "429 saturation must not append continuation user message to history"
    );
    let unary_pushes = runtime
        .list_push_notification_configs(
            &caller,
            &ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: task_unary.id.clone(),
                page_size: None,
                page_token: None,
            },
        )
        .unwrap();
    assert!(
        unary_pushes.configs.is_empty(),
        "429 saturation must not persist inline push config"
    );

    // 4. Release the blocking task and wait until the sole permit is free.
    gate.notify_waiters();
    for _ in 0..100 {
        let state = runtime
            .get_task(
                &caller,
                &GetTaskRequest {
                    tenant: None,
                    id: blocker.id.clone(),
                    history_length: None,
                },
            )
            .unwrap()
            .status
            .state;
        if state == TaskState::Completed && active_count.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 5. Retry the EXACT SAME unary continuation with the EXACT SAME `messageId`: MUST execute
    //    and complete (NOT replay stale `InputRequired`), and register the inline push config!
    let SendMessageResponse::Task(retried_unary) =
        runtime.send_message(&caller, unary_cont_req).await.unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(
        retried_unary.status.state,
        TaskState::Completed,
        "retried unary continuation with same messageId must invoke executor, not replay stale InputRequired"
    );
    let unary_pushes_after = runtime
        .list_push_notification_configs(
            &caller,
            &ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: task_unary.id,
                page_size: None,
                page_token: None,
            },
        )
        .unwrap();
    assert_eq!(unary_pushes_after.configs.len(), 1);

    // 6. Retry the EXACT SAME streaming continuation with the EXACT SAME `messageId`: MUST stream
    //    to `Completed` and register the inline push config!
    let mut retried_stream = runtime
        .send_streaming_message(&caller, stream_cont_req)
        .unwrap();
    let mut saw_completed = false;
    while let Some(ev) = retried_stream.next_event().await.unwrap() {
        if let StreamResponse::StatusUpdate(st) = ev {
            if st.status.state == TaskState::Completed {
                saw_completed = true;
            }
        }
    }
    assert!(
        saw_completed,
        "retried streaming continuation with same messageId must execute to Completed"
    );
    let stream_pushes_after = runtime
        .list_push_notification_configs(
            &caller,
            &ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: task_stream.id,
                page_size: None,
                page_token: None,
            },
        )
        .unwrap();
    assert_eq!(stream_pushes_after.configs.len(), 1);
}

struct TruncatedFrameWithTrailersBody {
    step: u8,
}

impl HttpBody for TruncatedFrameWithTrailersBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.step {
            0 => {
                self.step = 1;
                // 5-byte gRPC frame header declares 10 payload bytes, followed by only 3 bytes.
                let partial = Bytes::from_static(&[0, 0, 0, 0, 10, 0x0A, 0x0B, 0x0C]);
                Poll::Ready(Some(Ok(Frame::data(partial))))
            }
            1 => {
                self.step = 2;
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            _ => Poll::Ready(None),
        }
    }
}

#[tokio::test]
async fn grpc_stream_rejects_truncated_frame_followed_by_ok_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async {
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/grpc")
                        .body(TruncatedFrameWithTrailersBody { step: 0 })
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let mut h2_builder = AutoConnBuilder::new(TokioExecutor::new());
                h2_builder.http2();
                drop(h2_builder.serve_connection(io, svc).await);
            });
        }
    });

    let grpc_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        request_timeout: Duration::from_secs(2),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let grpc_iface = SelectedInterface {
        url: format!("http://{addr}"),
        binding: ProtocolBinding::Grpc,
        tenant: None,
        protocol_version: ProtocolVersion::V1_0,
    };

    let mut stream = grpc_client
        .subscribe_to_task(
            &grpc_iface,
            SubscribeToTaskRequest {
                tenant: None,
                id: TaskId::new("truncated-task").unwrap(),
            },
        )
        .await
        .unwrap();
    let err = stream.next_event().await.unwrap_err();
    assert!(
        matches!(err, A2aError::Codec { .. }) && err.public_message().contains("truncated"),
        "truncated gRPC frame before grpc-status: 0 trailers must fail with Codec error, got {err:?}"
    );

    server_task.abort();
}

#[tokio::test]
async fn push_webhook_receiver_rejects_duplicate_auth_and_token_headers() {
    let receiver = Arc::new(PushWebhookReceiver::new(
        PushReceiverConfig {
            expected_token: Some(SecretString::new("wh-tok-secret")),
            expected_auth: Some(AuthenticationInfo {
                scheme: "Bearer".to_owned(),
                credentials: Some(SecretString::new("wh-auth-secret")),
            }),
            require_task_allowlist: false,
            ..PushReceiverConfig::default()
        },
        Arc::new(NoopPushHandler),
    ));
    let bound = receiver
        .bind_and_spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let url = format!("http://{}/hook", bound.local_addr());

    let http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();

    let payload = serde_json::to_vec(&StreamResponse::StatusUpdate(
        oms_a2a::model::TaskStatusUpdateEvent {
            task_id: TaskId::new("wh-dup-task").unwrap(),
            context_id: oms_a2a::model::ContextId::new("wh-ctx").unwrap(),
            status: oms_a2a::model::TaskStatus::now(TaskState::Working, None),
            metadata: None,
        },
    ))
    .unwrap();

    // 1. Single valid `X-A2A-Notification-Token` + single valid `Authorization` -> 200 OK.
    let mut good_hdrs = HeaderMap::new();
    good_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    good_hdrs.insert(
        HEADER_A2A_NOTIFICATION_TOKEN,
        HeaderValue::from_static("wh-tok-secret"),
    );
    good_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer wh-auth-secret"),
    );
    let ok_resp = http
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &url,
            purpose: UrlPurpose::PushWebhook,
            headers: good_hdrs.clone(),
            body: Bytes::from(payload.clone()),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(ok_resp.status, StatusCode::OK);

    // 2. Duplicate `X-A2A-Notification-Token` (even when first matches) -> 401 Unauthorized.
    let mut dup_tok_hdrs = good_hdrs.clone();
    dup_tok_hdrs.append(
        HEADER_A2A_NOTIFICATION_TOKEN,
        HeaderValue::from_static("evil-second-token"),
    );
    let dup_tok_resp = http
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &url,
            purpose: UrlPurpose::PushWebhook,
            headers: dup_tok_hdrs,
            body: Bytes::from(payload.clone()),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(
        dup_tok_resp.status,
        StatusCode::UNAUTHORIZED,
        "duplicate X-A2A-Notification-Token must be rejected with 401"
    );

    // 3. Duplicate `Authorization` (even when first matches) -> 401 Unauthorized.
    let mut dup_auth_hdrs = good_hdrs;
    dup_auth_hdrs.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer evil-second-auth"),
    );
    let dup_auth_resp = http
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: &url,
            purpose: UrlPurpose::PushWebhook,
            headers: dup_auth_hdrs,
            body: Bytes::from(payload),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(
        dup_auth_resp.status,
        StatusCode::UNAUTHORIZED,
        "duplicate Authorization header must be rejected with 401"
    );

    bound.shutdown();
}
