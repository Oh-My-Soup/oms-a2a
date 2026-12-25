//! Integration tests for the stateful multi-tenant A2A task runtime, caller scoping (Section 13.1),
//! multi-turn (`INPUT_REQUIRED` / `AUTH_REQUIRED`), streaming, subscription snapshots,
//! cancellation propagation, pagination, idempotency, push notification CRUD, and capability gates.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_a2a::{
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AgentSkill, Artifact,
        ArtifactId, CancelTaskRequest, ContextId, DeleteTaskPushNotificationConfigRequest,
        ExtensionUri, GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest,
        GetTaskRequest, ListTaskPushNotificationConfigsRequest, ListTasksRequest, Message,
        MessageId, PROTOCOL_BINDING_JSONRPC, Part, PartContent, PushConfigId, Role,
        SendMessageConfiguration, SendMessageRequest, SendMessageResponse, StreamResponse,
        SubscribeToTaskRequest, TaskId, TaskPushNotificationConfig, TaskState, TenantId, Timestamp,
    },
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
};
use tokio::sync::watch;

fn runtime_card(streaming: bool, push: bool, extended: bool) -> AgentCard {
    AgentCard {
        name: "Runtime Test Agent".to_owned(),
        description: "Multi-tenant test agent".to_owned(),
        supported_interfaces: vec![AgentInterface {
            url: "https://agent.example.com/a2a".to_owned(),
            protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
            tenant: None,
            protocol_version: "1.0".to_owned(),
        }],
        provider: None,
        version: "1.0.1".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(streaming),
            push_notifications: Some(push),
            extensions: vec![AgentExtension {
                uri: ExtensionUri::new("https://oms.example.com/ext/required/v1").unwrap(),
                description: Some("Required test ext".to_owned()),
                required: true,
                params: None,
            }],
            extended_agent_card: Some(extended),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "worker".to_owned(),
            name: "Worker".to_owned(),
            description: "Executes scripted scenarios".to_owned(),
            tags: vec!["test".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    }
}

struct ScriptedExecutor {
    calls: AtomicUsize,
    cancel_hooks: AtomicUsize,
    gate_tx: watch::Sender<bool>,
}

impl ScriptedExecutor {
    fn new() -> Arc<Self> {
        let (gate_tx, _gate_rx) = watch::channel(false);
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            cancel_hooks: AtomicUsize::new(0),
            gate_tx,
        })
    }

    fn open_gate(&self) {
        let _prev = self.gate_tx.send_replace(true);
    }
}

#[async_trait]
impl A2aExecutor for ScriptedExecutor {
    async fn execute(
        &self,
        mut ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let command = match ctx.message.parts.first().map(|part| &part.content) {
            Some(PartContent::Text(text)) => text.as_str(),
            _ => "",
        };

        match command {
            "direct" => Ok(ExecutionOutcome::DirectMessage(Message::agent_text(
                "direct reply",
            ))),
            "quick" => {
                sink.update_status(TaskState::Working, None, None)?;
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("art-1").unwrap(),
                        name: Some("answer".to_owned()),
                        description: None,
                        parts: vec![Part::text("done")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    false,
                    true,
                    None,
                )?;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text("finished")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "stream-chunks" => {
                sink.update_status(TaskState::Working, None, None)?;
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("report").unwrap(),
                        name: Some("Report".to_owned()),
                        description: None,
                        parts: vec![Part::text("part-1 ")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    false,
                    false,
                    None,
                )?;
                sink.emit_artifact(
                    Artifact {
                        artifact_id: ArtifactId::new("report").unwrap(),
                        name: None,
                        description: None,
                        parts: vec![Part::text("part-2")],
                        metadata: None,
                        extensions: Vec::new(),
                    },
                    true,
                    true,
                    None,
                )?;
                sink.update_status(TaskState::Completed, None, None)?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "need-input" => {
                sink.update_status(
                    TaskState::InputRequired,
                    Some(Message::agent_text("provide destination")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "need-auth" => {
                sink.update_status(
                    TaskState::AuthRequired,
                    Some(Message::agent_text("approve OAuth consent")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "follow-up" => {
                assert!(ctx.is_continuation);
                assert_ne!(ctx.history.len(), 0);
                sink.update_status(TaskState::Working, None, None)?;
                sink.update_status(
                    TaskState::Completed,
                    Some(Message::agent_text("turn 2 complete")),
                    None,
                )?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            "wait-for-gate" => {
                sink.update_status(TaskState::Working, None, None)?;
                let mut gate_rx = self.gate_tx.subscribe();
                let wait_gate = async move {
                    if *gate_rx.borrow() {
                        return;
                    }
                    while gate_rx.changed().await.is_ok() {
                        if *gate_rx.borrow() {
                            return;
                        }
                    }
                };
                tokio::select! {
                    () = wait_gate => {
                        drop(sink.update_status(TaskState::Completed, None, None));
                    }
                    () = ctx.cancellation.cancelled() => {}
                }
                Ok(ExecutionOutcome::TaskUpdated)
            }
            _ => {
                sink.update_status(TaskState::Completed, None, None)?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
        }
    }

    async fn on_cancel(&self, _task_id: &TaskId, _caller: &CallerIdentity) -> Result<(), A2aError> {
        self.cancel_hooks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn multi_tenant_isolation_hides_task_existence_across_all_operations() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, true, true),
        None,
        executor,
        RuntimeLimits::default(),
    );

    let tenant_a = TenantId::new("tenant-a").unwrap();
    let tenant_b = TenantId::new("tenant-b").unwrap();

    let alice_a =
        CallerIdentity::new("alice", Some(tenant_a.clone()), ["tasks:all"], "Bearer").unwrap();
    let alice_b =
        CallerIdentity::new("alice", Some(tenant_b.clone()), ["tasks:all"], "Bearer").unwrap();
    let bob_a =
        CallerIdentity::new("bob", Some(tenant_a.clone()), ["tasks:all"], "Bearer").unwrap();

    let resp = runtime
        .send_message(
            &alice_a,
            SendMessageRequest {
                tenant: Some(tenant_a.clone()),
                message: Message::user_text("need-input"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(task) = resp else {
        panic!("expected Task response");
    };

    // Alice can attach a push config to her task.
    let cfg = runtime
        .create_push_notification_config(
            &alice_a,
            TaskPushNotificationConfig {
                tenant: Some(tenant_a.clone()),
                id: Some(PushConfigId::new("cfg-1").unwrap()),
                task_id: Some(task.id.clone()),
                url: "https://alice.example.com/hook".to_owned(),
                token: None,
                authentication: None,
            },
        )
        .unwrap();
    let cfg_id = cfg.id.unwrap();

    // Both cross-tenant caller (alice_b) and cross-principal caller (bob_a) MUST get identical
    // TaskNotFoundError without leaking existence on EVERY task-scoped operation!
    for intruder in [&alice_b, &bob_a] {
        let intruder_tenant = intruder.tenant().cloned();

        let get_err = runtime
            .get_task(
                intruder,
                &GetTaskRequest {
                    tenant: intruder_tenant.clone(),
                    id: task.id.clone(),
                    history_length: None,
                },
            )
            .unwrap_err();
        assert!(matches!(get_err, A2aError::TaskNotFound { .. }));

        let cancel_err = runtime
            .cancel_task(
                intruder,
                CancelTaskRequest {
                    tenant: intruder_tenant.clone(),
                    id: task.id.clone(),
                    metadata: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(cancel_err, A2aError::TaskNotFound { .. }));

        let sub_err = runtime
            .subscribe_to_task(
                intruder,
                &SubscribeToTaskRequest {
                    tenant: intruder_tenant.clone(),
                    id: task.id.clone(),
                },
            )
            .err()
            .unwrap();
        assert!(matches!(sub_err, A2aError::TaskNotFound { .. }));

        let mut follow = Message::user_text("follow-up");
        follow.task_id = Some(task.id.clone());
        let cont_err = runtime
            .send_message(
                intruder,
                SendMessageRequest {
                    tenant: intruder_tenant.clone(),
                    message: follow,
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(cont_err, A2aError::TaskNotFound { .. }));

        let push_create_err = runtime
            .create_push_notification_config(
                intruder,
                TaskPushNotificationConfig {
                    tenant: intruder_tenant.clone(),
                    id: None,
                    task_id: Some(task.id.clone()),
                    url: "https://evil.example.com/hook".to_owned(),
                    token: None,
                    authentication: None,
                },
            )
            .unwrap_err();
        assert!(matches!(push_create_err, A2aError::TaskNotFound { .. }));

        let push_get_err = runtime
            .get_push_notification_config(
                intruder,
                &GetTaskPushNotificationConfigRequest {
                    tenant: intruder_tenant.clone(),
                    task_id: task.id.clone(),
                    id: cfg_id.clone(),
                },
            )
            .unwrap_err();
        assert!(matches!(push_get_err, A2aError::TaskNotFound { .. }));

        let push_list_err = runtime
            .list_push_notification_configs(
                intruder,
                &ListTaskPushNotificationConfigsRequest {
                    tenant: intruder_tenant.clone(),
                    task_id: task.id.clone(),
                    page_size: None,
                    page_token: None,
                },
            )
            .unwrap_err();
        assert!(matches!(push_list_err, A2aError::TaskNotFound { .. }));

        let push_del_err = runtime
            .delete_push_notification_config(
                intruder,
                &DeleteTaskPushNotificationConfigRequest {
                    tenant: intruder_tenant.clone(),
                    task_id: task.id.clone(),
                    id: cfg_id.clone(),
                },
            )
            .unwrap_err();
        assert!(matches!(push_del_err, A2aError::TaskNotFound { .. }));

        // ListTasks MUST return 0 tasks and totalSize == 0 (never leaking existence).
        let listed = runtime
            .list_tasks(
                intruder,
                &ListTasksRequest {
                    tenant: intruder_tenant,
                    ..ListTasksRequest::default()
                },
            )
            .unwrap();
        assert_eq!(listed.total_size, 0);
        assert_eq!(listed.tasks.len(), 0);
    }
}

#[tokio::test]
async fn send_message_supports_blocking_return_immediately_direct_message_and_idempotency() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, true, false),
        None,
        Arc::clone(&executor) as Arc<dyn A2aExecutor>,
        RuntimeLimits::default(),
    );
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();
    let bob = CallerIdentity::new("bob", None, ["tasks:all"], "Bearer").unwrap();

    // 1. Blocking default waits until COMPLETED.
    let mut msg = Message::user_text("quick");
    msg.message_id = MessageId::new("idem-1").unwrap();
    let first = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: msg.clone(),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(first_task) = first else {
        panic!("expected Task");
    };
    assert_eq!(first_task.status.state, TaskState::Completed);
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 2. Duplicate messageId from same caller replays prior response without re-running executor.
    let replay = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: msg.clone(),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(replay_task) = replay else {
        panic!("expected replayed Task");
    };
    assert_eq!(replay_task.id, first_task.id);
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 3. Another caller reusing the same messageId executes independently (no cross-caller leak).
    let bob_resp = runtime
        .send_message(
            &bob,
            SendMessageRequest {
                tenant: None,
                message: msg,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(bob_task) = bob_resp else {
        panic!("expected Task for bob");
    };
    assert_ne!(bob_task.id, first_task.id);
    assert_eq!(executor.calls.load(Ordering::SeqCst), 2);

    // 4. Direct message response returns Message without persisting a Task.
    let direct_resp = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("direct"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(direct_resp, SendMessageResponse::Message(_)));

    // 5. returnImmediately returns right away while gated executor is still running.
    let immediate = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("wait-for-gate"),
                configuration: Some(SendMessageConfiguration {
                    return_immediately: true,
                    ..SendMessageConfiguration::default()
                }),
                metadata: None,
            },
        )
        .await
        .unwrap();
    let SendMessageResponse::Task(imm_task) = immediate else {
        panic!("expected immediate Task");
    };
    assert!(!imm_task.status.state.is_terminal());

    executor.open_gate();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let polled = runtime
        .get_task(
            &alice,
            &GetTaskRequest {
                tenant: None,
                id: imm_task.id,
                history_length: None,
            },
        )
        .unwrap();
    assert_eq!(polled.status.state, TaskState::Completed);
}

#[tokio::test]
async fn multi_turn_input_required_and_auth_required_flows_enforce_context_and_terminal_rules() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, false, false),
        None,
        executor,
        RuntimeLimits::default(),
    );
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();

    // Turn 1 -> INPUT_REQUIRED.
    let SendMessageResponse::Task(task_turn1) = runtime
        .send_message(
            &alice,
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
    assert_eq!(task_turn1.status.state, TaskState::InputRequired);
    let orig_ctx = task_turn1.context_id.clone().unwrap();

    // Mismatched contextId must be rejected per Section 3.4.3.
    let mut bad_ctx_msg = Message::user_text("follow-up");
    bad_ctx_msg.task_id = Some(task_turn1.id.clone());
    bad_ctx_msg.context_id = Some(ContextId::new("wrong-ctx").unwrap());
    assert!(matches!(
        runtime
            .send_message(
                &alice,
                SendMessageRequest {
                    tenant: None,
                    message: bad_ctx_msg,
                    configuration: None,
                    metadata: None,
                },
            )
            .await,
        Err(A2aError::InvalidParams { .. })
    ));

    // Omitting contextId infers task's contextId automatically and finishes turn 2.
    let mut turn2_msg = Message::user_text("follow-up");
    turn2_msg.task_id = Some(task_turn1.id.clone());
    let SendMessageResponse::Task(task_turn2) = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: turn2_msg,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(task_turn2.context_id, Some(orig_ctx));
    assert_eq!(task_turn2.status.state, TaskState::Completed);

    // Sending another message to a terminal task must fail with UnsupportedOperationError.
    let mut after_done = Message::user_text("follow-up");
    after_done.task_id = Some(task_turn1.id);
    assert!(matches!(
        runtime
            .send_message(
                &alice,
                SendMessageRequest {
                    tenant: None,
                    message: after_done,
                    configuration: None,
                    metadata: None,
                },
            )
            .await,
        Err(A2aError::UnsupportedOperation { .. })
    ));

    // In-task authorization (`AUTH_REQUIRED`) interrupts blocking SendMessage and allows
    // follow-up continuation to completion.
    let SendMessageResponse::Task(auth_task) = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("need-auth"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(auth_task.status.state, TaskState::AuthRequired);

    let mut auth_follow = Message::user_text("follow-up");
    auth_follow.task_id = Some(auth_task.id);
    let SendMessageResponse::Task(resumed) = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: auth_follow,
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    assert_eq!(resumed.status.state, TaskState::Completed);
}

#[tokio::test]
async fn streaming_send_and_subscribe_deliver_initial_snapshot_chunks_and_reject_terminal_tasks() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, false, false),
        None,
        Arc::clone(&executor) as Arc<dyn A2aExecutor>,
        RuntimeLimits::default(),
    );
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();

    // 1. Streaming task emits Task first -> Working -> Artifact chunk 1 -> Artifact chunk 2 ->
    // Completed -> EOF.
    let mut stream = runtime
        .send_streaming_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("stream-chunks"),
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();

    let mut events = Vec::new();
    while let Some(ev) = stream.next_event().await.unwrap() {
        events.push(ev);
    }
    assert!(matches!(events.first(), Some(StreamResponse::Task(_))));
    let StreamResponse::Task(first_task) = &events[0] else {
        panic!("expected initial Task event");
    };
    let task_id = first_task.id.clone();
    assert!(events.iter().any(
        |ev| matches!(ev, StreamResponse::ArtifactUpdate(art) if art.append && art.last_chunk)
    ));
    assert!(matches!(
        events.last(),
        Some(StreamResponse::StatusUpdate(st)) if st.status.state == TaskState::Completed
    ));

    // Stored task has assembled multi-part artifact.
    let stored = runtime
        .get_task(
            &alice,
            &GetTaskRequest {
                tenant: None,
                id: task_id.clone(),
                history_length: None,
            },
        )
        .unwrap();
    let artifacts = stored.artifacts.unwrap();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].parts.len(), 2);
    assert_eq!(
        artifacts[0].parts[0].content,
        PartContent::Text("part-1 ".to_owned())
    );
    assert_eq!(
        artifacts[0].parts[1].content,
        PartContent::Text("part-2".to_owned())
    );

    // SubscribeToTask on a terminal task MUST return UnsupportedOperationError (Section 3.1.6).
    let term_sub = runtime.subscribe_to_task(
        &alice,
        &SubscribeToTaskRequest {
            tenant: None,
            id: task_id,
        },
    );
    assert!(matches!(
        term_sub,
        Err(A2aError::UnsupportedOperation { .. })
    ));

    // 2. Message-only stream emits exactly one Message and closes immediately.
    let mut msg_stream = runtime
        .send_streaming_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("direct"),
                configuration: None,
                metadata: None,
            },
        )
        .unwrap();
    assert!(matches!(
        msg_stream.next_event().await.unwrap(),
        Some(StreamResponse::Message(_))
    ));
    assert!(msg_stream.next_event().await.unwrap().is_none());

    // 3. SubscribeToTask on active task delivers initial snapshot + live completion to multiple
    // concurrent subscribers.
    let SendMessageResponse::Task(active) = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("wait-for-gate"),
                configuration: Some(SendMessageConfiguration {
                    return_immediately: true,
                    ..SendMessageConfiguration::default()
                }),
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut sub1 = runtime
        .subscribe_to_task(
            &alice,
            &SubscribeToTaskRequest {
                tenant: None,
                id: active.id.clone(),
            },
        )
        .unwrap();
    let mut sub2 = runtime
        .subscribe_to_task(
            &alice,
            &SubscribeToTaskRequest {
                tenant: None,
                id: active.id,
            },
        )
        .unwrap();

    // First event on both subscriptions is the initial Task snapshot.
    assert!(matches!(
        sub1.next_event().await.unwrap(),
        Some(StreamResponse::Task(_))
    ));
    assert!(matches!(
        sub2.next_event().await.unwrap(),
        Some(StreamResponse::Task(_))
    ));

    executor.open_gate();
    assert!(matches!(
        sub1.next_event().await.unwrap(),
        Some(StreamResponse::StatusUpdate(st)) if st.status.state == TaskState::Completed
    ));
    assert!(matches!(
        sub2.next_event().await.unwrap(),
        Some(StreamResponse::StatusUpdate(st)) if st.status.state == TaskState::Completed
    ));
    assert!(sub1.next_event().await.unwrap().is_none());
    assert!(sub2.next_event().await.unwrap().is_none());
}

#[tokio::test]
async fn cancel_task_propagates_cancellation_and_rejects_terminal_tasks() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, false, false),
        None,
        Arc::clone(&executor) as Arc<dyn A2aExecutor>,
        RuntimeLimits::default(),
    );
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();

    let SendMessageResponse::Task(running) = runtime
        .send_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("wait-for-gate"),
                configuration: Some(SendMessageConfiguration {
                    return_immediately: true,
                    ..SendMessageConfiguration::default()
                }),
                metadata: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Task");
    };
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut sub = runtime
        .subscribe_to_task(
            &alice,
            &SubscribeToTaskRequest {
                tenant: None,
                id: running.id.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        sub.next_event().await.unwrap(),
        Some(StreamResponse::Task(_))
    ));

    let canceled = runtime
        .cancel_task(
            &alice,
            CancelTaskRequest {
                tenant: None,
                id: running.id.clone(),
                metadata: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(canceled.status.state, TaskState::Canceled);
    assert_eq!(executor.cancel_hooks.load(Ordering::SeqCst), 1);

    // Subscriber receives CANCELED event and closes.
    assert!(matches!(
        sub.next_event().await.unwrap(),
        Some(StreamResponse::StatusUpdate(st)) if st.status.state == TaskState::Canceled
    ));
    assert!(sub.next_event().await.unwrap().is_none());

    // Canceling an already terminal task returns TaskNotCancelableError (-32002).
    let second_cancel = runtime
        .cancel_task(
            &alice,
            CancelTaskRequest {
                tenant: None,
                id: running.id,
                metadata: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(second_cancel, A2aError::TaskNotCancelable { .. }));
}

#[tokio::test]
async fn list_tasks_paginates_deterministically_with_filters_history_and_artifacts_flags() {
    let executor = ScriptedExecutor::new();
    let runtime = TaskRuntime::new(
        runtime_card(true, false, false),
        None,
        executor,
        RuntimeLimits::default(),
    );
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();
    let ctx_one = ContextId::new("ctx-one").unwrap();
    let ctx_two = ContextId::new("ctx-two").unwrap();

    let mut created_ids = Vec::new();
    for idx in 0..7 {
        let mut msg = if idx % 2 == 0 {
            Message::user_text("quick")
        } else {
            Message::user_text("need-input")
        };
        msg.context_id = Some(if idx < 4 {
            ctx_one.clone()
        } else {
            ctx_two.clone()
        });
        let SendMessageResponse::Task(task) = runtime
            .send_message(
                &alice,
                SendMessageRequest {
                    tenant: None,
                    message: msg,
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected Task");
        };
        created_ids.push(task.id);
    }

    // Cursor pagination pageSize = 3 -> 3 + 3 + 1 = 7 tasks without duplicates or skips.
    let mut collected = Vec::new();
    let mut token: Option<String> = None;
    let mut pages = 0;
    loop {
        let resp = runtime
            .list_tasks(
                &alice,
                &ListTasksRequest {
                    page_size: Some(3),
                    page_token: token.clone(),
                    history_length: Some(0),
                    include_artifacts: Some(false),
                    ..ListTasksRequest::default()
                },
            )
            .unwrap();
        assert_eq!(resp.total_size, 7);
        assert_eq!(resp.page_size, 3);
        for task in &resp.tasks {
            assert!(task.artifacts.is_none());
            assert!(task.history.is_none());
            collected.push(task.id.clone());
        }
        pages += 1;
        if resp.next_page_token.is_empty() {
            break;
        }
        token = Some(resp.next_page_token);
    }
    assert_eq!(pages, 3);
    assert_eq!(collected.len(), 7);
    // Most recently created/updated task appears first!
    assert_eq!(collected[0], created_ids[6]);

    // Filter by contextId, status, statusTimestampAfter, and includeArtifacts = true.
    let filtered = runtime
        .list_tasks(
            &alice,
            &ListTasksRequest {
                context_id: Some(ctx_one),
                status: Some(TaskState::Completed),
                status_timestamp_after: Some(
                    Timestamp::parse_iso8601_utc("2020-01-01T00:00:00Z").unwrap(),
                ),
                history_length: Some(1),
                include_artifacts: Some(true),
                ..ListTasksRequest::default()
            },
        )
        .unwrap();
    assert_eq!(filtered.total_size, 2);
    assert_eq!(filtered.next_page_token, "");
    for task in &filtered.tasks {
        assert_eq!(task.status.state, TaskState::Completed);
        assert!(task.artifacts.is_some());
        assert_eq!(task.history.as_ref().unwrap().len(), 1);
    }

    // Parameter validation bounds.
    assert!(matches!(
        runtime.list_tasks(
            &alice,
            &ListTasksRequest {
                page_size: Some(0),
                ..ListTasksRequest::default()
            },
        ),
        Err(A2aError::InvalidParams { .. })
    ));
    assert!(matches!(
        runtime.list_tasks(
            &alice,
            &ListTasksRequest {
                page_size: Some(101),
                ..ListTasksRequest::default()
            },
        ),
        Err(A2aError::InvalidParams { .. })
    ));
    assert!(matches!(
        runtime.list_tasks(
            &alice,
            &ListTasksRequest {
                history_length: Some(-1),
                ..ListTasksRequest::default()
            },
        ),
        Err(A2aError::InvalidParams { .. })
    ));
    assert!(matches!(
        runtime.list_tasks(
            &alice,
            &ListTasksRequest {
                page_token: Some("!!!not-base64!!!".to_owned()),
                ..ListTasksRequest::default()
            },
        ),
        Err(A2aError::InvalidParams { .. })
    ));
}

#[tokio::test]
async fn capability_gates_and_push_notification_crud_work_according_to_spec() {
    let executor = ScriptedExecutor::new();
    let alice = CallerIdentity::new("alice", None, ["tasks:all"], "Bearer").unwrap();

    // 1. Disabled streaming, push, and extended card fail closed with canonical errors.
    let restricted = TaskRuntime::new(
        runtime_card(false, false, false),
        None,
        Arc::clone(&executor) as Arc<dyn A2aExecutor>,
        RuntimeLimits::default(),
    );
    assert!(matches!(
        restricted.send_streaming_message(
            &alice,
            SendMessageRequest {
                tenant: None,
                message: Message::user_text("quick"),
                configuration: None,
                metadata: None,
            },
        ),
        Err(A2aError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        restricted.create_push_notification_config(
            &alice,
            TaskPushNotificationConfig {
                tenant: None,
                id: None,
                task_id: Some(TaskId::new("t-1").unwrap()),
                url: "https://hook.example.com".to_owned(),
                token: None,
                authentication: None,
            },
        ),
        Err(A2aError::PushNotificationNotSupported { .. })
    ));
    assert!(matches!(
        restricted.get_extended_agent_card(&alice, &GetExtendedAgentCardRequest::default()),
        Err(A2aError::UnsupportedOperation { .. })
    ));

    // Required extension check.
    assert!(matches!(
        restricted.validate_required_extensions(&[]),
        Err(A2aError::ExtensionSupportRequired { .. })
    ));
    assert!(
        restricted
            .validate_required_extensions(&[ExtensionUri::new(
                "https://oms.example.com/ext/required/v1"
            )
            .unwrap()])
            .is_ok()
    );

    // Unsupported input content type rejected with ContentTypeNotSupportedError.
    let bad_media_msg = Message {
        message_id: MessageId::generate(),
        context_id: None,
        task_id: None,
        role: Role::User,
        parts: vec![Part::raw(vec![1, 2]).with_media_type("video/mp4")],
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    };
    assert!(matches!(
        restricted
            .send_message(
                &alice,
                SendMessageRequest {
                    tenant: None,
                    message: bad_media_msg,
                    configuration: None,
                    metadata: None,
                },
            )
            .await,
        Err(A2aError::ContentTypeNotSupported { .. })
    ));

    // 2. Declared extended card without configured payload -> ExtendedAgentCardNotConfiguredError.
    let missing_ext = TaskRuntime::new(
        runtime_card(true, true, true),
        None,
        Arc::clone(&executor) as Arc<dyn A2aExecutor>,
        RuntimeLimits::default(),
    );
    assert!(matches!(
        missing_ext.get_extended_agent_card(&alice, &GetExtendedAgentCardRequest::default()),
        Err(A2aError::ExtendedAgentCardNotConfigured { .. })
    ));

    // 3. Configured extended card + push CRUD (create, get, list pagination, idempotent delete).
    let mut ext_card = runtime_card(true, true, true);
    ext_card.name = "Extended OMS Agent".to_owned();
    let full = TaskRuntime::new(
        runtime_card(true, true, true),
        Some(ext_card.clone()),
        executor,
        RuntimeLimits::default(),
    );
    assert_eq!(
        full.get_extended_agent_card(&alice, &GetExtendedAgentCardRequest::default())
            .unwrap(),
        ext_card
    );

    let SendMessageResponse::Task(task) = full
        .send_message(
            &alice,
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

    for idx in 1..=3 {
        full.create_push_notification_config(
            &alice,
            TaskPushNotificationConfig {
                tenant: None,
                id: Some(PushConfigId::new(format!("cfg-{idx}")).unwrap()),
                task_id: Some(task.id.clone()),
                url: format!("https://hooks.example.com/{idx}"),
                token: None,
                authentication: None,
            },
        )
        .unwrap();
    }

    let fetched = full
        .get_push_notification_config(
            &alice,
            &GetTaskPushNotificationConfigRequest {
                tenant: None,
                task_id: task.id.clone(),
                id: PushConfigId::new("cfg-2").unwrap(),
            },
        )
        .unwrap();
    assert_eq!(fetched.url, "https://hooks.example.com/2");

    let page1 = full
        .list_push_notification_configs(
            &alice,
            &ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: task.id.clone(),
                page_size: Some(2),
                page_token: None,
            },
        )
        .unwrap();
    assert_eq!(page1.configs.len(), 2);
    assert_ne!(page1.next_page_token, "");

    let page2 = full
        .list_push_notification_configs(
            &alice,
            &ListTaskPushNotificationConfigsRequest {
                tenant: None,
                task_id: task.id.clone(),
                page_size: Some(2),
                page_token: Some(page1.next_page_token),
            },
        )
        .unwrap();
    assert_eq!(page2.configs.len(), 1);
    assert_eq!(page2.next_page_token, "");

    // Idempotent delete succeeds twice.
    let del_req = DeleteTaskPushNotificationConfigRequest {
        tenant: None,
        task_id: task.id.clone(),
        id: PushConfigId::new("cfg-2").unwrap(),
    };
    full.delete_push_notification_config(&alice, &del_req)
        .unwrap();
    full.delete_push_notification_config(&alice, &del_req)
        .unwrap();
    assert!(matches!(
        full.get_push_notification_config(
            &alice,
            &GetTaskPushNotificationConfigRequest {
                tenant: None,
                task_id: task.id,
                id: PushConfigId::new("cfg-2").unwrap(),
            },
        ),
        Err(A2aError::TaskNotFound { .. })
    ));
}

#[cfg(feature = "mesh-bridge")]
#[test]
fn mesh_node_identity_scopes_a2a_caller_identity() {
    use std::str::FromStr as _;

    use oms_a2a::mesh_bridge::caller_identity_from_mesh_node;
    use oms_mesh::identity::NodeId;

    let node_id = NodeId::from_str(&"a".repeat(64)).unwrap();
    let tenant = TenantId::new("mesh-cluster-1").unwrap();
    let caller =
        caller_identity_from_mesh_node(&node_id, Some(tenant.clone()), ["mesh:peer"]).unwrap();
    assert_eq!(caller.auth_scheme(), "oms-mesh");
    assert_eq!(caller.tenant(), Some(&tenant));
    assert!(caller.principal().starts_with("node:"));
    assert!(caller.has_scope("mesh:peer"));
}
