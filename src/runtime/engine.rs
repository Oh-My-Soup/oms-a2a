//! Stateful multi-tenant A2A v1.0.1 task runtime orchestrating capability checks, caller
//! authorization scoping, blocking vs `returnImmediately` execution, live event streaming,
//! subscription snapshots, cancellation propagation, and push notification management.

use std::sync::Arc;

use tokio::sync::oneshot;

use crate::{
    error::A2aError,
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest, ExtensionUri,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, Message, Role, SendMessageRequest,
        SendMessageResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig,
    },
    runtime::{
        auth::CallerIdentity,
        executor::{
            A2aExecutor, CancellationHandle, ExecutionContext, ExecutionOutcome,
            InitialStreamResolution, TaskEventSink, TaskStream,
        },
        store::{PrepareTurnParams, RuntimeLimits, TaskStore, TurnPreparation},
    },
};

/// Stateful multi-tenant A2A v1.0.1 runtime backing JSON-RPC, HTTP+JSON, and gRPC bindings.
pub struct TaskRuntime {
    agent_card: AgentCard,
    extended_agent_card: Option<AgentCard>,
    executor: Arc<dyn A2aExecutor>,
    store: Arc<TaskStore>,
}

impl TaskRuntime {
    /// Construct a new [`TaskRuntime`] with the given public [`AgentCard`], optional authenticated
    /// extended card, [`A2aExecutor`], and bounded [`RuntimeLimits`].
    pub fn new(
        agent_card: AgentCard,
        extended_agent_card: Option<AgentCard>,
        executor: Arc<dyn A2aExecutor>,
        limits: RuntimeLimits,
    ) -> Self {
        Self {
            agent_card,
            extended_agent_card,
            executor,
            store: Arc::new(TaskStore::new(limits)),
        }
    }

    /// Borrow the public [`AgentCard`] advertised by this runtime.
    pub const fn agent_card(&self) -> &AgentCard {
        &self.agent_card
    }

    /// Borrow the underlying [`TaskStore`].
    pub fn store(&self) -> &TaskStore {
        &self.store
    }

    /// Attach a [`crate::runtime::PushNotificationSink`] so task status updates, artifact updates,
    /// and cancellations automatically trigger push notification webhook delivery.
    pub fn with_push_sink(self, sink: Arc<dyn crate::runtime::PushNotificationSink>) -> Self {
        self.store.set_push_sink(Some(sink));
        self
    }

    /// Validate that `requested_extensions` includes every extension marked `required: true` in
    /// the public [`AgentCard`] (Section 3.3.4 & Section 4.6.3).
    pub fn validate_required_extensions(
        &self,
        requested_extensions: &[ExtensionUri],
    ) -> Result<(), A2aError> {
        let missing: Vec<String> = self
            .agent_card
            .capabilities
            .extensions
            .iter()
            .filter(|ext| ext.required)
            .filter(|ext| !requested_extensions.contains(&ext.uri))
            .map(|ext| ext.uri.as_str().to_owned())
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(A2aError::extension_support_required(missing))
        }
    }

    /// Handle `SendMessage` (Section 3.1.1 & Section 3.2.2).
    ///
    /// - When `configuration.return_immediately` is `true`, creates/updates the task, spawns the
    ///   executor in the background, and returns immediately with the task snapshot.
    /// - When `return_immediately` is `false` (default), waits until the task reaches a terminal
    ///   (`COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`) or interrupted (`INPUT_REQUIRED`,
    ///   `AUTH_REQUIRED`) state, or until the executor returns a direct `Message` or finishes.
    pub async fn send_message(
        &self,
        caller: &CallerIdentity,
        request: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2aError> {
        self.validate_incoming_message(&request.message)?;
        let cfg = request.configuration.as_ref();
        if cfg
            .and_then(|val| val.task_push_notification_config.as_ref())
            .is_some()
        {
            self.require_push_notifications_capability()?;
        }

        let history_length = cfg.and_then(|val| val.history_length);
        let return_immediately = cfg.is_some_and(|val| val.return_immediately);
        let initial_push = cfg.and_then(|val| val.task_push_notification_config.as_ref());

        let prepared = match self.store.prepare_turn(&PrepareTurnParams {
            caller,
            request_tenant: request.tenant.as_ref(),
            message: &request.message,
            initial_push_config: initial_push,
            metadata: request.metadata.as_ref(),
            history_length,
        })? {
            TurnPreparation::IdempotentReplay(resp) => return Ok(*resp),
            TurnPreparation::Prepared(turn) => *turn,
        };

        let task_id = prepared.task_id.clone();
        let turn_seq = prepared.turn_seq;
        let is_continuation = prepared.is_continuation;
        let message_id = request.message.message_id.clone();
        let mut progress_rx = prepared.progress_rx;
        let initial_snapshot = prepared.initial_snapshot;

        let exec_ctx = ExecutionContext {
            caller: caller.clone(),
            task_id: task_id.clone(),
            context_id: prepared.context_id,
            message: request.message,
            history: prepared.history_for_executor,
            configuration: request.configuration,
            metadata: request.metadata,
            cancellation: CancellationHandle::new(prepared.cancel_rx),
            is_continuation,
        };
        let sink = TaskEventSink::new(Arc::clone(&self.store), task_id.clone(), turn_seq);
        let executor = Arc::clone(&self.executor);
        let store_for_task = Arc::clone(&self.store);
        let caller_for_task = caller.clone();
        let task_id_for_task = task_id.clone();

        let (done_tx, mut done_rx) = oneshot::channel::<Result<ExecutionOutcome, A2aError>>();
        tokio::spawn(async move {
            let outcome = executor.execute(exec_ctx, sink).await;
            if let Ok(ExecutionOutcome::DirectMessage(ref direct)) = outcome {
                if !is_continuation {
                    drop(store_for_task.finalize_direct_message(
                        &caller_for_task,
                        &message_id,
                        &task_id_for_task,
                        direct,
                    ));
                }
            } else if outcome.is_err() && !is_continuation {
                store_for_task.rollback_provisional_task(
                    &caller_for_task,
                    &message_id,
                    &task_id_for_task,
                );
            }
            drop(done_tx.send(outcome));
        });

        if return_immediately {
            return Ok(SendMessageResponse::Task(initial_snapshot));
        }

        let timeout = self.store.limits().blocking_wait_timeout;
        let wait_fut = async {
            loop {
                let current = *progress_rx.borrow();
                if current.turn_seq >= turn_seq
                    && current.has_emitted_update
                    && (current.state.is_terminal() || current.state.is_interrupted())
                {
                    let task = self
                        .store
                        .snapshot_task_with_history(&task_id, history_length)?;
                    return Ok(SendMessageResponse::Task(task));
                }

                tokio::select! {
                    biased;
                    outcome = &mut done_rx => {
                        return match outcome {
                            Ok(Ok(ExecutionOutcome::DirectMessage(msg))) => {
                                if is_continuation {
                                    Err(A2aError::invalid_agent_response(
                                        "executor returned DirectMessage when continuing an existing task",
                                    ))
                                } else {
                                    Ok(SendMessageResponse::Message(msg))
                                }
                            }
                            Ok(Ok(ExecutionOutcome::TaskUpdated)) => {
                                let task = self
                                    .store
                                    .snapshot_task_with_history(&task_id, history_length)?;
                                Ok(SendMessageResponse::Task(task))
                            }
                            Ok(Err(err)) => Err(err),
                            Err(_) => Err(A2aError::Internal {
                                message: "executor task terminated unexpectedly".to_owned(),
                            }),
                        };
                    }
                    changed = progress_rx.changed() => {
                        if changed.is_err() {
                            let task = self
                                .store
                                .snapshot_task_with_history(&task_id, history_length)?;
                            return Ok(SendMessageResponse::Task(task));
                        }
                    }
                }
            }
        };

        tokio::time::timeout(timeout, wait_fut)
            .await
            .map_err(|_elapsed| A2aError::Internal {
                message: "blocking SendMessage timed out waiting for terminal or interrupted state"
                    .to_owned(),
            })?
    }

    /// Handle `SendStreamingMessage` (Section 3.1.2).
    pub fn send_streaming_message(
        &self,
        caller: &CallerIdentity,
        request: SendMessageRequest,
    ) -> Result<TaskStream, A2aError> {
        self.require_streaming_capability()?;
        self.validate_incoming_message(&request.message)?;

        let cfg = request.configuration.as_ref();
        if cfg
            .and_then(|val| val.task_push_notification_config.as_ref())
            .is_some()
        {
            self.require_push_notifications_capability()?;
        }

        let history_length = cfg.and_then(|val| val.history_length);
        let initial_push = cfg.and_then(|val| val.task_push_notification_config.as_ref());

        let prepared = match self.store.prepare_turn(&PrepareTurnParams {
            caller,
            request_tenant: request.tenant.as_ref(),
            message: &request.message,
            initial_push_config: initial_push,
            metadata: request.metadata.as_ref(),
            history_length,
        })? {
            TurnPreparation::IdempotentReplay(resp) => match *resp {
                SendMessageResponse::Message(msg) => return Ok(TaskStream::single_message(msg)),
                SendMessageResponse::Task(task) => {
                    if task.status.state.is_terminal() {
                        let (_tx, rx) = tokio::sync::broadcast::channel(1);
                        return Ok(TaskStream::from_subscription(task, rx));
                    }
                    let (snapshot, rx) =
                        self.store
                            .subscribe_to_task(caller, request.tenant.as_ref(), &task.id)?;
                    return Ok(TaskStream::from_subscription(snapshot, rx));
                }
            },
            TurnPreparation::Prepared(turn) => *turn,
        };

        let task_id = prepared.task_id.clone();
        let turn_seq = prepared.turn_seq;
        let is_continuation = prepared.is_continuation;
        let message_id = request.message.message_id.clone();
        let initial_snapshot = prepared.initial_snapshot;
        let events_rx = prepared.events_rx;

        let exec_ctx = ExecutionContext {
            caller: caller.clone(),
            task_id: task_id.clone(),
            context_id: prepared.context_id,
            message: request.message,
            history: prepared.history_for_executor,
            configuration: request.configuration,
            metadata: request.metadata,
            cancellation: CancellationHandle::new(prepared.cancel_rx),
            is_continuation,
        };
        let sink = TaskEventSink::new(Arc::clone(&self.store), task_id.clone(), turn_seq);
        let executor = Arc::clone(&self.executor);
        let store_for_task = Arc::clone(&self.store);
        let caller_for_task = caller.clone();
        let task_id_for_task = task_id.clone();

        if is_continuation {
            tokio::spawn(async move {
                drop(executor.execute(exec_ctx, sink).await);
            });
            return Ok(TaskStream::from_subscription(initial_snapshot, events_rx));
        }

        let (resolution_tx, resolution_rx) = oneshot::channel();
        tokio::spawn(async move {
            let outcome = executor.execute(exec_ctx, sink).await;
            match outcome {
                Ok(ExecutionOutcome::DirectMessage(msg)) => {
                    let removed = store_for_task
                        .finalize_direct_message(
                            &caller_for_task,
                            &message_id,
                            &task_id_for_task,
                            &msg,
                        )
                        .unwrap_or(false);
                    if removed {
                        drop(
                            resolution_tx
                                .send(InitialStreamResolution::DirectMessage(Box::new(msg))),
                        );
                    } else if let Ok(latest) =
                        store_for_task.snapshot_task_with_history(&task_id_for_task, history_length)
                    {
                        drop(
                            resolution_tx
                                .send(InitialStreamResolution::TaskFinished(Box::new(latest))),
                        );
                    }
                }
                Ok(ExecutionOutcome::TaskUpdated) => {
                    if let Ok(latest) =
                        store_for_task.snapshot_task_with_history(&task_id_for_task, history_length)
                    {
                        drop(
                            resolution_tx
                                .send(InitialStreamResolution::TaskFinished(Box::new(latest))),
                        );
                    }
                }
                Err(err) => {
                    store_for_task.rollback_provisional_task(
                        &caller_for_task,
                        &message_id,
                        &task_id_for_task,
                    );
                    drop(resolution_tx.send(InitialStreamResolution::Failed(err)));
                }
            }
        });

        Ok(TaskStream::from_new_streaming_turn(
            initial_snapshot,
            resolution_rx,
            events_rx,
        ))
    }

    /// Handle `GetTask` (Section 3.1.3).
    pub fn get_task(
        &self,
        caller: &CallerIdentity,
        request: &GetTaskRequest,
    ) -> Result<Task, A2aError> {
        self.store.get_task(caller, request)
    }

    /// Handle `ListTasks` (Section 3.1.4).
    pub fn list_tasks(
        &self,
        caller: &CallerIdentity,
        request: &ListTasksRequest,
    ) -> Result<ListTasksResponse, A2aError> {
        self.store.list_tasks(caller, request)
    }

    /// Handle `CancelTask` (Section 3.1.5), propagating cancellation to the active executor.
    pub async fn cancel_task(
        &self,
        caller: &CallerIdentity,
        request: CancelTaskRequest,
    ) -> Result<Task, A2aError> {
        let canceled_task = self.store.cancel_task(
            caller,
            request.tenant.as_ref(),
            &request.id,
            request.metadata,
        )?;
        self.executor.on_cancel(&request.id, caller).await?;
        Ok(canceled_task)
    }

    /// Handle `SubscribeToTask` (Section 3.1.6), delivering an initial `Task` snapshot first and
    /// rejecting terminal tasks with [`A2aError::UnsupportedOperation`].
    pub fn subscribe_to_task(
        &self,
        caller: &CallerIdentity,
        request: &SubscribeToTaskRequest,
    ) -> Result<TaskStream, A2aError> {
        self.require_streaming_capability()?;
        let (snapshot, receiver) =
            self.store
                .subscribe_to_task(caller, request.tenant.as_ref(), &request.id)?;
        Ok(TaskStream::from_subscription(snapshot, receiver))
    }

    /// Handle `CreateTaskPushNotificationConfig` (Section 3.1.7).
    pub fn create_push_notification_config(
        &self,
        caller: &CallerIdentity,
        config: TaskPushNotificationConfig,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        self.require_push_notifications_capability()?;
        self.store.create_push_config(caller, config)
    }

    /// Handle `GetTaskPushNotificationConfig` (Section 3.1.8).
    pub fn get_push_notification_config(
        &self,
        caller: &CallerIdentity,
        request: &GetTaskPushNotificationConfigRequest,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        self.require_push_notifications_capability()?;
        self.store.get_push_config(caller, request)
    }

    /// Handle `ListTaskPushNotificationConfigs` (Section 3.1.9).
    pub fn list_push_notification_configs(
        &self,
        caller: &CallerIdentity,
        request: &ListTaskPushNotificationConfigsRequest,
    ) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
        self.require_push_notifications_capability()?;
        self.store.list_push_configs(caller, request)
    }

    /// Handle `DeleteTaskPushNotificationConfig` (Section 3.1.10).
    pub fn delete_push_notification_config(
        &self,
        caller: &CallerIdentity,
        request: &DeleteTaskPushNotificationConfigRequest,
    ) -> Result<(), A2aError> {
        self.require_push_notifications_capability()?;
        self.store.delete_push_config(caller, request)
    }

    /// Handle `GetExtendedAgentCard` (Section 3.1.11 & Section 13.3).
    pub fn get_extended_agent_card(
        &self,
        caller: &CallerIdentity,
        request: &GetExtendedAgentCardRequest,
    ) -> Result<AgentCard, A2aError> {
        caller.check_request_tenant(request.tenant.as_ref(), None)?;
        if self.agent_card.capabilities.extended_agent_card != Some(true) {
            return Err(A2aError::unsupported_operation(
                "extended agent card capability is not supported by this agent",
            ));
        }
        self.extended_agent_card
            .clone()
            .ok_or_else(A2aError::extended_agent_card_not_configured)
    }

    fn require_streaming_capability(&self) -> Result<(), A2aError> {
        if self.agent_card.capabilities.streaming == Some(true) {
            Ok(())
        } else {
            Err(A2aError::unsupported_operation(
                "streaming is not supported by this agent",
            ))
        }
    }

    fn require_push_notifications_capability(&self) -> Result<(), A2aError> {
        if self.agent_card.capabilities.push_notifications == Some(true) {
            Ok(())
        } else {
            Err(A2aError::push_notification_not_supported())
        }
    }

    fn validate_incoming_message(&self, message: &Message) -> Result<(), A2aError> {
        if message.role == Role::Unspecified {
            return Err(A2aError::invalid_field(
                "message.role",
                "message role must be ROLE_USER or ROLE_AGENT",
            ));
        }
        if message.parts.is_empty() {
            return Err(A2aError::invalid_field(
                "message.parts",
                "At least one part is required",
            ));
        }
        if !self.agent_card.default_input_modes.is_empty() {
            for part in &message.parts {
                if let Some(media_type) = &part.media_type {
                    if !media_type_accepted(media_type, &self.agent_card.default_input_modes) {
                        return Err(A2aError::content_type_not_supported(media_type));
                    }
                }
            }
        }
        Ok(())
    }
}

fn media_type_accepted(requested: &str, supported: &[String]) -> bool {
    let normalized = requested.split(';').next().map_or(requested, str::trim);
    let Some((req_type, req_subtype)) = normalized.split_once('/') else {
        return false;
    };
    for pattern in supported {
        let pat_clean = pattern
            .split(';')
            .next()
            .map_or(pattern.as_str(), str::trim);
        if pat_clean == "*/*" {
            return true;
        }
        if let Some((pat_type, pat_subtype)) = pat_clean.split_once('/') {
            if pat_type.eq_ignore_ascii_case(req_type)
                && (pat_subtype == "*" || pat_subtype.eq_ignore_ascii_case(req_subtype))
            {
                return true;
            }
        }
    }
    false
}
