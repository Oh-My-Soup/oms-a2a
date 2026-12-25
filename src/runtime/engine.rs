//! Stateful multi-tenant A2A v1.0.1 task runtime orchestrating capability checks, caller
//! authorization scoping, bounded concurrency, panic supervision, blocking vs `returnImmediately`
//! execution, live event streaming, subscription snapshots, cancellation propagation, and push
//! notification management.

use std::sync::Arc;

use tokio::sync::{Semaphore, oneshot, watch};

use crate::{
    error::A2aError,
    model::{
        AgentCard, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest, ExtensionUri,
        GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
        ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
        ListTasksRequest, ListTasksResponse, Message, Role, SendMessageConfiguration,
        SendMessageRequest, SendMessageResponse, SubscribeToTaskRequest, Task,
        TaskPushNotificationConfig, TaskState,
    },
    net_policy::NetPolicy,
    runtime::{
        auth::CallerIdentity,
        executor::{
            A2aExecutor, CancellationHandle, ExecutionContext, ExecutionOutcome,
            InitialStreamResolution, TaskEventSink, TaskStream,
        },
        store::{
            IdempotentReplay, PrepareTurnParams, RuntimeLimits, TaskStore, TurnPreparation,
            TurnProgress, compute_request_fingerprint,
        },
    },
};

/// Stateful multi-tenant A2A v1.0.1 runtime backing JSON-RPC, HTTP+JSON, and gRPC bindings.
pub struct TaskRuntime {
    agent_card: AgentCard,
    extended_agent_card: Option<AgentCard>,
    executor: Arc<dyn A2aExecutor>,
    store: Arc<TaskStore>,
    execution_semaphore: Arc<Semaphore>,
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
        let max_exec = limits.max_concurrent_executions.max(1);
        Self {
            agent_card,
            extended_agent_card,
            executor,
            store: Arc::new(TaskStore::new(limits)),
            execution_semaphore: Arc::new(Semaphore::new(max_exec)),
        }
    }

    /// Override the [`NetPolicy`] enforced by [`TaskStore`] when validating push notification
    /// webhook URLs (defaults to strict production [`NetPolicy::strict`]).
    pub fn with_net_policy(mut self, net_policy: NetPolicy) -> Self {
        if let Some(store) = Arc::get_mut(&mut self.store) {
            store.net_policy = net_policy;
        }
        self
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
    pub async fn send_message(
        &self,
        caller: &CallerIdentity,
        request: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2aError> {
        self.validate_incoming_message(&request.message, request.configuration.as_ref())?;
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
        let request_fingerprint =
            compute_request_fingerprint(&request.message, request.metadata.as_ref());

        let prepared = match self.store.prepare_turn(&PrepareTurnParams {
            caller,
            request_tenant: request.tenant.as_ref(),
            message: &request.message,
            initial_push_config: initial_push,
            metadata: request.metadata.as_ref(),
            history_length,
        })? {
            TurnPreparation::IdempotentReplay(replay) => match *replay {
                IdempotentReplay::DirectMessage(msg) => {
                    return Ok(SendMessageResponse::Message(*msg));
                }
                IdempotentReplay::Task {
                    task_id,
                    snapshot,
                    mut progress_rx,
                    events_rx: _,
                } => {
                    if return_immediately
                        || snapshot.status.state.is_terminal()
                        || snapshot.status.state.is_interrupted()
                    {
                        return Ok(SendMessageResponse::Task(*snapshot));
                    }
                    let task = self
                        .wait_for_replayed_task(&task_id, history_length, &mut progress_rx)
                        .await?;
                    return Ok(SendMessageResponse::Task(task));
                }
            },
            TurnPreparation::Prepared(turn) => *turn,
        };

        let task_id = prepared.task_id.clone();
        let turn_seq = prepared.turn_seq;
        let is_continuation = prepared.is_continuation;
        let message_id = request.message.message_id.clone();

        let Ok(exec_permit) = Arc::clone(&self.execution_semaphore).try_acquire_owned() else {
            self.store.finish_execution_turn(&task_id);
            if !is_continuation {
                self.store
                    .rollback_provisional_task(caller, &message_id, &task_id);
            }
            return Err(A2aError::RateLimited {
                message: "runtime reached maximum concurrent task executions".to_owned(),
                retry_after_secs: Some(1),
            });
        };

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
            let _permit = exec_permit;
            let exec_handle = tokio::spawn(async move { executor.execute(exec_ctx, sink).await });
            let outcome = match exec_handle.await {
                Ok(res) => res,
                Err(_) => Err(A2aError::Internal {
                    message: "executor panicked during task execution".to_owned(),
                }),
            };

            match &outcome {
                Ok(ExecutionOutcome::DirectMessage(direct)) => {
                    if return_immediately {
                        // Never delete a task whose task_id was already returned to the caller!
                        if !store_for_task.task_has_emitted_update(&task_id_for_task) {
                            drop(store_for_task.apply_status_update(
                                &task_id_for_task,
                                turn_seq,
                                TaskState::Completed,
                                Some(direct.clone()),
                                None,
                            ));
                        }
                    } else if !is_continuation {
                        drop(store_for_task.finalize_direct_message(
                            &caller_for_task,
                            &message_id,
                            request_fingerprint,
                            &task_id_for_task,
                            direct,
                        ));
                    }
                }
                Ok(ExecutionOutcome::TaskUpdated) => {}
                Err(err) => {
                    if !is_continuation && !return_immediately {
                        let rolled_back = store_for_task.rollback_provisional_task(
                            &caller_for_task,
                            &message_id,
                            &task_id_for_task,
                        );
                        if !rolled_back {
                            store_for_task.fail_task_if_non_terminal(
                                &task_id_for_task,
                                turn_seq,
                                &err.public_message(),
                            );
                        }
                    } else {
                        store_for_task.fail_task_if_non_terminal(
                            &task_id_for_task,
                            turn_seq,
                            &err.public_message(),
                        );
                    }
                }
            }
            store_for_task.finish_execution_turn(&task_id_for_task);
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
                    && current.has_emitted_status_update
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

    async fn wait_for_replayed_task(
        &self,
        task_id: &crate::model::TaskId,
        history_length: Option<i32>,
        progress_rx: &mut watch::Receiver<TurnProgress>,
    ) -> Result<Task, A2aError> {
        let timeout = self.store.limits().blocking_wait_timeout;
        let wait_fut = async {
            loop {
                let current = *progress_rx.borrow();
                if current.state.is_terminal()
                    || current.state.is_interrupted()
                    || !current.active_execution
                {
                    return self
                        .store
                        .snapshot_task_with_history(task_id, history_length);
                }
                if progress_rx.changed().await.is_err() {
                    return self
                        .store
                        .snapshot_task_with_history(task_id, history_length);
                }
            }
        };
        tokio::time::timeout(timeout, wait_fut)
            .await
            .map_err(|_elapsed| A2aError::Internal {
                message: "blocking SendMessage replay timed out waiting for task completion"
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
        self.validate_incoming_message(&request.message, request.configuration.as_ref())?;

        let cfg = request.configuration.as_ref();
        if cfg
            .and_then(|val| val.task_push_notification_config.as_ref())
            .is_some()
        {
            self.require_push_notifications_capability()?;
        }

        let history_length = cfg.and_then(|val| val.history_length);
        let initial_push = cfg.and_then(|val| val.task_push_notification_config.as_ref());
        let idle_timeout = self.store.limits().stream_idle_timeout;
        let request_fingerprint =
            compute_request_fingerprint(&request.message, request.metadata.as_ref());

        let prepared = match self.store.prepare_turn(&PrepareTurnParams {
            caller,
            request_tenant: request.tenant.as_ref(),
            message: &request.message,
            initial_push_config: initial_push,
            metadata: request.metadata.as_ref(),
            history_length,
        })? {
            TurnPreparation::IdempotentReplay(replay) => match *replay {
                IdempotentReplay::DirectMessage(msg) => {
                    return Ok(TaskStream::single_message(*msg, idle_timeout));
                }
                IdempotentReplay::Task {
                    task_id: _,
                    snapshot,
                    progress_rx: _,
                    events_rx,
                } => {
                    // Snapshot already has `history_length` applied and `events_rx` was subscribed
                    // atomically under the store lock (zero race with terminal state!).
                    return Ok(TaskStream::from_subscription(
                        *snapshot,
                        events_rx,
                        idle_timeout,
                    ));
                }
            },
            TurnPreparation::Prepared(turn) => *turn,
        };

        let task_id = prepared.task_id.clone();
        let turn_seq = prepared.turn_seq;
        let is_continuation = prepared.is_continuation;
        let message_id = request.message.message_id.clone();

        let Ok(exec_permit) = Arc::clone(&self.execution_semaphore).try_acquire_owned() else {
            self.store.finish_execution_turn(&task_id);
            if !is_continuation {
                self.store
                    .rollback_provisional_task(caller, &message_id, &task_id);
            }
            return Err(A2aError::RateLimited {
                message: "runtime reached maximum concurrent task executions".to_owned(),
                retry_after_secs: Some(1),
            });
        };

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
                let _permit = exec_permit;
                let exec_handle =
                    tokio::spawn(async move { executor.execute(exec_ctx, sink).await });
                let outcome = match exec_handle.await {
                    Ok(res) => res,
                    Err(_) => Err(A2aError::Internal {
                        message: "executor panicked during continuation execution".to_owned(),
                    }),
                };
                if let Err(err) = outcome {
                    store_for_task.fail_task_if_non_terminal(
                        &task_id_for_task,
                        turn_seq,
                        &err.public_message(),
                    );
                } else if let Ok(ExecutionOutcome::DirectMessage(_)) = outcome {
                    store_for_task.fail_task_if_non_terminal(
                        &task_id_for_task,
                        turn_seq,
                        "executor returned DirectMessage when continuing an existing task",
                    );
                }
                store_for_task.finish_execution_turn(&task_id_for_task);
            });
            return Ok(TaskStream::from_subscription(
                initial_snapshot,
                events_rx,
                idle_timeout,
            ));
        }

        let (resolution_tx, resolution_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _permit = exec_permit;
            let exec_handle = tokio::spawn(async move { executor.execute(exec_ctx, sink).await });
            let outcome = match exec_handle.await {
                Ok(res) => res,
                Err(_) => Err(A2aError::Internal {
                    message: "executor panicked during streaming execution".to_owned(),
                }),
            };
            match outcome {
                Ok(ExecutionOutcome::DirectMessage(msg)) => {
                    let removed = store_for_task
                        .finalize_direct_message(
                            &caller_for_task,
                            &message_id,
                            request_fingerprint,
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
                    let rolled_back = store_for_task.rollback_provisional_task(
                        &caller_for_task,
                        &message_id,
                        &task_id_for_task,
                    );
                    if rolled_back {
                        drop(resolution_tx.send(InitialStreamResolution::Failed(err)));
                    } else {
                        // Task already emitted at least one event: transition to Failed so live
                        // subscribers receive a terminal update instead of deadlocking in Working.
                        store_for_task.fail_task_if_non_terminal(
                            &task_id_for_task,
                            turn_seq,
                            &err.public_message(),
                        );
                        if let Ok(latest) = store_for_task
                            .snapshot_task_with_history(&task_id_for_task, history_length)
                        {
                            drop(
                                resolution_tx
                                    .send(InitialStreamResolution::TaskFinished(Box::new(latest))),
                            );
                        }
                    }
                }
            }
            store_for_task.finish_execution_turn(&task_id_for_task);
        });

        Ok(TaskStream::from_new_streaming_turn(
            initial_snapshot,
            resolution_rx,
            events_rx,
            idle_timeout,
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

    /// Handle `CancelTask` (Section 3.1.5), propagating cancellation to the active executor with a
    /// bounded `on_cancel` timeout.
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
        let timeout = self.store.limits().on_cancel_timeout;
        tokio::time::timeout(timeout, self.executor.on_cancel(&request.id, caller))
            .await
            .map_err(|_elapsed| A2aError::Internal {
                message: "executor on_cancel hook timed out".to_owned(),
            })??;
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
        Ok(TaskStream::from_subscription(
            snapshot,
            receiver,
            self.store.limits().stream_idle_timeout,
        ))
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
    ///
    /// Enforces caller authentication and agent `securityRequirements` scopes directly inside the
    /// runtime (defense-in-depth even when invoked without an outer HTTP/gRPC server wrapper).
    pub fn get_extended_agent_card(
        &self,
        caller: &CallerIdentity,
        request: &GetExtendedAgentCardRequest,
    ) -> Result<AgentCard, A2aError> {
        if !caller.is_authenticated() {
            return Err(A2aError::Unauthenticated {
                message: "GetExtendedAgentCard requires authenticated credentials".to_owned(),
                challenge: None,
            });
        }
        caller.check_request_tenant(request.tenant.as_ref(), None)?;
        caller.check_security_requirements(
            &self.agent_card.security_schemes,
            &self.agent_card.security_requirements,
        )?;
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

    fn validate_incoming_message(
        &self,
        message: &Message,
        configuration: Option<&SendMessageConfiguration>,
    ) -> Result<(), A2aError> {
        if message.role != Role::User {
            return Err(A2aError::invalid_field(
                "message.role",
                "client message role must be ROLE_USER",
            ));
        }
        if message.parts.is_empty() {
            return Err(A2aError::invalid_field(
                "message.parts",
                "At least one part is required",
            ));
        }

        // Gather union of default_input_modes and per-skill input_modes.
        let mut supported_inputs: Vec<&str> = self
            .agent_card
            .default_input_modes
            .iter()
            .map(String::as_str)
            .collect();
        for skill in &self.agent_card.skills {
            supported_inputs.extend(skill.input_modes.iter().map(String::as_str));
        }
        if !supported_inputs.is_empty() {
            for part in &message.parts {
                if let Some(media_type) = &part.media_type {
                    if !media_type_accepted(media_type, &supported_inputs) {
                        return Err(A2aError::content_type_not_supported(media_type));
                    }
                }
            }
        }

        // Validate configuration.accepted_output_modes against union of default + per-skill output
        // modes (if both sides declare output modes).
        if let Some(cfg) = configuration {
            if !cfg.accepted_output_modes.is_empty() {
                let mut supported_outputs: Vec<&str> = self
                    .agent_card
                    .default_output_modes
                    .iter()
                    .map(String::as_str)
                    .collect();
                for skill in &self.agent_card.skills {
                    supported_outputs.extend(skill.output_modes.iter().map(String::as_str));
                }
                if !supported_outputs.is_empty() {
                    let any_compatible = cfg.accepted_output_modes.iter().any(|requested| {
                        media_type_accepted(requested, &supported_outputs)
                            || supported_outputs
                                .iter()
                                .any(|offered| media_type_accepted(offered, &[requested.as_str()]))
                    });
                    if !any_compatible {
                        return Err(A2aError::content_type_not_supported(
                            cfg.accepted_output_modes.join(", "),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn media_type_accepted(requested: &str, supported: &[&str]) -> bool {
    let normalized = requested.split(';').next().map_or(requested, str::trim);
    let Some((req_type, req_subtype)) = normalized.split_once('/') else {
        return false;
    };
    for pattern in supported {
        let pat_clean = pattern.split(';').next().map_or(*pattern, str::trim);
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
