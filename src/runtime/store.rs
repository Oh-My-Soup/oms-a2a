//! Bounded multi-tenant task store with cross-scheme & anonymous isolation, `messageId`
//! payload-fingerprinted idempotency, per-tenant terminal-task eviction, history truncation,
//! artifact chunk assembly, live event broadcast, and push-credential scrubbing.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use rand::{RngCore as _, rngs::OsRng};
use tokio::sync::{broadcast, watch};

pub use crate::runtime::store_types::{
    DEFAULT_LIST_TASKS_PAGE_SIZE, MAX_LIST_TASKS_PAGE_SIZE, MIN_LIST_TASKS_PAGE_SIZE,
    PushNotificationSink, RuntimeLimits,
};
pub(crate) use crate::runtime::store_types::{
    IdempotentReplay, PrepareTurnParams, PreparedTurn, StoredTask, TurnPreparation, TurnProgress,
    compute_request_fingerprint, push_bounded_history, validate_history_length,
};
use crate::{
    error::A2aError,
    model::{
        Artifact, ContextId, Message, MessageId, MetadataMap, PushConfigId, StreamResponse, Task,
        TaskArtifactUpdateEvent, TaskId, TaskPushNotificationConfig, TaskState, TaskStatus,
        TaskStatusUpdateEvent, TenantId,
    },
    net_policy::{NetPolicy, UrlPurpose},
    runtime::auth::CallerIdentity,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    tenant: Option<TenantId>,
    auth_scheme: String,
    principal: String,
    message_id: MessageId,
}

#[derive(Debug, Clone)]
enum IdempotencyPayload {
    Task(TaskId),
    DirectMessage(Message),
}

#[derive(Debug, Clone)]
struct IdempotencyRecord {
    request_fingerprint: [u8; 32],
    payload: IdempotencyPayload,
}

pub(crate) struct StoreInner {
    pub(crate) next_seq: u64,
    pub(crate) tasks: HashMap<TaskId, StoredTask>,
    idempotency: HashMap<IdempotencyKey, IdempotencyRecord>,
    idempotency_order: VecDeque<IdempotencyKey>,
}

/// Thread-safe, bounded, multi-tenant A2A task & push-notification store.
pub struct TaskStore {
    pub(crate) limits: RuntimeLimits,
    pub(crate) net_policy: NetPolicy,
    pub(crate) cursor_mac_key: [u8; 32],
    inner: Mutex<StoreInner>,
    push_sink: Mutex<Option<Arc<dyn PushNotificationSink>>>,
}

impl TaskStore {
    /// Create an empty task store with the given bounded [`RuntimeLimits`] and strict production
    /// [`NetPolicy`] for push webhook URL validation.
    pub fn new(limits: RuntimeLimits) -> Self {
        let mut cursor_mac_key = [0_u8; 32];
        OsRng.fill_bytes(&mut cursor_mac_key);
        Self {
            limits,
            net_policy: NetPolicy::strict(),
            cursor_mac_key,
            inner: Mutex::new(StoreInner {
                next_seq: 0,
                tasks: HashMap::new(),
                idempotency: HashMap::new(),
                idempotency_order: VecDeque::new(),
            }),
            push_sink: Mutex::new(None),
        }
    }

    /// Override the [`NetPolicy`] enforced by [`TaskStore`] when validating push notification
    /// webhook URLs (defaults to [`NetPolicy::strict`]).
    pub fn with_net_policy(mut self, net_policy: NetPolicy) -> Self {
        self.net_policy = net_policy;
        self
    }

    /// Install an optional [`PushNotificationSink`] invoked on task status/artifact updates and
    /// cancellations.
    pub fn set_push_sink(&self, sink: Option<Arc<dyn PushNotificationSink>>) {
        if let Ok(mut guard) = self.push_sink.lock() {
            *guard = sink;
        }
    }

    pub(crate) fn dispatch_push_event(
        &self,
        configs: Vec<TaskPushNotificationConfig>,
        event: StreamResponse,
    ) {
        if configs.is_empty() {
            return;
        }
        let sink = self.push_sink.lock().ok().and_then(|guard| guard.clone());
        if let Some(active) = sink {
            active.notify(configs, event);
        }
    }

    /// Borrow the active [`RuntimeLimits`].
    pub const fn limits(&self) -> &RuntimeLimits {
        &self.limits
    }

    /// Validate a push webhook URL against this store's [`NetPolicy`] (fail closed by default).
    pub(crate) fn validate_push_config_url(&self, raw_url: &str) -> Result<(), A2aError> {
        let _valid = self
            .net_policy
            .validate_url_syntax(raw_url, UrlPurpose::PushWebhook)?;
        Ok(())
    }

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, StoreInner>, A2aError> {
        self.inner.lock().map_err(|_err| A2aError::Internal {
            message: "task store lock poisoned".to_owned(),
        })
    }

    pub(crate) fn next_sequence(inner: &mut StoreInner) -> u64 {
        inner.next_seq = inner.next_seq.saturating_add(1);
        inner.next_seq
    }

    fn record_idempotency(
        &self,
        inner: &mut StoreInner,
        key: IdempotencyKey,
        record: IdempotencyRecord,
    ) {
        if self.limits.max_idempotency_entries == 0 {
            return;
        }
        if !inner.idempotency.contains_key(&key) {
            while inner.idempotency.len() >= self.limits.max_idempotency_entries {
                let Some(oldest) = inner.idempotency_order.pop_front() else {
                    break;
                };
                inner.idempotency.remove(&oldest);
            }
            inner.idempotency_order.push_back(key.clone());
        }
        inner.idempotency.insert(key, record);
    }

    /// Prepare a new task or continue an existing authorized task, enforcing tenant/scheme
    /// isolation, payload-fingerprinted `messageId` idempotency, active-execution exclusion, and
    /// per-tenant terminal-task eviction atomically under the store lock.
    pub(crate) fn prepare_turn(
        &self,
        params: &PrepareTurnParams<'_>,
    ) -> Result<TurnPreparation, A2aError> {
        let caller = params.caller;
        let request_tenant = params.request_tenant;
        let message = params.message;
        let initial_push_config = params.initial_push_config;
        let metadata = params.metadata;
        let history_length = params.history_length;

        validate_history_length(history_length)?;
        // Enforce tenant boundary BEFORE any idempotency lookup or store mutation.
        caller.check_request_tenant(request_tenant, message.task_id.as_ref())?;

        if let Some(cfg) = initial_push_config {
            self.validate_push_config_url(&cfg.url)?;
        }

        let request_fingerprint = compute_request_fingerprint(message, metadata);
        let auth_scheme_norm = caller.normalized_auth_scheme();
        let is_authenticated = caller.is_authenticated();

        let mut inner = self.lock()?;
        let idem_key = IdempotencyKey {
            tenant: caller.tenant().cloned(),
            auth_scheme: auth_scheme_norm.clone(),
            principal: caller.principal().to_owned(),
            message_id: message.message_id.clone(),
        };

        if is_authenticated {
            if let Some(existing) = inner.idempotency.get(&idem_key).cloned() {
                if existing.request_fingerprint != request_fingerprint {
                    return Err(A2aError::invalid_field(
                        "message.messageId",
                        "messageId was already used with a different message payload or target",
                    ));
                }
                match existing.payload {
                    IdempotencyPayload::DirectMessage(cached_msg) => {
                        return Ok(TurnPreparation::IdempotentReplay(Box::new(
                            IdempotentReplay::DirectMessage(Box::new(cached_msg)),
                        )));
                    }
                    IdempotencyPayload::Task(task_id) => {
                        if let Some(stored) = inner.tasks.get(&task_id) {
                            caller.authorize_task_owner(
                                &task_id,
                                stored.owner_tenant.as_ref(),
                                &stored.owner_auth_scheme,
                                &stored.owner_principal,
                            )?;
                            let snapshot = stored.to_task(history_length, None);
                            let progress_rx = stored.progress_tx.subscribe();
                            let events_rx = stored.events_tx.subscribe();
                            return Ok(TurnPreparation::IdempotentReplay(Box::new(
                                IdempotentReplay::Task {
                                    task_id,
                                    snapshot: Box::new(snapshot),
                                    progress_rx,
                                    events_rx,
                                },
                            )));
                        }
                    }
                }
            }
        }

        if let Some(task_id) = &message.task_id {
            let Some(stored) = inner.tasks.get(task_id) else {
                return Err(A2aError::task_not_found(task_id.as_str()));
            };
            caller.authorize_task_owner(
                task_id,
                stored.owner_tenant.as_ref(),
                &stored.owner_auth_scheme,
                &stored.owner_principal,
            )?;

            if stored.status.state.is_terminal() {
                return Err(A2aError::unsupported_operation(format!(
                    "cannot send further messages to task in terminal state {}",
                    stored.status.state
                )));
            }
            if stored.active_execution {
                return Err(A2aError::unsupported_operation(
                    "task already has an active execution turn in progress",
                ));
            }

            if let Some(req_ctx) = &message.context_id {
                if req_ctx != &stored.context_id {
                    return Err(A2aError::invalid_field(
                        "message.contextId",
                        "provided contextId does not match the referenced task's contextId",
                    ));
                }
            }

            // Pre-validate inline push config capacity BEFORE acquiring the execution permit or
            // mutating any task state.
            let pending_push_config = if let Some(cfg) = initial_push_config {
                let config_id = cfg.id.clone().unwrap_or_else(PushConfigId::generate);
                if !stored.push_configs.contains_key(&config_id)
                    && stored.push_configs.len() >= self.limits.max_push_configs_per_task
                {
                    return Err(A2aError::RateLimited {
                        message: format!(
                            "task reached maximum of {} push notification configurations",
                            self.limits.max_push_configs_per_task
                        ),
                        retry_after_secs: None,
                    });
                }
                let mut stored_cfg = cfg.clone();
                stored_cfg.id = Some(config_id.clone());
                stored_cfg.task_id = Some(task_id.clone());
                stored_cfg.tenant = caller.tenant().cloned();
                Some((config_id, stored_cfg))
            } else {
                None
            };

            // Acquire the execution permit BEFORE mutating continuation history, turn_seq, push
            // configs, or idempotency so a 429 saturation error leaves continuation state clean
            // and retryable with the same messageId.
            let Ok(exec_permit) = Arc::clone(params.execution_semaphore).try_acquire_owned() else {
                return Err(A2aError::RateLimited {
                    message: "runtime reached maximum concurrent task executions".to_owned(),
                    retry_after_secs: Some(1),
                });
            };

            let seq = Self::next_sequence(&mut inner);
            let Some(stored) = inner.tasks.get_mut(task_id) else {
                return Err(A2aError::task_not_found(task_id.as_str()));
            };
            if let Some((config_id, stored_cfg)) = pending_push_config {
                stored.push_configs.insert(config_id, stored_cfg);
            }

            let history_for_executor = stored.history.clone();
            let mut normalized_msg = message.clone();
            normalized_msg.context_id = Some(stored.context_id.clone());
            push_bounded_history(
                &mut stored.history,
                normalized_msg,
                self.limits.max_history_per_task,
            );

            stored.turn_seq = stored.turn_seq.saturating_add(1);
            stored.updated_seq = seq;
            stored.has_emitted_update = false;
            stored.has_emitted_status_update = false;
            stored.active_execution = true;
            let (cancel_tx, cancel_rx) = watch::channel(false);
            stored.cancel_tx = cancel_tx;

            let progress = TurnProgress {
                turn_seq: stored.turn_seq,
                state: stored.status.state,
                has_emitted_update: false,
                has_emitted_status_update: false,
                active_execution: true,
            };
            let _prev = stored.progress_tx.send_replace(progress);
            let progress_rx = stored.progress_tx.subscribe();
            let events_rx = stored.events_tx.subscribe();
            let initial_snapshot = stored.to_task(history_length, None);
            let turn_seq = stored.turn_seq;
            let context_id = stored.context_id.clone();

            if is_authenticated {
                self.record_idempotency(
                    &mut inner,
                    idem_key,
                    IdempotencyRecord {
                        request_fingerprint,
                        payload: IdempotencyPayload::Task(task_id.clone()),
                    },
                );
            }

            return Ok(TurnPreparation::Prepared(Box::new(PreparedTurn {
                task_id: task_id.clone(),
                context_id,
                turn_seq,
                initial_snapshot,
                history_for_executor,
                events_rx,
                progress_rx,
                cancel_rx,
                exec_permit,
                is_continuation: true,
            })));
        }

        // Acquire the execution permit BEFORE evicting terminal tasks or inserting a new task.
        let Ok(exec_permit) = Arc::clone(params.execution_semaphore).try_acquire_owned() else {
            return Err(A2aError::RateLimited {
                message: "runtime reached maximum concurrent task executions".to_owned(),
                retry_after_secs: Some(1),
            });
        };

        // Enforce per-tenant quota with terminal-task eviction first, then global capacity.
        self.ensure_capacity_for_new_task(&mut inner, caller.tenant())?;

        let task_id = TaskId::generate();
        let context_id = message
            .context_id
            .clone()
            .unwrap_or_else(ContextId::generate);
        let seq = Self::next_sequence(&mut inner);

        let mut push_configs = BTreeMap::new();
        if let Some(cfg) = initial_push_config {
            let config_id = cfg.id.clone().unwrap_or_else(PushConfigId::generate);
            let mut stored_cfg = cfg.clone();
            stored_cfg.id = Some(config_id.clone());
            stored_cfg.task_id = Some(task_id.clone());
            stored_cfg.tenant = caller.tenant().cloned();
            push_configs.insert(config_id, stored_cfg);
        }

        let mut normalized_msg = message.clone();
        normalized_msg.context_id = Some(context_id.clone());
        normalized_msg.task_id = Some(task_id.clone());
        let mut history = Vec::new();
        push_bounded_history(
            &mut history,
            normalized_msg,
            self.limits.max_history_per_task,
        );

        let initial_status = TaskStatus::now(TaskState::Submitted, None);
        let capacity = self.limits.stream_channel_capacity.max(16);
        let (events_tx, events_rx) = broadcast::channel(capacity);
        let initial_progress = TurnProgress {
            turn_seq: 1,
            state: TaskState::Submitted,
            has_emitted_update: false,
            has_emitted_status_update: false,
            active_execution: true,
        };
        let (progress_tx, progress_rx) = watch::channel(initial_progress);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let stored = StoredTask {
            owner_tenant: caller.tenant().cloned(),
            owner_auth_scheme: auth_scheme_norm,
            owner_principal: caller.principal().to_owned(),
            id: task_id.clone(),
            context_id: context_id.clone(),
            status: initial_status,
            updated_seq: seq,
            turn_seq: 1,
            has_emitted_update: false,
            has_emitted_status_update: false,
            active_execution: true,
            artifacts: Vec::new(),
            history,
            metadata: metadata.cloned(),
            push_configs,
            events_tx,
            progress_tx,
            cancel_tx,
        };
        let initial_snapshot = stored.to_task(history_length, None);

        inner.tasks.insert(task_id.clone(), stored);
        if is_authenticated {
            self.record_idempotency(
                &mut inner,
                idem_key,
                IdempotencyRecord {
                    request_fingerprint,
                    payload: IdempotencyPayload::Task(task_id.clone()),
                },
            );
        }

        Ok(TurnPreparation::Prepared(Box::new(PreparedTurn {
            task_id,
            context_id,
            turn_seq: 1,
            initial_snapshot,
            history_for_executor: Vec::new(),
            events_rx,
            progress_rx,
            cancel_rx,
            exec_permit,
            is_continuation: false,
        })))
    }

    fn ensure_capacity_for_new_task(
        &self,
        inner: &mut StoreInner,
        tenant: Option<&TenantId>,
    ) -> Result<(), A2aError> {
        let tenant_limit = self.limits.max_tasks_per_tenant.min(self.limits.max_tasks);
        let tenant_count = inner
            .tasks
            .values()
            .filter(|stored| stored.owner_tenant.as_ref() == tenant)
            .count();
        if tenant_count >= tenant_limit {
            let victim = inner
                .tasks
                .values()
                .filter(|stored| {
                    stored.owner_tenant.as_ref() == tenant
                        && stored.status.state.is_terminal()
                        && !stored.active_execution
                })
                .min_by_key(|stored| stored.updated_seq)
                .map(|stored| stored.id.clone());
            if let Some(evict_id) = victim {
                inner.tasks.remove(&evict_id);
            } else {
                return Err(A2aError::RateLimited {
                    message: format!(
                        "tenant reached maximum active task capacity of {tenant_limit} tasks"
                    ),
                    retry_after_secs: Some(5),
                });
            }
        }

        if inner.tasks.len() >= self.limits.max_tasks {
            let victim = inner
                .tasks
                .values()
                .filter(|stored| stored.status.state.is_terminal() && !stored.active_execution)
                .min_by_key(|stored| stored.updated_seq)
                .map(|stored| stored.id.clone());
            if let Some(evict_id) = victim {
                inner.tasks.remove(&evict_id);
            } else {
                return Err(A2aError::RateLimited {
                    message: format!(
                        "task store reached maximum capacity of {} tasks",
                        self.limits.max_tasks
                    ),
                    retry_after_secs: Some(5),
                });
            }
        }
        Ok(())
    }

    /// Mark an active execution turn as finished (clearing `active_execution` and notifying
    /// waiting `SendMessage` callers).
    pub(crate) fn finish_execution_turn(&self, task_id: &TaskId) {
        if let Ok(mut inner) = self.lock() {
            if let Some(stored) = inner.tasks.get_mut(task_id) {
                stored.active_execution = false;
                let _prev = stored.progress_tx.send_replace(TurnProgress {
                    turn_seq: stored.turn_seq,
                    state: stored.status.state,
                    has_emitted_update: stored.has_emitted_update,
                    has_emitted_status_update: stored.has_emitted_status_update,
                    active_execution: false,
                });
            }
        }
    }

    /// Returns `true` if `task_id` has emitted any update during its lifetime or is beyond turn 1.
    pub(crate) fn task_has_emitted_update(&self, task_id: &TaskId) -> bool {
        self.lock().is_ok_and(|inner| {
            inner
                .tasks
                .get(task_id)
                .is_some_and(|stored| stored.has_emitted_update || stored.turn_seq > 1)
        })
    }

    /// Replace a provisional initial task with a direct-message idempotency record when an
    /// executor returns [`crate::runtime::ExecutionOutcome::DirectMessage`] without emitting task
    /// updates.
    pub(crate) fn finalize_direct_message(
        &self,
        caller: &CallerIdentity,
        message_id: &MessageId,
        request_fingerprint: [u8; 32],
        provisional_task_id: &TaskId,
        direct_message: &Message,
    ) -> Result<bool, A2aError> {
        let mut inner = self.lock()?;
        if let Some(stored) = inner.tasks.get(provisional_task_id) {
            if stored.has_emitted_update || stored.turn_seq > 1 {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
        inner.tasks.remove(provisional_task_id);
        if caller.is_authenticated() {
            let idem_key = IdempotencyKey {
                tenant: caller.tenant().cloned(),
                auth_scheme: caller.normalized_auth_scheme(),
                principal: caller.principal().to_owned(),
                message_id: message_id.clone(),
            };
            self.record_idempotency(
                &mut inner,
                idem_key,
                IdempotencyRecord {
                    request_fingerprint,
                    payload: IdempotencyPayload::DirectMessage(direct_message.clone()),
                },
            );
        }
        Ok(true)
    }

    /// Remove a provisional task if initial execution errored before emitting any task updates,
    /// cleanly removing the rolled-back idempotency key from BOTH `idempotency` and
    /// `idempotency_order` so no queue entries leak.
    pub(crate) fn rollback_provisional_task(
        &self,
        caller: &CallerIdentity,
        message_id: &MessageId,
        provisional_task_id: &TaskId,
    ) -> bool {
        if let Ok(mut inner) = self.lock() {
            let can_remove = inner
                .tasks
                .get(provisional_task_id)
                .is_some_and(|stored| !stored.has_emitted_update && stored.turn_seq == 1);
            if can_remove {
                inner.tasks.remove(provisional_task_id);
                let idem_key = IdempotencyKey {
                    tenant: caller.tenant().cloned(),
                    auth_scheme: caller.normalized_auth_scheme(),
                    principal: caller.principal().to_owned(),
                    message_id: message_id.clone(),
                };
                if inner.idempotency.remove(&idem_key).is_some() {
                    inner.idempotency_order.retain(|entry| entry != &idem_key);
                }
                return true;
            }
        }
        false
    }

    /// Transition a non-terminal task to `Failed` when an executor fails or panics after updates
    /// were emitted (or on a continuation / `return_immediately` task) so streaming subscribers
    /// receive a terminal status update instead of deadlocking.
    pub(crate) fn fail_task_if_non_terminal(&self, task_id: &TaskId, turn_seq: u64, reason: &str) {
        let msg = Message::agent_text(reason);
        drop(self.apply_status_update(task_id, turn_seq, TaskState::Failed, Some(msg), None));
    }

    /// Apply a status transition from an executor sink and broadcast `TaskStatusUpdateEvent`.
    pub(crate) fn apply_status_update(
        &self,
        task_id: &TaskId,
        turn_seq: u64,
        state: TaskState,
        message: Option<Message>,
        metadata: Option<MetadataMap>,
    ) -> Result<TaskStatusUpdateEvent, A2aError> {
        if state == TaskState::Unspecified {
            return Err(A2aError::invalid_field(
                "status.state",
                "cannot transition task to TASK_STATE_UNSPECIFIED",
            ));
        }

        let mut inner = self.lock()?;
        let seq = Self::next_sequence(&mut inner);
        let Some(stored) = inner.tasks.get_mut(task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };

        if stored.status.state.is_terminal() {
            return Err(A2aError::unsupported_operation(format!(
                "cannot transition task out of terminal state {}",
                stored.status.state
            )));
        }

        let normalized_msg = message.map(|mut msg| {
            msg.task_id = Some(stored.id.clone());
            msg.context_id = Some(stored.context_id.clone());
            msg
        });

        if let Some(msg) = &normalized_msg {
            push_bounded_history(
                &mut stored.history,
                msg.clone(),
                self.limits.max_history_per_task,
            );
        }

        let new_status = TaskStatus::now(state, normalized_msg);
        stored.status = new_status.clone();
        stored.updated_seq = seq;
        stored.has_emitted_update = true;
        stored.has_emitted_status_update = true;

        let event = TaskStatusUpdateEvent {
            task_id: stored.id.clone(),
            context_id: stored.context_id.clone(),
            status: new_status,
            metadata,
        };

        let stream_event = StreamResponse::StatusUpdate(event.clone());
        drop(stored.events_tx.send(stream_event.clone()));
        let _prev = stored.progress_tx.send_replace(TurnProgress {
            turn_seq: stored.turn_seq.max(turn_seq),
            state,
            has_emitted_update: true,
            has_emitted_status_update: true,
            active_execution: stored.active_execution,
        });
        let push_configs: Vec<TaskPushNotificationConfig> =
            stored.push_configs.values().cloned().collect();
        if state.is_terminal() {
            // Scrub stored push credentials once the task reaches terminal state (after cloning
            // for final terminal webhook dispatch).
            stored.scrub_push_credentials();
        }
        drop(inner);
        self.dispatch_push_event(push_configs, stream_event);

        Ok(event)
    }

    /// Apply an artifact update chunk (`append`, `last_chunk`) and broadcast
    /// `TaskArtifactUpdateEvent`.
    pub(crate) fn apply_artifact_update(
        &self,
        task_id: &TaskId,
        turn_seq: u64,
        artifact: Artifact,
        append: bool,
        last_chunk: bool,
        metadata: Option<MetadataMap>,
    ) -> Result<TaskArtifactUpdateEvent, A2aError> {
        if artifact.parts.is_empty() {
            return Err(A2aError::invalid_field(
                "artifact.parts",
                "artifact must contain at least one part",
            ));
        }
        if artifact.parts.len() > self.limits.max_parts_per_artifact {
            return Err(A2aError::payload_too_large(
                "artifact exceeds maximum permitted parts",
                self.limits.max_parts_per_artifact,
            ));
        }

        let mut inner = self.lock()?;
        let seq = Self::next_sequence(&mut inner);
        let Some(stored) = inner.tasks.get_mut(task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };

        if stored.status.state.is_terminal() {
            return Err(A2aError::unsupported_operation(format!(
                "cannot emit artifacts for task in terminal state {}",
                stored.status.state
            )));
        }

        if let Some(existing) = stored
            .artifacts
            .iter_mut()
            .find(|item| item.artifact_id == artifact.artifact_id)
        {
            if append {
                let total_parts = existing
                    .parts
                    .len()
                    .checked_add(artifact.parts.len())
                    .ok_or_else(|| A2aError::Internal {
                        message: "artifact part count overflow".to_owned(),
                    })?;
                if total_parts > self.limits.max_parts_per_artifact {
                    return Err(A2aError::payload_too_large(
                        "artifact exceeds maximum permitted parts",
                        self.limits.max_parts_per_artifact,
                    ));
                }
                existing.parts.extend(artifact.parts.clone());
                if artifact.name.is_some() {
                    existing.name.clone_from(&artifact.name);
                }
                if artifact.description.is_some() {
                    existing.description.clone_from(&artifact.description);
                }
                if let Some(extra_meta) = &artifact.metadata {
                    let target = existing.metadata.get_or_insert_with(BTreeMap::new);
                    for (key, val) in extra_meta {
                        target.insert(key.clone(), val.clone());
                    }
                }
            } else {
                *existing = artifact.clone();
            }
        } else {
            if stored.artifacts.len() >= self.limits.max_artifacts_per_task {
                return Err(A2aError::payload_too_large(
                    "task exceeds maximum permitted artifacts",
                    self.limits.max_artifacts_per_task,
                ));
            }
            stored.artifacts.push(artifact.clone());
        }

        stored.updated_seq = seq;
        stored.has_emitted_update = true;

        let event = TaskArtifactUpdateEvent {
            task_id: stored.id.clone(),
            context_id: stored.context_id.clone(),
            artifact,
            append,
            last_chunk,
            metadata,
        };

        let stream_event = StreamResponse::ArtifactUpdate(event.clone());
        drop(stored.events_tx.send(stream_event.clone()));
        // NOTE: Artifact updates intentionally do NOT flip `has_emitted_status_update`, so
        // emitting an artifact before status update on a continued `INPUT_REQUIRED`/`AUTH_REQUIRED`
        // task never prematurely returns the stale interrupted status.
        let _prev = stored.progress_tx.send_replace(TurnProgress {
            turn_seq: stored.turn_seq.max(turn_seq),
            state: stored.status.state,
            has_emitted_update: true,
            has_emitted_status_update: stored.has_emitted_status_update,
            active_execution: stored.active_execution,
        });
        let push_configs: Vec<TaskPushNotificationConfig> =
            stored.push_configs.values().cloned().collect();
        drop(inner);
        self.dispatch_push_event(push_configs, stream_event);

        Ok(event)
    }

    /// Internal snapshot without caller re-check (used by `TaskEventSink` and post-turn fetch).
    pub(crate) fn snapshot_task_internal(&self, task_id: &TaskId) -> Result<Task, A2aError> {
        let inner = self.lock()?;
        let Some(stored) = inner.tasks.get(task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };
        Ok(stored.to_task(None, None))
    }

    /// Internal snapshot applying `history_length` for returning a `SendMessage` response.
    pub(crate) fn snapshot_task_with_history(
        &self,
        task_id: &TaskId,
        history_length: Option<i32>,
    ) -> Result<Task, A2aError> {
        let inner = self.lock()?;
        let Some(stored) = inner.tasks.get(task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };
        Ok(stored.to_task(history_length, None))
    }
}
