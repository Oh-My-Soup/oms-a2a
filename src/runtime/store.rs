//! Bounded multi-tenant task store with caller authorization scoping, `messageId` idempotency
//! deduplication, history truncation, artifact chunk assembly, live event broadcast, and
//! cancellation state tracking.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{broadcast, watch};
use url::Url;

use crate::{
    error::A2aError,
    model::{
        Artifact, ContextId, Message, MessageId, MetadataMap, PushConfigId, SendMessageResponse,
        StreamResponse, Task, TaskArtifactUpdateEvent, TaskId, TaskPushNotificationConfig,
        TaskState, TaskStatus, TaskStatusUpdateEvent, TenantId, Timestamp,
    },
    runtime::auth::CallerIdentity,
};

/// Default `ListTasks` page size when `pageSize` is omitted (A2A Section 3.1.4).
pub const DEFAULT_LIST_TASKS_PAGE_SIZE: i32 = 50;

/// Minimum valid `ListTasks` page size.
pub const MIN_LIST_TASKS_PAGE_SIZE: i32 = 1;

/// Maximum valid `ListTasks` page size.
pub const MAX_LIST_TASKS_PAGE_SIZE: i32 = 100;

/// Bounded capacity and timeout configuration for [`TaskStore`] and [`crate::runtime::TaskRuntime`]
/// (`CS-37`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLimits {
    /// Maximum concurrent/retained tasks across all tenants.
    pub max_tasks: usize,
    /// Maximum retained messages in any single task's history.
    pub max_history_per_task: usize,
    /// Maximum artifacts attached to a single task.
    pub max_artifacts_per_task: usize,
    /// Maximum parts accumulated inside a single artifact across append chunks.
    pub max_parts_per_artifact: usize,
    /// Maximum push notification configs attached to a single task.
    pub max_push_configs_per_task: usize,
    /// Maximum retained `(tenant, principal, messageId)` idempotency cache entries.
    pub max_idempotency_entries: usize,
    /// Capacity of each task's live `StreamResponse` broadcast ring buffer.
    pub stream_channel_capacity: usize,
    /// Maximum duration a blocking `SendMessage` waits for a terminal/interrupted state.
    pub blocking_wait_timeout: Duration,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_tasks: 10_000,
            max_history_per_task: 500,
            max_artifacts_per_task: 256,
            max_parts_per_artifact: 1_024,
            max_push_configs_per_task: 32,
            max_idempotency_entries: 10_000,
            stream_channel_capacity: 256,
            blocking_wait_timeout: Duration::from_secs(300),
        }
    }
}

/// Progress snapshot broadcast on each task's `watch` channel for blocking `SendMessage` waiters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TurnProgress {
    pub(crate) turn_seq: u64,
    pub(crate) state: TaskState,
    pub(crate) has_emitted_update: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    tenant: Option<TenantId>,
    principal: String,
    message_id: MessageId,
}

#[derive(Debug, Clone)]
enum IdempotencyRecord {
    Task(TaskId),
    DirectMessage(Message),
}

pub(crate) struct StoredTask {
    pub(crate) owner_tenant: Option<TenantId>,
    pub(crate) owner_principal: String,
    pub(crate) id: TaskId,
    pub(crate) context_id: ContextId,
    pub(crate) status: TaskStatus,
    pub(crate) updated_seq: u64,
    pub(crate) turn_seq: u64,
    pub(crate) has_emitted_update: bool,
    pub(crate) artifacts: Vec<Artifact>,
    pub(crate) history: Vec<Message>,
    pub(crate) metadata: Option<MetadataMap>,
    pub(crate) push_configs: BTreeMap<PushConfigId, TaskPushNotificationConfig>,
    pub(crate) events_tx: broadcast::Sender<StreamResponse>,
    pub(crate) progress_tx: watch::Sender<TurnProgress>,
    pub(crate) cancel_tx: watch::Sender<bool>,
}

impl StoredTask {
    pub(crate) fn to_task(
        &self,
        history_length: Option<i32>,
        include_artifacts: Option<bool>,
    ) -> Task {
        let artifacts = match include_artifacts {
            Some(false) => None,
            Some(true) => Some(self.artifacts.clone()),
            None => {
                if self.artifacts.is_empty() {
                    None
                } else {
                    Some(self.artifacts.clone())
                }
            }
        };

        let history = apply_history_length(&self.history, history_length);

        Task {
            id: self.id.clone(),
            context_id: Some(self.context_id.clone()),
            status: self.status.clone(),
            artifacts,
            history,
            metadata: self.metadata.clone(),
        }
    }

    pub(crate) fn status_timestamp(&self) -> Timestamp {
        self.status
            .timestamp
            .unwrap_or_else(|| Timestamp::new(0, 0).unwrap_or_else(|_| Timestamp::now_utc()))
    }
}

pub(crate) struct StoreInner {
    pub(crate) next_seq: u64,
    pub(crate) tasks: HashMap<TaskId, StoredTask>,
    idempotency: HashMap<IdempotencyKey, IdempotencyRecord>,
    idempotency_order: VecDeque<IdempotencyKey>,
}

/// Validated inputs for preparing a new or continuation turn under the store lock.
pub(crate) struct PrepareTurnParams<'a> {
    pub(crate) caller: &'a CallerIdentity,
    pub(crate) request_tenant: Option<&'a TenantId>,
    pub(crate) message: &'a Message,
    pub(crate) initial_push_config: Option<&'a TaskPushNotificationConfig>,
    pub(crate) metadata: Option<&'a MetadataMap>,
    pub(crate) history_length: Option<i32>,
}

/// Prepared state returned when initiating or continuing a task execution turn.
pub(crate) struct PreparedTurn {
    pub(crate) task_id: TaskId,
    pub(crate) context_id: ContextId,
    pub(crate) turn_seq: u64,
    pub(crate) initial_snapshot: Task,
    pub(crate) history_for_executor: Vec<Message>,
    pub(crate) events_rx: broadcast::Receiver<StreamResponse>,
    pub(crate) progress_rx: watch::Receiver<TurnProgress>,
    pub(crate) cancel_rx: watch::Receiver<bool>,
    pub(crate) is_continuation: bool,
}

/// Result of checking idempotency and preparing a turn.
pub(crate) enum TurnPreparation {
    /// Duplicate `messageId` from the same caller/tenant returning the prior response.
    IdempotentReplay(Box<SendMessageResponse>),
    /// Newly prepared turn ready for executor dispatch.
    Prepared(Box<PreparedTurn>),
}

/// Asynchronous hook notified whenever a task emits a status update, artifact update, or
/// cancellation and has one or more registered [`TaskPushNotificationConfig`] webhooks.
pub trait PushNotificationSink: Send + Sync + 'static {
    /// Enqueue webhook delivery for `event` across all `configs` (must be non-blocking).
    fn notify(&self, configs: Vec<TaskPushNotificationConfig>, event: StreamResponse);
}

/// Thread-safe, bounded, multi-tenant A2A task & push-notification store.
pub struct TaskStore {
    pub(crate) limits: RuntimeLimits,
    inner: Mutex<StoreInner>,
    push_sink: Mutex<Option<Arc<dyn PushNotificationSink>>>,
}

impl TaskStore {
    /// Create an empty task store with the given bounded [`RuntimeLimits`].
    pub fn new(limits: RuntimeLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(StoreInner {
                next_seq: 0,
                tasks: HashMap::new(),
                idempotency: HashMap::new(),
                idempotency_order: VecDeque::new(),
            }),
            push_sink: Mutex::new(None),
        }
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
                if let Some(oldest) = inner.idempotency_order.pop_front() {
                    inner.idempotency.remove(&oldest);
                } else {
                    break;
                }
            }
            inner.idempotency_order.push_back(key.clone());
        }
        inner.idempotency.insert(key, record);
    }

    /// Prepare a new task or continue an existing authorized task, handling `messageId`
    /// idempotency deduplication atomically under the store lock.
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

        let mut inner = self.lock()?;
        let idem_key = IdempotencyKey {
            tenant: caller.tenant().cloned(),
            principal: caller.principal().to_owned(),
            message_id: message.message_id.clone(),
        };

        if let Some(existing) = inner.idempotency.get(&idem_key).cloned() {
            match existing {
                IdempotencyRecord::DirectMessage(cached_msg) => {
                    return Ok(TurnPreparation::IdempotentReplay(Box::new(
                        SendMessageResponse::Message(cached_msg),
                    )));
                }
                IdempotencyRecord::Task(task_id) => {
                    if let Some(stored) = inner.tasks.get(&task_id) {
                        caller.authorize_task_owner(
                            &task_id,
                            stored.owner_tenant.as_ref(),
                            &stored.owner_principal,
                        )?;
                        return Ok(TurnPreparation::IdempotentReplay(Box::new(
                            SendMessageResponse::Task(stored.to_task(history_length, None)),
                        )));
                    }
                }
            }
        }

        if let Some(task_id) = &message.task_id {
            caller.check_request_tenant(request_tenant, Some(task_id))?;
            let seq = Self::next_sequence(&mut inner);
            let Some(stored) = inner.tasks.get_mut(task_id) else {
                return Err(A2aError::task_not_found(task_id.as_str()));
            };
            caller.authorize_task_owner(
                task_id,
                stored.owner_tenant.as_ref(),
                &stored.owner_principal,
            )?;

            if stored.status.state.is_terminal() {
                return Err(A2aError::unsupported_operation(format!(
                    "cannot send further messages to task in terminal state {}",
                    stored.status.state
                )));
            }

            if let Some(req_ctx) = &message.context_id {
                if req_ctx != &stored.context_id {
                    return Err(A2aError::invalid_field(
                        "message.contextId",
                        "provided contextId does not match the referenced task's contextId",
                    ));
                }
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
            let (cancel_tx, cancel_rx) = watch::channel(false);
            stored.cancel_tx = cancel_tx;

            let progress = TurnProgress {
                turn_seq: stored.turn_seq,
                state: stored.status.state,
                has_emitted_update: false,
            };
            let _prev = stored.progress_tx.send_replace(progress);
            let progress_rx = stored.progress_tx.subscribe();
            let events_rx = stored.events_tx.subscribe();
            let initial_snapshot = stored.to_task(history_length, None);
            let turn_seq = stored.turn_seq;
            let context_id = stored.context_id.clone();

            self.record_idempotency(
                &mut inner,
                idem_key,
                IdempotencyRecord::Task(task_id.clone()),
            );

            return Ok(TurnPreparation::Prepared(Box::new(PreparedTurn {
                task_id: task_id.clone(),
                context_id,
                turn_seq,
                initial_snapshot,
                history_for_executor,
                events_rx,
                progress_rx,
                cancel_rx,
                is_continuation: true,
            })));
        }

        caller.check_request_tenant(request_tenant, None)?;
        if inner.tasks.len() >= self.limits.max_tasks {
            return Err(A2aError::RateLimited {
                message: format!(
                    "task store reached maximum capacity of {} tasks",
                    self.limits.max_tasks
                ),
                retry_after_secs: Some(5),
            });
        }

        let task_id = TaskId::generate();
        let context_id = message
            .context_id
            .clone()
            .unwrap_or_else(ContextId::generate);
        let seq = Self::next_sequence(&mut inner);

        let mut push_configs = BTreeMap::new();
        if let Some(cfg) = initial_push_config {
            validate_push_config_url(&cfg.url)?;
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
        };
        let (progress_tx, progress_rx) = watch::channel(initial_progress);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let stored = StoredTask {
            owner_tenant: caller.tenant().cloned(),
            owner_principal: caller.principal().to_owned(),
            id: task_id.clone(),
            context_id: context_id.clone(),
            status: initial_status,
            updated_seq: seq,
            turn_seq: 1,
            has_emitted_update: false,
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
        self.record_idempotency(
            &mut inner,
            idem_key,
            IdempotencyRecord::Task(task_id.clone()),
        );

        Ok(TurnPreparation::Prepared(Box::new(PreparedTurn {
            task_id,
            context_id,
            turn_seq: 1,
            initial_snapshot,
            history_for_executor: Vec::new(),
            events_rx,
            progress_rx,
            cancel_rx,
            is_continuation: false,
        })))
    }

    /// Replace a provisional initial task with a direct-message idempotency record when an
    /// executor returns [`crate::runtime::ExecutionOutcome::DirectMessage`] without emitting task
    /// updates.
    pub(crate) fn finalize_direct_message(
        &self,
        caller: &CallerIdentity,
        message_id: &MessageId,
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
        let idem_key = IdempotencyKey {
            tenant: caller.tenant().cloned(),
            principal: caller.principal().to_owned(),
            message_id: message_id.clone(),
        };
        self.record_idempotency(
            &mut inner,
            idem_key,
            IdempotencyRecord::DirectMessage(direct_message.clone()),
        );
        Ok(true)
    }

    /// Remove a provisional task if initial execution errored before emitting any task updates.
    pub(crate) fn rollback_provisional_task(
        &self,
        caller: &CallerIdentity,
        message_id: &MessageId,
        provisional_task_id: &TaskId,
    ) {
        if let Ok(mut inner) = self.lock() {
            let can_remove = inner
                .tasks
                .get(provisional_task_id)
                .is_some_and(|stored| !stored.has_emitted_update && stored.turn_seq == 1);
            if can_remove {
                inner.tasks.remove(provisional_task_id);
                let idem_key = IdempotencyKey {
                    tenant: caller.tenant().cloned(),
                    principal: caller.principal().to_owned(),
                    message_id: message_id.clone(),
                };
                inner.idempotency.remove(&idem_key);
            }
        }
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
        });
        let push_configs: Vec<TaskPushNotificationConfig> =
            stored.push_configs.values().cloned().collect();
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
            if artifact.parts.len() > self.limits.max_parts_per_artifact {
                return Err(A2aError::payload_too_large(
                    "artifact exceeds maximum permitted parts",
                    self.limits.max_parts_per_artifact,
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
        let _prev = stored.progress_tx.send_replace(TurnProgress {
            turn_seq: stored.turn_seq.max(turn_seq),
            state: stored.status.state,
            has_emitted_update: true,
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

pub(crate) fn validate_history_length(history_length: Option<i32>) -> Result<(), A2aError> {
    if let Some(len) = history_length {
        if len < 0 {
            return Err(A2aError::invalid_field(
                "historyLength",
                format!("Must be non-negative integer, got {len}"),
            ));
        }
    }
    Ok(())
}

fn apply_history_length(history: &[Message], history_length: Option<i32>) -> Option<Vec<Message>> {
    match history_length {
        Some(0) => None,
        Some(limit) if limit > 0 => {
            let take = usize::try_from(limit).unwrap_or(0);
            if history.is_empty() {
                None
            } else {
                let start = history.len().saturating_sub(take);
                Some(history.get(start..).unwrap_or(&[]).to_vec())
            }
        }
        _ => {
            if history.is_empty() {
                None
            } else {
                Some(history.to_vec())
            }
        }
    }
}

fn push_bounded_history(history: &mut Vec<Message>, msg: Message, max_len: usize) {
    if max_len == 0 {
        return;
    }
    if history.len() >= max_len {
        let excess = history.len().saturating_sub(max_len).saturating_add(1);
        history.drain(0..excess.min(history.len()));
    }
    history.push(msg);
}

pub(crate) fn validate_push_config_url(raw_url: &str) -> Result<(), A2aError> {
    let parsed = Url::parse(raw_url).map_err(|err| {
        A2aError::invalid_field("url", format!("invalid push notification URL: {err}"))
    })?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(A2aError::invalid_field(
            "url",
            "push notification URL must use http or https scheme",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(A2aError::invalid_field(
            "url",
            "push notification URL must include a host",
        ));
    }
    Ok(())
}
