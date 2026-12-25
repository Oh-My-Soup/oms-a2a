//! Core configuration, internal task storage structures, and pure helpers shared by
//! [`crate::runtime::store`] and [`crate::runtime::store_query`].

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use sha2::{Digest as _, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};

use crate::{
    error::A2aError,
    model::{
        Artifact, ContextId, Message, MetadataMap, PushConfigId, StreamResponse, Task, TaskId,
        TaskPushNotificationConfig, TaskState, TaskStatus, TenantId, Timestamp,
    },
    runtime::auth::CallerIdentity,
};

/// Default `ListTasks` page size when `pageSize` is omitted (A2A Section 3.1.4).
pub const DEFAULT_LIST_TASKS_PAGE_SIZE: i32 = 50;

/// Minimum valid `ListTasks` page size.
pub const MIN_LIST_TASKS_PAGE_SIZE: i32 = 1;

/// Maximum valid `ListTasks` page size.
pub const MAX_LIST_TASKS_PAGE_SIZE: i32 = 100;

/// Bounded capacity and timeout configuration for [`crate::runtime::TaskStore`] and
/// [`crate::runtime::TaskRuntime`] (`CS-37`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLimits {
    /// Maximum concurrent/retained tasks across all tenants.
    pub max_tasks: usize,
    /// Maximum retained tasks per individual tenant (prevents one tenant starving others).
    pub max_tasks_per_tenant: usize,
    /// Maximum concurrent executor invocations running across the runtime.
    pub max_concurrent_executions: usize,
    /// Maximum retained messages in any single task's history.
    pub max_history_per_task: usize,
    /// Maximum artifacts attached to a single task.
    pub max_artifacts_per_task: usize,
    /// Maximum parts accumulated inside a single artifact across replace or append chunks.
    pub max_parts_per_artifact: usize,
    /// Maximum push notification configs attached to a single task.
    pub max_push_configs_per_task: usize,
    /// Maximum retained `(tenant, auth_scheme, principal, messageId)` idempotency cache entries.
    pub max_idempotency_entries: usize,
    /// Capacity of each task's live `StreamResponse` broadcast ring buffer.
    pub stream_channel_capacity: usize,
    /// Maximum duration a blocking `SendMessage` waits for a terminal/interrupted state.
    pub blocking_wait_timeout: Duration,
    /// Maximum idle wait between consecutive events on a [`crate::runtime::TaskStream`].
    pub stream_idle_timeout: Duration,
    /// Maximum duration allowed for [`crate::runtime::A2aExecutor::on_cancel`] hooks.
    pub on_cancel_timeout: Duration,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_tasks: 10_000,
            max_tasks_per_tenant: 2_000,
            max_concurrent_executions: 256,
            max_history_per_task: 500,
            max_artifacts_per_task: 256,
            max_parts_per_artifact: 1_024,
            max_push_configs_per_task: 32,
            max_idempotency_entries: 10_000,
            stream_channel_capacity: 256,
            blocking_wait_timeout: Duration::from_secs(300),
            stream_idle_timeout: Duration::from_secs(300),
            on_cancel_timeout: Duration::from_secs(10),
        }
    }
}

/// Progress snapshot broadcast on each task's `watch` channel for blocking `SendMessage` waiters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TurnProgress {
    pub(crate) turn_seq: u64,
    pub(crate) state: TaskState,
    pub(crate) has_emitted_update: bool,
    pub(crate) has_emitted_status_update: bool,
    pub(crate) active_execution: bool,
}

pub(crate) struct StoredTask {
    pub(crate) owner_tenant: Option<TenantId>,
    pub(crate) owner_auth_scheme: String,
    pub(crate) owner_principal: String,
    pub(crate) id: TaskId,
    pub(crate) context_id: ContextId,
    pub(crate) status: TaskStatus,
    pub(crate) updated_seq: u64,
    pub(crate) turn_seq: u64,
    pub(crate) has_emitted_update: bool,
    pub(crate) has_emitted_status_update: bool,
    pub(crate) active_execution: bool,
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

    pub(crate) fn scrub_push_credentials(&mut self) {
        for cfg in self.push_configs.values_mut() {
            cfg.token = None;
            cfg.authentication = None;
        }
    }
}

/// Validated inputs for preparing a new or continuation turn under the store lock.
pub(crate) struct PrepareTurnParams<'a> {
    pub(crate) caller: &'a CallerIdentity,
    pub(crate) request_tenant: Option<&'a TenantId>,
    pub(crate) message: &'a Message,
    pub(crate) initial_push_config: Option<&'a TaskPushNotificationConfig>,
    pub(crate) metadata: Option<&'a MetadataMap>,
    pub(crate) history_length: Option<i32>,
    pub(crate) execution_semaphore: &'a Arc<Semaphore>,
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
    pub(crate) exec_permit: OwnedSemaphorePermit,
    pub(crate) is_continuation: bool,
}

/// Atomically captured idempotency replay payload preserving `history_length`, live stream
/// subscription, and blocking wait channel.
pub(crate) enum IdempotentReplay {
    DirectMessage(Box<Message>),
    Task {
        task_id: TaskId,
        snapshot: Box<Task>,
        progress_rx: watch::Receiver<TurnProgress>,
        events_rx: broadcast::Receiver<StreamResponse>,
    },
}

/// Result of checking idempotency and preparing a turn.
pub(crate) enum TurnPreparation {
    /// Duplicate `messageId` from the same authenticated caller/scheme/tenant with matching
    /// request fingerprint returning the prior response.
    IdempotentReplay(Box<IdempotentReplay>),
    /// Newly prepared turn ready for executor dispatch.
    Prepared(Box<PreparedTurn>),
}

/// Asynchronous hook notified whenever a task emits a status update, artifact update, or
/// cancellation and has one or more registered [`TaskPushNotificationConfig`] webhooks.
pub trait PushNotificationSink: Send + Sync + 'static {
    /// Enqueue webhook delivery for `event` across all `configs` (must be non-blocking).
    fn notify(&self, configs: Vec<TaskPushNotificationConfig>, event: StreamResponse);
}

pub(crate) fn compute_request_fingerprint(
    message: &Message,
    metadata: Option<&MetadataMap>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let msg_bytes = serde_json::to_vec(message).unwrap_or_default();
    hasher.update(u64::try_from(msg_bytes.len()).unwrap_or(0).to_be_bytes());
    hasher.update(&msg_bytes);
    if let Some(meta) = metadata {
        let meta_bytes = serde_json::to_vec(meta).unwrap_or_default();
        hasher.update(u64::try_from(meta_bytes.len()).unwrap_or(0).to_be_bytes());
        hasher.update(&meta_bytes);
    } else {
        hasher.update(0_u64.to_be_bytes());
    }
    hasher.finalize().into()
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

pub(crate) fn apply_history_length(
    history: &[Message],
    history_length: Option<i32>,
) -> Option<Vec<Message>> {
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

pub(crate) fn push_bounded_history(history: &mut Vec<Message>, msg: Message, max_len: usize) {
    if max_len == 0 {
        return;
    }
    if history.len() >= max_len {
        let excess = history.len().saturating_sub(max_len).saturating_add(1);
        history.drain(0..excess.min(history.len()));
    }
    history.push(msg);
}
