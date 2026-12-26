//! Query, HMAC-authenticated opaque cursor-paginated `ListTasks`, subscription snapshot,
//! cancellation, and push notification CRUD operations on [`TaskStore`].

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::sync::broadcast;

use crate::{
    error::{A2aError, FieldViolation},
    model::{
        DeleteTaskPushNotificationConfigRequest, GetTaskPushNotificationConfigRequest,
        GetTaskRequest, ListTaskPushNotificationConfigsRequest,
        ListTaskPushNotificationConfigsResponse, ListTasksRequest, ListTasksResponse, MetadataMap,
        PushConfigId, StreamResponse, Task, TaskId, TaskPushNotificationConfig, TaskState,
        TaskStatus, TaskStatusUpdateEvent, TenantId,
    },
    runtime::{
        auth::CallerIdentity,
        store::{
            DEFAULT_LIST_TASKS_PAGE_SIZE, MAX_LIST_TASKS_PAGE_SIZE, MIN_LIST_TASKS_PAGE_SIZE,
            StoredTask, TaskStore, TurnProgress, validate_history_length,
        },
    },
};

/// Nonce size (in bytes) prepended to opaque encrypted+MACed `ListTasks` pagination tokens.
const CURSOR_NONCE_LEN: usize = 12;

/// HMAC-SHA256 authentication tag size (in bytes) appended to `ListTasks` pagination tokens.
const CURSOR_TAG_LEN: usize = 32;

impl TaskStore {
    /// Retrieve an authorized task (`GetTask`, Section 3.1.3).
    pub fn get_task(
        &self,
        caller: &CallerIdentity,
        request: &GetTaskRequest,
    ) -> Result<Task, A2aError> {
        validate_history_length(request.history_length)?;
        caller.check_request_tenant(request.tenant.as_ref(), Some(&request.id))?;
        let inner = self.lock()?;
        let Some(stored) = inner.tasks.get(&request.id) else {
            return Err(A2aError::task_not_found(request.id.as_str()));
        };
        caller.authorize_task_owner(
            &request.id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;
        Ok(stored.to_task(request.history_length, None))
    }

    /// List authorized tasks with opaque, HMAC-authenticated cursor pagination and descending
    /// timestamp sort (`ListTasks`, Section 3.1.4 & Section 13.1).
    pub fn list_tasks(
        &self,
        caller: &CallerIdentity,
        request: &ListTasksRequest,
    ) -> Result<ListTasksResponse, A2aError> {
        caller.check_request_tenant(request.tenant.as_ref(), None)?;

        let mut violations = Vec::new();
        let page_size = match request.page_size {
            None => DEFAULT_LIST_TASKS_PAGE_SIZE,
            Some(size) if (MIN_LIST_TASKS_PAGE_SIZE..=MAX_LIST_TASKS_PAGE_SIZE).contains(&size) => {
                size
            }
            Some(bad) => {
                violations.push(FieldViolation::new(
                    "pageSize",
                    format!(
                        "Must be between {MIN_LIST_TASKS_PAGE_SIZE} and {MAX_LIST_TASKS_PAGE_SIZE} inclusive, got {bad}"
                    ),
                ));
                DEFAULT_LIST_TASKS_PAGE_SIZE
            }
        };
        if let Some(len) = request.history_length {
            if len < 0 {
                violations.push(FieldViolation::new(
                    "historyLength",
                    format!("Must be non-negative integer, got {len}"),
                ));
            }
        }
        let scope_context = cursor_binding_context(caller, request);
        let cursor = match request.page_token.as_deref() {
            None | Some("") => None,
            Some(raw) => match ListTasksCursor::decode(raw, &self.cursor_mac_key, &scope_context) {
                Ok(parsed) => Some(parsed),
                Err(reason) => {
                    violations.push(FieldViolation::new("pageToken", reason));
                    None
                }
            },
        };
        if !violations.is_empty() {
            return Err(A2aError::invalid_params("Invalid parameters", violations));
        }

        // Anonymous callers never enumerate tasks across requests.
        if !caller.is_authenticated() {
            return Ok(ListTasksResponse {
                tasks: Vec::new(),
                next_page_token: String::new(),
                page_size,
                total_size: 0,
            });
        }

        let include_artifacts = request.include_artifacts.unwrap_or(false);
        let status_filter = request
            .status
            .filter(|state| *state != TaskState::Unspecified);
        let caller_scheme = caller.normalized_auth_scheme();

        let inner = self.lock()?;
        // Section 13.1: enforce caller + scheme + tenant scoping FIRST before any filter or count.
        let mut authorized: Vec<&StoredTask> = inner
            .tasks
            .values()
            .filter(|stored| {
                stored.owner_tenant.as_ref() == caller.tenant()
                    && stored.owner_auth_scheme == caller_scheme
                    && stored.owner_principal == caller.principal()
            })
            .filter(|stored| {
                request
                    .context_id
                    .as_ref()
                    .is_none_or(|cid| &stored.context_id == cid)
            })
            .filter(|stored| status_filter.is_none_or(|st| stored.status.state == st))
            .filter(|stored| {
                request
                    .status_timestamp_after
                    .is_none_or(|after| stored.status_timestamp() >= after)
            })
            .collect();

        // Sort descending by (status_timestamp, updated_seq, task_id) for deterministic pagination.
        authorized.sort_by(|lhs, rhs| {
            let lhs_key = (lhs.status_timestamp(), lhs.updated_seq, lhs.id.as_str());
            let rhs_key = (rhs.status_timestamp(), rhs.updated_seq, rhs.id.as_str());
            rhs_key.cmp(&lhs_key)
        });

        let total_size = i32::try_from(authorized.len()).unwrap_or(i32::MAX);
        let page_limit = usize::try_from(page_size).unwrap_or(50);

        let after_cursor: Vec<&StoredTask> = match &cursor {
            None => authorized,
            Some(cur) => authorized
                .into_iter()
                .filter(|stored| {
                    let item_key = (
                        stored.status_timestamp().seconds(),
                        stored.status_timestamp().nanos(),
                        stored.updated_seq,
                        stored.id.as_str(),
                    );
                    let cur_key = (cur.ts_sec, cur.ts_nanos, cur.seq, cur.id.as_str());
                    item_key < cur_key
                })
                .collect(),
        };

        let has_more = after_cursor.len() > page_limit;
        let page_slice = if after_cursor.len() > page_limit {
            after_cursor.get(..page_limit).unwrap_or(&[])
        } else {
            after_cursor.as_slice()
        };

        let next_page_token = if has_more {
            if let Some(last) = page_slice.last() {
                let ts = last.status_timestamp();
                ListTasksCursor {
                    ts_sec: ts.seconds(),
                    ts_nanos: ts.nanos(),
                    seq: last.updated_seq,
                    id: last.id.as_str().to_owned(),
                }
                .encode(&self.cursor_mac_key, &scope_context)?
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let tasks = page_slice
            .iter()
            .map(|stored| stored.to_task(request.history_length, Some(include_artifacts)))
            .collect();

        Ok(ListTasksResponse {
            tasks,
            next_page_token,
            page_size,
            total_size,
        })
    }

    /// Atomically authorize, verify non-terminal state, snapshot the current task, and subscribe
    /// to live updates (`SubscribeToTask`, Section 3.1.6).
    pub(crate) fn subscribe_to_task(
        &self,
        caller: &CallerIdentity,
        request_tenant: Option<&TenantId>,
        task_id: &TaskId,
    ) -> Result<(Task, broadcast::Receiver<StreamResponse>), A2aError> {
        caller.check_request_tenant(request_tenant, Some(task_id))?;
        let inner = self.lock()?;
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
                "cannot subscribe to task in terminal state {}",
                stored.status.state
            )));
        }
        let snapshot = stored.to_task(None, None);
        let receiver = stored.events_tx.subscribe();
        Ok((snapshot, receiver))
    }

    /// Signal cancellation and transition an authorized cancelable task to `TASK_STATE_CANCELED`,
    /// scrubbing stored push notification credentials after dispatching the final terminal event.
    pub(crate) fn cancel_task(
        &self,
        caller: &CallerIdentity,
        request_tenant: Option<&TenantId>,
        task_id: &TaskId,
        metadata: Option<MetadataMap>,
    ) -> Result<Task, A2aError> {
        caller.check_request_tenant(request_tenant, Some(task_id))?;
        let mut inner = self.lock()?;
        let seq = Self::next_sequence(&mut inner);
        let Some(stored) = inner.tasks.get_mut(task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };
        caller.authorize_task_owner(
            task_id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;
        if !stored.status.state.is_cancelable() {
            return Err(A2aError::task_not_cancelable(
                task_id.as_str(),
                stored.status.state.as_proto_name(),
            ));
        }

        let _prev = stored.cancel_tx.send_replace(true);
        let canceled_status = TaskStatus::now(TaskState::Canceled, None);
        stored.status = canceled_status.clone();
        stored.updated_seq = seq;
        stored.has_emitted_update = true;
        stored.has_emitted_status_update = true;

        let event = TaskStatusUpdateEvent {
            task_id: stored.id.clone(),
            context_id: stored.context_id.clone(),
            status: canceled_status,
            metadata,
        };
        let stream_event = StreamResponse::StatusUpdate(event);
        drop(stored.events_tx.send(stream_event.clone()));
        let _prev = stored.progress_tx.send_replace(TurnProgress {
            turn_seq: stored.turn_seq,
            state: TaskState::Canceled,
            has_emitted_update: true,
            has_emitted_status_update: true,
            active_execution: stored.active_execution,
        });
        let push_configs: Vec<TaskPushNotificationConfig> =
            stored.push_configs.values().cloned().collect();
        stored.scrub_push_credentials();
        let snapshot = stored.to_task(None, None);
        drop(inner);
        self.dispatch_push_event(push_configs, stream_event);

        Ok(snapshot)
    }

    /// Create or replace a push notification configuration on an authorized task (Section 3.1.7).
    pub fn create_push_config(
        &self,
        caller: &CallerIdentity,
        mut config: TaskPushNotificationConfig,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        let task_id = config.task_id.clone().ok_or_else(|| {
            A2aError::invalid_field(
                "taskId",
                "TaskPushNotificationConfig.taskId is required when creating a push config",
            )
        })?;
        caller.check_request_tenant(config.tenant.as_ref(), Some(&task_id))?;
        self.validate_push_config_url(&config.url)?;

        let mut inner = self.lock()?;
        let Some(stored) = inner.tasks.get_mut(&task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };
        caller.authorize_task_owner(
            &task_id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;

        let config_id = config.id.clone().unwrap_or_else(PushConfigId::generate);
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

        config.id = Some(config_id.clone());
        config.task_id = Some(task_id);
        config.tenant = caller.tenant().cloned();
        let mut persisted = config.clone();
        if stored.status.state.is_terminal() {
            // Never retain webhook credentials on a task that has already terminated.
            persisted.token = None;
            persisted.authentication = None;
        }
        stored.push_configs.insert(config_id, persisted);
        Ok(config)
    }

    /// Get a single push notification configuration on an authorized task (Section 3.1.8).
    pub fn get_push_config(
        &self,
        caller: &CallerIdentity,
        request: &GetTaskPushNotificationConfigRequest,
    ) -> Result<TaskPushNotificationConfig, A2aError> {
        caller.check_request_tenant(request.tenant.as_ref(), Some(&request.task_id))?;
        let inner = self.lock()?;
        let Some(stored) = inner.tasks.get(&request.task_id) else {
            return Err(A2aError::task_not_found(request.task_id.as_str()));
        };
        caller.authorize_task_owner(
            &request.task_id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;
        stored
            .push_configs
            .get(&request.id)
            .cloned()
            .ok_or_else(|| A2aError::task_not_found(request.task_id.as_str()))
    }

    /// List all push notification configurations on an authorized task (Section 3.1.9).
    pub fn list_push_configs(
        &self,
        caller: &CallerIdentity,
        request: &ListTaskPushNotificationConfigsRequest,
    ) -> Result<ListTaskPushNotificationConfigsResponse, A2aError> {
        caller.check_request_tenant(request.tenant.as_ref(), Some(&request.task_id))?;
        let page_size = match request.page_size {
            None => DEFAULT_LIST_TASKS_PAGE_SIZE,
            Some(size) if (MIN_LIST_TASKS_PAGE_SIZE..=MAX_LIST_TASKS_PAGE_SIZE).contains(&size) => {
                size
            }
            Some(bad) => {
                return Err(A2aError::invalid_field(
                    "pageSize",
                    format!(
                        "Must be between {MIN_LIST_TASKS_PAGE_SIZE} and {MAX_LIST_TASKS_PAGE_SIZE} inclusive, got {bad}"
                    ),
                ));
            }
        };

        let inner = self.lock()?;
        let Some(stored) = inner.tasks.get(&request.task_id) else {
            return Err(A2aError::task_not_found(request.task_id.as_str()));
        };
        caller.authorize_task_owner(
            &request.task_id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;

        let all: Vec<TaskPushNotificationConfig> = match request.page_token.as_deref() {
            None | Some("") => stored.push_configs.values().cloned().collect(),
            Some(after_id) => stored
                .push_configs
                .iter()
                .filter(|(cid, _)| cid.as_str() > after_id)
                .map(|(_, cfg)| cfg.clone())
                .collect(),
        };

        let limit = usize::try_from(page_size).unwrap_or(50);
        let has_more = all.len() > limit;
        let configs: Vec<TaskPushNotificationConfig> = all.into_iter().take(limit).collect();
        let next_page_token = if has_more {
            configs
                .last()
                .and_then(|cfg| cfg.id.as_ref())
                .map_or_else(String::new, |cid| cid.as_str().to_owned())
        } else {
            String::new()
        };

        Ok(ListTaskPushNotificationConfigsResponse {
            configs,
            next_page_token,
        })
    }

    /// Idempotently delete a push notification configuration on an authorized task (Section 3.1.10).
    pub fn delete_push_config(
        &self,
        caller: &CallerIdentity,
        request: &DeleteTaskPushNotificationConfigRequest,
    ) -> Result<(), A2aError> {
        caller.check_request_tenant(request.tenant.as_ref(), Some(&request.task_id))?;
        let mut inner = self.lock()?;
        let Some(stored) = inner.tasks.get_mut(&request.task_id) else {
            return Err(A2aError::task_not_found(request.task_id.as_str()));
        };
        caller.authorize_task_owner(
            &request.task_id,
            stored.owner_tenant.as_ref(),
            &stored.owner_auth_scheme,
            &stored.owner_principal,
        )?;
        stored.push_configs.remove(&request.id);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ListTasksCursor {
    ts_sec: i64,
    ts_nanos: i32,
    seq: u64,
    id: String,
}

impl ListTasksCursor {
    /// Encode as an opaque, stream-masked, HMAC-SHA256-authenticated token bound to `context`
    /// (preventing plaintext `seq` leakage, cursor forgery, and cross-caller replay).
    fn encode(&self, mac_key: &[u8; 32], context: &[u8]) -> Result<String, A2aError> {
        let plaintext = serde_json::to_vec(self).map_err(|err| A2aError::Internal {
            message: format!("failed encoding ListTasks cursor: {err}"),
        })?;
        let mut nonce = [0_u8; CURSOR_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let ciphertext = xor_cursor_stream(&plaintext, mac_key, &nonce);
        let tag = compute_cursor_mac(mac_key, &nonce, &ciphertext, context);

        let total_cap = CURSOR_NONCE_LEN
            .saturating_add(ciphertext.len())
            .saturating_add(CURSOR_TAG_LEN);
        let mut token_bytes = Vec::with_capacity(total_cap);
        token_bytes.extend_from_slice(&nonce);
        token_bytes.extend_from_slice(&ciphertext);
        token_bytes.extend_from_slice(&tag);
        Ok(URL_SAFE_NO_PAD.encode(token_bytes))
    }

    fn decode(token: &str, mac_key: &[u8; 32], context: &[u8]) -> Result<Self, String> {
        if token.len() > 1_024 {
            return Err("pageToken exceeds maximum permitted length".to_owned());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_err| "malformed base64url pageToken".to_owned())?;
        let min_len = CURSOR_NONCE_LEN
            .saturating_add(CURSOR_TAG_LEN)
            .saturating_add(2);
        if bytes.len() < min_len {
            return Err("invalid or truncated pageToken".to_owned());
        }
        let nonce_slice = bytes
            .get(..CURSOR_NONCE_LEN)
            .ok_or_else(|| "invalid pageToken nonce".to_owned())?;
        let nonce: [u8; CURSOR_NONCE_LEN] = nonce_slice
            .try_into()
            .map_err(|_| "invalid pageToken nonce".to_owned())?;
        let tag_start = bytes.len().saturating_sub(CURSOR_TAG_LEN);
        let ciphertext = bytes
            .get(CURSOR_NONCE_LEN..tag_start)
            .ok_or_else(|| "invalid pageToken payload".to_owned())?;
        let provided_tag = bytes
            .get(tag_start..)
            .ok_or_else(|| "invalid pageToken tag".to_owned())?;

        let expected_tag = compute_cursor_mac(mac_key, &nonce, ciphertext, context);
        if !bool::from(provided_tag.ct_eq(&expected_tag)) {
            return Err("invalid or tampered pageToken".to_owned());
        }

        let plaintext = xor_cursor_stream(ciphertext, mac_key, &nonce);
        serde_json::from_slice(&plaintext).map_err(|_err| "malformed pageToken payload".to_owned())
    }
}

fn cursor_binding_context(caller: &CallerIdentity, request: &ListTasksRequest) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-a2a-list-tasks-cursor-v1\0");
    if let Some(tenant) = caller.tenant() {
        hasher.update(tenant.as_str().as_bytes());
    }
    hasher.update([0]);
    hasher.update(caller.normalized_auth_scheme().as_bytes());
    hasher.update([0]);
    hasher.update(caller.principal().as_bytes());
    hasher.update([0]);
    if let Some(cid) = &request.context_id {
        hasher.update(cid.as_str().as_bytes());
    }
    hasher.update([0]);
    if let Some(st) = request.status.filter(|val| *val != TaskState::Unspecified) {
        hasher.update(st.as_proto_name().as_bytes());
    }
    hasher.update([0]);
    if let Some(after) = request.status_timestamp_after {
        hasher.update(after.seconds().to_be_bytes());
        hasher.update(after.nanos().to_be_bytes());
    }
    hasher.finalize().to_vec()
}

fn xor_cursor_stream(input: &[u8], key: &[u8; 32], nonce: &[u8; CURSOR_NONCE_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut block_idx: u32 = 0;
    for chunk in input.chunks(32) {
        let mut hasher = Sha256::new();
        hasher.update(b"oms-a2a-cursor-mask\0");
        hasher.update(key);
        hasher.update(nonce);
        hasher.update(block_idx.to_be_bytes());
        let mask = hasher.finalize();
        for (idx, byte) in chunk.iter().enumerate() {
            let mask_byte = mask.get(idx).copied().unwrap_or(0);
            out.push(byte ^ mask_byte);
        }
        block_idx = block_idx.saturating_add(1);
    }
    out
}

/// RFC 2104 HMAC-SHA256 implemented over `sha2::Sha256`.
fn compute_cursor_mac(
    key: &[u8; 32],
    nonce: &[u8; CURSOR_NONCE_LEN],
    ciphertext: &[u8],
    context: &[u8],
) -> [u8; 32] {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for (idx, key_byte) in key.iter().enumerate() {
        if let Some(slot) = ipad.get_mut(idx) {
            *slot ^= *key_byte;
        }
        if let Some(slot) = opad.get_mut(idx) {
            *slot ^= *key_byte;
        }
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(nonce);
    inner.update(ciphertext);
    inner.update(context);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}
