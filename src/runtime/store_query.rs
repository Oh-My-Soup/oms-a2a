//! Query, cursor-paginated `ListTasks`, subscription snapshot, cancellation, and push
//! notification CRUD operations on [`TaskStore`].

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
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
            StoredTask, TaskStore, TurnProgress, validate_history_length, validate_push_config_url,
        },
    },
};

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
            &stored.owner_principal,
        )?;
        Ok(stored.to_task(request.history_length, None))
    }

    /// List authorized tasks with cursor-based pagination and descending timestamp sort
    /// (`ListTasks`, Section 3.1.4 & Section 13.1).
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
        let cursor = match request.page_token.as_deref() {
            None | Some("") => None,
            Some(raw) => match ListTasksCursor::decode(raw) {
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

        let include_artifacts = request.include_artifacts.unwrap_or(false);
        let status_filter = request
            .status
            .filter(|state| *state != TaskState::Unspecified);

        let inner = self.lock()?;
        // Section 13.1: enforce caller authorization scoping FIRST before any filter or count.
        let mut authorized: Vec<&StoredTask> = inner
            .tasks
            .values()
            .filter(|stored| {
                stored.owner_tenant.as_ref() == caller.tenant()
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
                .encode()?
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

    /// Signal cancellation and transition an authorized cancelable task to `TASK_STATE_CANCELED`.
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
        });
        let push_configs: Vec<TaskPushNotificationConfig> =
            stored.push_configs.values().cloned().collect();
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
        validate_push_config_url(&config.url)?;

        let mut inner = self.lock()?;
        let Some(stored) = inner.tasks.get_mut(&task_id) else {
            return Err(A2aError::task_not_found(task_id.as_str()));
        };
        caller.authorize_task_owner(
            &task_id,
            stored.owner_tenant.as_ref(),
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
        stored.push_configs.insert(config_id, config.clone());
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
    fn encode(&self) -> Result<String, A2aError> {
        let json = serde_json::to_vec(self).map_err(|err| A2aError::Internal {
            message: format!("failed encoding ListTasks cursor: {err}"),
        })?;
        Ok(URL_SAFE_NO_PAD.encode(json))
    }

    fn decode(token: &str) -> Result<Self, String> {
        if token.len() > 1_024 {
            return Err("pageToken exceeds maximum permitted length".to_owned());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_err| "malformed base64url pageToken".to_owned())?;
        serde_json::from_slice(&bytes).map_err(|_err| "malformed JSON pageToken".to_owned())
    }
}
