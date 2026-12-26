//! `A2aExecutor` async trait, execution context, cancellation handle, event sink, and live
//! `TaskStream` abstraction with bounded idle deadlines for plugging OMS agents or bridges into
//! the A2A runtime.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::sync::{broadcast, oneshot, watch};

use crate::{
    error::A2aError,
    model::{
        Artifact, ContextId, Message, MetadataMap, SendMessageConfiguration, StreamResponse, Task,
        TaskArtifactUpdateEvent, TaskId, TaskState, TaskStatusUpdateEvent,
    },
    runtime::{auth::CallerIdentity, store::TaskStore},
};

/// Cooperative cancellation handle delivered to an [`A2aExecutor`] invocation.
#[derive(Debug, Clone)]
pub struct CancellationHandle {
    receiver: watch::Receiver<bool>,
}

impl CancellationHandle {
    pub(crate) const fn new(receiver: watch::Receiver<bool>) -> Self {
        Self { receiver }
    }

    /// Returns `true` if cancellation has been requested for this task.
    pub fn is_canceled(&self) -> bool {
        *self.receiver.borrow()
    }

    /// Asynchronously waits until cancellation is triggered (or the runtime drops the task).
    pub async fn cancelled(&mut self) {
        if *self.receiver.borrow() {
            return;
        }
        while self.receiver.changed().await.is_ok() {
            if *self.receiver.borrow() {
                return;
            }
        }
    }
}

/// Execution context passed to [`A2aExecutor::execute`].
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    /// Authenticated caller identity that initiated or continued the task.
    pub caller: CallerIdentity,
    /// Task identifier allocated for this interaction.
    pub task_id: TaskId,
    /// Conversation/session context identifier.
    pub context_id: ContextId,
    /// Incoming message for the current turn.
    pub message: Message,
    /// Prior task history messages available to the executor.
    pub history: Vec<Message>,
    /// Optional send configuration provided by the client.
    pub configuration: Option<SendMessageConfiguration>,
    /// Optional request metadata provided by the client.
    pub metadata: Option<MetadataMap>,
    /// Cooperative cancellation token triggered by `CancelTask`.
    pub cancellation: CancellationHandle,
    /// `true` when continuing an existing non-terminal task (e.g. after `INPUT_REQUIRED` or
    /// `AUTH_REQUIRED`).
    pub is_continuation: bool,
}

/// Outcome returned by [`A2aExecutor::execute`].
#[derive(Debug, Clone, PartialEq)]
pub enum ExecutionOutcome {
    /// Return a direct [`Message`] response without tracking a stateful [`Task`].
    ///
    /// Only valid on an initial turn where no task status/artifact updates were emitted.
    DirectMessage(Message),
    /// Task execution was driven via [`TaskEventSink`] status and artifact updates.
    TaskUpdated,
}

/// Event emission handle allowing an [`A2aExecutor`] to publish status transitions and streaming
/// artifact chunks into the runtime store and all live subscribers.
#[derive(Clone)]
pub struct TaskEventSink {
    store: Arc<TaskStore>,
    task_id: TaskId,
    turn_seq: u64,
}

impl TaskEventSink {
    pub(crate) const fn new(store: Arc<TaskStore>, task_id: TaskId, turn_seq: u64) -> Self {
        Self {
            store,
            task_id,
            turn_seq,
        }
    }

    /// Transition the task to `state` with an optional status [`Message`] and metadata, recording
    /// a UTC timestamp and broadcasting a [`TaskStatusUpdateEvent`] to all live subscribers.
    pub fn update_status(
        &self,
        state: TaskState,
        message: Option<Message>,
        metadata: Option<MetadataMap>,
    ) -> Result<TaskStatusUpdateEvent, A2aError> {
        self.store
            .apply_status_update(&self.task_id, self.turn_seq, state, message, metadata)
    }

    /// Publish an [`Artifact`] or incremental artifact chunk (`append`, `last_chunk`), updating
    /// stored task artifacts and broadcasting a [`TaskArtifactUpdateEvent`] to all live
    /// subscribers.
    pub fn emit_artifact(
        &self,
        artifact: Artifact,
        append: bool,
        last_chunk: bool,
        metadata: Option<MetadataMap>,
    ) -> Result<TaskArtifactUpdateEvent, A2aError> {
        self.store.apply_artifact_update(
            &self.task_id,
            self.turn_seq,
            artifact,
            append,
            last_chunk,
            metadata,
        )
    }

    /// Snapshot the current task state as persisted in the store.
    pub fn current_task(&self) -> Result<Task, A2aError> {
        self.store.snapshot_task_internal(&self.task_id)
    }
}

/// Async trait implemented by OMS agents, `oms-mesh` bridges, or custom agent backends plugged
/// into [`crate::runtime::TaskRuntime`].
#[async_trait]
pub trait A2aExecutor: Send + Sync + 'static {
    /// Execute one turn for an A2A message or task continuation.
    ///
    /// Implementations may drive multi-turn (`TASK_STATE_INPUT_REQUIRED`), in-task authorization
    /// (`TASK_STATE_AUTH_REQUIRED`), streaming artifact chunks (`append`, `last_chunk`), or
    /// return [`ExecutionOutcome::DirectMessage`] for stateless replies.
    async fn execute(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError>;

    /// Optional notification hook invoked when `CancelTask` cancels an active task.
    async fn on_cancel(&self, _task_id: &TaskId, _caller: &CallerIdentity) -> Result<(), A2aError> {
        Ok(())
    }
}

/// Initial resolution signal for a freshly created `SendStreamingMessage` stream.
pub(crate) enum InitialStreamResolution {
    /// Executor replied with a direct message without tracking a task.
    DirectMessage(Box<Message>),
    /// Executor finished updating the task; contains the latest task snapshot in case no events
    /// were broadcast.
    TaskFinished(Box<Task>),
    /// Executor returned an error (or panicked) before emitting any task events.
    Failed(A2aError),
}

enum StreamPhase {
    /// Waiting to see whether a brand-new `SendStreamingMessage` resolves to a single `Message`
    /// or begins a `Task` lifecycle stream.
    PendingInitial {
        initial_task: Box<Task>,
        resolution_rx: oneshot::Receiver<InitialStreamResolution>,
        events_rx: broadcast::Receiver<StreamResponse>,
    },
    /// Yield an already-buffered event before continuing live broadcast reception.
    EmitBuffered {
        buffered: Box<StreamResponse>,
        events_rx: broadcast::Receiver<StreamResponse>,
        close_after_buffered: bool,
    },
    /// Streaming live `StreamResponse` events from the task's broadcast channel.
    Live {
        events_rx: broadcast::Receiver<StreamResponse>,
    },
    /// Stream has reached a terminal state or completed its single-message response.
    Closed,
}

/// Live event stream returned by `SendStreamingMessage` and `SubscribeToTask`.
///
/// Guarantees:
/// - For a message-only response, emits exactly one `StreamResponse::Message` and closes.
/// - For a task stream, emits an initial `StreamResponse::Task` snapshot first, followed in exact
///   order by every `TaskStatusUpdateEvent` and `TaskArtifactUpdateEvent`, closing automatically
///   once a terminal state (`COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`) is delivered.
/// - Enforces a bounded idle deadline (`stream_idle_timeout`) so abandoned or stalled tasks do not
///   hold open streaming responses indefinitely (`CS-37`).
pub struct TaskStream {
    phase: StreamPhase,
    idle_timeout: Duration,
}

impl TaskStream {
    pub(crate) fn from_subscription(
        initial_snapshot: Task,
        events_rx: broadcast::Receiver<StreamResponse>,
        idle_timeout: Duration,
    ) -> Self {
        let close_after = initial_snapshot.status.state.is_terminal();
        Self {
            phase: StreamPhase::EmitBuffered {
                buffered: Box::new(StreamResponse::Task(initial_snapshot)),
                events_rx,
                close_after_buffered: close_after,
            },
            idle_timeout,
        }
    }

    pub(crate) fn from_new_streaming_turn(
        initial_task: Task,
        resolution_rx: oneshot::Receiver<InitialStreamResolution>,
        events_rx: broadcast::Receiver<StreamResponse>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            phase: StreamPhase::PendingInitial {
                initial_task: Box::new(initial_task),
                resolution_rx,
                events_rx,
            },
            idle_timeout,
        }
    }

    pub(crate) fn single_message(message: Message, idle_timeout: Duration) -> Self {
        let (_tx, rx) = broadcast::channel(1);
        Self {
            phase: StreamPhase::EmitBuffered {
                buffered: Box::new(StreamResponse::Message(message)),
                events_rx: rx,
                close_after_buffered: true,
            },
            idle_timeout,
        }
    }

    /// Receive the next [`StreamResponse`] item, returning `Ok(None)` when the stream closes
    /// cleanly.
    pub async fn next_event(&mut self) -> Result<Option<StreamResponse>, A2aError> {
        let current = std::mem::replace(&mut self.phase, StreamPhase::Closed);
        let idle = self.idle_timeout;
        match current {
            StreamPhase::Closed => Ok(None),
            StreamPhase::EmitBuffered {
                buffered,
                events_rx,
                close_after_buffered,
            } => {
                let event = *buffered;
                if close_after_buffered || is_terminal_stream_event(&event) {
                    self.phase = StreamPhase::Closed;
                } else {
                    self.phase = StreamPhase::Live { events_rx };
                }
                Ok(Some(event))
            }
            StreamPhase::PendingInitial {
                initial_task,
                mut resolution_rx,
                mut events_rx,
            } => {
                let wait_res = tokio::time::timeout(idle, async {
                    tokio::select! {
                        biased;
                        event_res = events_rx.recv() => PendingSelect::Event(Box::new(event_res)),
                        res = &mut resolution_rx => PendingSelect::Resolution(res),
                    }
                })
                .await;

                match wait_res {
                    Err(_elapsed) => {
                        self.phase = StreamPhase::Closed;
                        Err(A2aError::Internal {
                            message: "task stream timed out waiting for initial event".to_owned(),
                        })
                    }
                    Ok(PendingSelect::Event(boxed_res)) => match *boxed_res {
                        Ok(first_event) => {
                            let close_after = is_terminal_stream_event(&first_event);
                            self.phase = StreamPhase::EmitBuffered {
                                buffered: Box::new(first_event),
                                events_rx,
                                close_after_buffered: close_after,
                            };
                            Ok(Some(StreamResponse::Task(*initial_task)))
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            self.phase = StreamPhase::Closed;
                            Err(A2aError::Internal {
                                message: format!("task stream lagged and dropped {skipped} events"),
                            })
                        }
                        Err(broadcast::error::RecvError::Closed) => match resolution_rx.await {
                            Ok(InitialStreamResolution::DirectMessage(msg)) => {
                                self.phase = StreamPhase::Closed;
                                Ok(Some(StreamResponse::Message(*msg)))
                            }
                            Ok(InitialStreamResolution::TaskFinished(latest_task)) => {
                                self.phase = StreamPhase::Closed;
                                Ok(Some(StreamResponse::Task(*latest_task)))
                            }
                            Ok(InitialStreamResolution::Failed(err)) => {
                                self.phase = StreamPhase::Closed;
                                Err(err)
                            }
                            Err(_) => {
                                self.phase = StreamPhase::Closed;
                                Err(A2aError::Internal {
                                    message: "executor terminated unexpectedly before emitting stream events".to_owned(),
                                })
                            }
                        },
                    },
                    Ok(PendingSelect::Resolution(res)) => match res {
                        Ok(InitialStreamResolution::DirectMessage(msg)) => {
                            self.phase = StreamPhase::Closed;
                            Ok(Some(StreamResponse::Message(*msg)))
                        }
                        Ok(InitialStreamResolution::TaskFinished(latest_task)) => {
                            if let Ok(first_event) = events_rx.try_recv() {
                                let close_after = is_terminal_stream_event(&first_event);
                                self.phase = StreamPhase::EmitBuffered {
                                    buffered: Box::new(first_event),
                                    events_rx,
                                    close_after_buffered: close_after,
                                };
                                Ok(Some(StreamResponse::Task(*initial_task)))
                            } else {
                                if latest_task.status.state.is_terminal() {
                                    self.phase = StreamPhase::Closed;
                                } else {
                                    self.phase = StreamPhase::Live { events_rx };
                                }
                                Ok(Some(StreamResponse::Task(*latest_task)))
                            }
                        }
                        Ok(InitialStreamResolution::Failed(err)) => {
                            self.phase = StreamPhase::Closed;
                            Err(err)
                        }
                        Err(_) => {
                            self.phase = StreamPhase::Closed;
                            Err(A2aError::Internal {
                                message: "executor terminated unexpectedly before resolving stream"
                                    .to_owned(),
                            })
                        }
                    },
                }
            }
            StreamPhase::Live { mut events_rx } => {
                let recv_res = tokio::time::timeout(idle, events_rx.recv()).await;
                match recv_res {
                    Err(_elapsed) => {
                        self.phase = StreamPhase::Closed;
                        Err(A2aError::Internal {
                            message: "task stream timed out waiting for next event".to_owned(),
                        })
                    }
                    Ok(Ok(event)) => {
                        if is_terminal_stream_event(&event) {
                            self.phase = StreamPhase::Closed;
                        } else {
                            self.phase = StreamPhase::Live { events_rx };
                        }
                        Ok(Some(event))
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                        self.phase = StreamPhase::Closed;
                        Err(A2aError::Internal {
                            message: format!("task stream lagged and dropped {skipped} events"),
                        })
                    }
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        self.phase = StreamPhase::Closed;
                        Ok(None)
                    }
                }
            }
        }
    }
}

enum PendingSelect {
    Event(Box<Result<StreamResponse, broadcast::error::RecvError>>),
    Resolution(Result<InitialStreamResolution, oneshot::error::RecvError>),
}

const fn is_terminal_stream_event(event: &StreamResponse) -> bool {
    match event {
        StreamResponse::Message(_) => true,
        StreamResponse::Task(task) => task.status.state.is_terminal(),
        StreamResponse::StatusUpdate(update) => update.status.state.is_terminal(),
        StreamResponse::ArtifactUpdate(_) => false,
    }
}
