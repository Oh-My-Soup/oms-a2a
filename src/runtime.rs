//! Stateful multi-tenant A2A v1.0.1 task runtime, caller identity scoping, `A2aExecutor` async
//! trait, bounded event-stream store, pagination, and cancellation propagation.

pub mod auth;
pub mod engine;
pub mod executor;
pub mod store;
pub mod store_query;
pub(crate) mod store_types;

pub use auth::{CallerIdentity, MAX_AUTH_SCHEME_BYTES, MAX_CALLER_SCOPES, MAX_PRINCIPAL_BYTES};
pub use engine::TaskRuntime;
pub use executor::{
    A2aExecutor, CancellationHandle, ExecutionContext, ExecutionOutcome, TaskEventSink, TaskStream,
};
pub use store::{
    DEFAULT_LIST_TASKS_PAGE_SIZE, MAX_LIST_TASKS_PAGE_SIZE, MIN_LIST_TASKS_PAGE_SIZE,
    PushNotificationSink, RuntimeLimits, TaskStore,
};
