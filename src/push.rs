//! SSRF-safe Push Notification webhook sender and hardened constant-time webhook receiver
//! (A2A Section 4.3 & Section 13.2).

pub mod receiver;
pub mod sender;

pub use receiver::{
    BoundPushReceiver, DEFAULT_MAX_DEDUPE_ENTRIES, DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    PushEventHandler, PushReceiverConfig, PushWebhookReceiver,
};
pub use sender::{
    DEFAULT_MAX_CONCURRENT_DELIVERIES, DEFAULT_WEBHOOK_TIMEOUT, DeliveryReceipt,
    HEADER_A2A_NOTIFICATION_TOKEN, MAX_WEBHOOK_RETRIES, MAX_WEBHOOK_TIMEOUT, MIN_WEBHOOK_TIMEOUT,
    PushSenderConfig, PushWebhookSender,
};
