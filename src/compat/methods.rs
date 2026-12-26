//! Bidirectional A2A v0.3.0 <-> v1.0.1 JSON-RPC method mapping and `A2A-Version` protocol
//! negotiation (Section 3.6 & Appendix A).

use std::fmt;

use crate::error::A2aError;

/// Supported A2A protocol `Major.Minor` versions negotiated via `A2A-Version` (Section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// Legacy A2A v0.3 (`"0.3"`). Also assumed when `A2A-Version` is omitted or empty per
    /// Section 3.6.2.
    V0_3,
    /// Canonical A2A v1.0 (`"1.0"`).
    V1_0,
}

impl ProtocolVersion {
    /// Canonical `Major.Minor` wire string (`"0.3"` or `"1.0"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V0_3 => "0.3",
            Self::V1_0 => "1.0",
        }
    }

    /// Negotiate an incoming `A2A-Version` header/parameter value against supported versions
    /// (Section 3.6 & Section 3.6.2).
    ///
    /// - Absent or empty header/value defaults to [`ProtocolVersion::V0_3`].
    /// - Accepts `Major.Minor` or `Major.Minor.Patch` strings (`"0.3"`, `"0.3.0"`, `"1.0"`,
    ///   `"1.0.1"`), matching strictly on `(Major, Minor)` and ignoring patch numbers per
    ///   Section 3.6.
    /// - Unsupported or malformed versions return [`A2aError::VersionNotSupported`].
    pub fn negotiate(raw_header: Option<&str>, supported: &[Self]) -> Result<Self, A2aError> {
        let supported_strs = || {
            supported
                .iter()
                .map(|ver| ver.as_str().to_owned())
                .collect::<Vec<_>>()
        };

        let candidate = match raw_header.map(str::trim) {
            None | Some("") => Self::V0_3,
            Some(raw) => match parse_major_minor(raw) {
                Some(("0", "3")) => Self::V0_3,
                Some(("1", "0")) => Self::V1_0,
                _ => {
                    return Err(A2aError::version_not_supported(raw, supported_strs()));
                }
            },
        };

        if supported.contains(&candidate) {
            Ok(candidate)
        } else {
            Err(A2aError::version_not_supported(
                candidate.as_str(),
                supported_strs(),
            ))
        }
    }
}

fn parse_major_minor(raw: &str) -> Option<(&str, &str)> {
    let mut parts = raw.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let valid_num = |seg: &str| !seg.is_empty() && seg.bytes().all(|byte| byte.is_ascii_digit());
    if !valid_num(major) || !valid_num(minor) {
        return None;
    }
    if let Some(patch_seg) = patch {
        if !valid_num(patch_seg) {
            return None;
        }
    }
    Some((major, minor))
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Canonical A2A protocol operations (Section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum A2aMethod {
    /// `SendMessage` / `message/send`
    SendMessage,
    /// `SendStreamingMessage` / `message/stream`
    SendStreamingMessage,
    /// `GetTask` / `tasks/get`
    GetTask,
    /// `ListTasks` (v1.0+)
    ListTasks,
    /// `CancelTask` / `tasks/cancel`
    CancelTask,
    /// `SubscribeToTask` / `tasks/resubscribe`
    SubscribeToTask,
    /// `CreateTaskPushNotificationConfig` / `tasks/pushNotificationConfig/set`
    CreateTaskPushNotificationConfig,
    /// `GetTaskPushNotificationConfig` / `tasks/pushNotificationConfig/get`
    GetTaskPushNotificationConfig,
    /// `ListTaskPushNotificationConfigs` / `tasks/pushNotificationConfig/list`
    ListTaskPushNotificationConfigs,
    /// `DeleteTaskPushNotificationConfig` / `tasks/pushNotificationConfig/delete`
    DeleteTaskPushNotificationConfig,
    /// `GetExtendedAgentCard` / `agent/getAuthenticatedExtendedCard`
    GetExtendedAgentCard,
}

impl A2aMethod {
    /// Canonical A2A v1.0.1 JSON-RPC / gRPC `PascalCase` method name.
    pub const fn v1_name(self) -> &'static str {
        match self {
            Self::SendMessage => "SendMessage",
            Self::SendStreamingMessage => "SendStreamingMessage",
            Self::GetTask => "GetTask",
            Self::ListTasks => "ListTasks",
            Self::CancelTask => "CancelTask",
            Self::SubscribeToTask => "SubscribeToTask",
            Self::CreateTaskPushNotificationConfig => "CreateTaskPushNotificationConfig",
            Self::GetTaskPushNotificationConfig => "GetTaskPushNotificationConfig",
            Self::ListTaskPushNotificationConfigs => "ListTaskPushNotificationConfigs",
            Self::DeleteTaskPushNotificationConfig => "DeleteTaskPushNotificationConfig",
            Self::GetExtendedAgentCard => "GetExtendedAgentCard",
        }
    }

    /// Legacy A2A v0.3.0 slash-delimited JSON-RPC method name (`None` for v1.0-only `ListTasks`).
    pub const fn v03_name(self) -> Option<&'static str> {
        match self {
            Self::SendMessage => Some("message/send"),
            Self::SendStreamingMessage => Some("message/stream"),
            Self::GetTask => Some("tasks/get"),
            Self::ListTasks => None,
            Self::CancelTask => Some("tasks/cancel"),
            Self::SubscribeToTask => Some("tasks/resubscribe"),
            Self::CreateTaskPushNotificationConfig => Some("tasks/pushNotificationConfig/set"),
            Self::GetTaskPushNotificationConfig => Some("tasks/pushNotificationConfig/get"),
            Self::ListTaskPushNotificationConfigs => Some("tasks/pushNotificationConfig/list"),
            Self::DeleteTaskPushNotificationConfig => Some("tasks/pushNotificationConfig/delete"),
            Self::GetExtendedAgentCard => Some("agent/getAuthenticatedExtendedCard"),
        }
    }

    /// Parse a canonical v1.0.1 JSON-RPC method name.
    pub fn from_v1_name(method: &str) -> Option<Self> {
        match method {
            "SendMessage" => Some(Self::SendMessage),
            "SendStreamingMessage" => Some(Self::SendStreamingMessage),
            "GetTask" => Some(Self::GetTask),
            "ListTasks" => Some(Self::ListTasks),
            "CancelTask" => Some(Self::CancelTask),
            "SubscribeToTask" => Some(Self::SubscribeToTask),
            "CreateTaskPushNotificationConfig" => Some(Self::CreateTaskPushNotificationConfig),
            "GetTaskPushNotificationConfig" => Some(Self::GetTaskPushNotificationConfig),
            "ListTaskPushNotificationConfigs" => Some(Self::ListTaskPushNotificationConfigs),
            "DeleteTaskPushNotificationConfig" => Some(Self::DeleteTaskPushNotificationConfig),
            "GetExtendedAgentCard" => Some(Self::GetExtendedAgentCard),
            _ => None,
        }
    }

    /// Parse a legacy v0.3.0 JSON-RPC method name.
    pub fn from_v03_name(method: &str) -> Option<Self> {
        match method {
            "message/send" => Some(Self::SendMessage),
            "message/stream" => Some(Self::SendStreamingMessage),
            "tasks/get" => Some(Self::GetTask),
            "tasks/cancel" => Some(Self::CancelTask),
            "tasks/resubscribe" => Some(Self::SubscribeToTask),
            "tasks/pushNotificationConfig/set" => Some(Self::CreateTaskPushNotificationConfig),
            "tasks/pushNotificationConfig/get" => Some(Self::GetTaskPushNotificationConfig),
            "tasks/pushNotificationConfig/list" => Some(Self::ListTaskPushNotificationConfigs),
            "tasks/pushNotificationConfig/delete" => Some(Self::DeleteTaskPushNotificationConfig),
            "agent/getAuthenticatedExtendedCard" => Some(Self::GetExtendedAgentCard),
            _ => None,
        }
    }

    /// Parse a JSON-RPC method name from either v1.0.1 or v0.3.0, returning the resolved operation
    /// and the wire version indicated by the method name.
    pub fn parse_any_version(method: &str) -> Result<(Self, ProtocolVersion), A2aError> {
        if let Some(op) = Self::from_v1_name(method) {
            return Ok((op, ProtocolVersion::V1_0));
        }
        if let Some(op) = Self::from_v03_name(method) {
            return Ok((op, ProtocolVersion::V0_3));
        }
        Err(A2aError::MethodNotFound {
            method: method.to_owned(),
        })
    }
}

/// Map a v0.3.0 JSON-RPC method name to its canonical v1.0.1 name.
pub fn map_v03_method_to_v1(v03_method: &str) -> Option<&'static str> {
    A2aMethod::from_v03_name(v03_method).map(A2aMethod::v1_name)
}

/// Map a canonical v1.0.1 JSON-RPC method name to its legacy v0.3.0 name.
pub fn map_v1_method_to_v03(v1_method: &str) -> Option<&'static str> {
    A2aMethod::from_v1_name(v1_method).and_then(A2aMethod::v03_name)
}
