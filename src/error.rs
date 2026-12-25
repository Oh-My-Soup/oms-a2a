//! Unified A2A v1.0.1 error model with canonical mappings to JSON-RPC 2.0, HTTP+JSON
//! (`google.rpc.Status`), and gRPC status codes + binary `grpc-status-details-bin`.

pub mod mapping;

use std::collections::BTreeMap;

use http::StatusCode;
use prost::Message as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{model::ValidationError, proto::well_known::RpcStatus};

/// Canonical A2A error domain included in `google.rpc.ErrorInfo.domain`.
pub const A2A_ERROR_DOMAIN: &str = "a2a-protocol.org";

/// Standard JSON-RPC 2.0 parse error code (`-32700`).
pub const JSONRPC_PARSE_ERROR: i32 = -32_700;
/// Standard JSON-RPC 2.0 invalid request error code (`-32600`).
pub const JSONRPC_INVALID_REQUEST: i32 = -32_600;
/// Standard JSON-RPC 2.0 method not found error code (`-32601`).
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32_601;
/// Standard JSON-RPC 2.0 invalid params error code (`-32602`).
pub const JSONRPC_INVALID_PARAMS: i32 = -32_602;
/// Standard JSON-RPC 2.0 internal error code (`-32603`).
pub const JSONRPC_INTERNAL_ERROR: i32 = -32_603;

/// A2A JSON-RPC code for `TaskNotFoundError` (`-32001`).
pub const JSONRPC_TASK_NOT_FOUND: i32 = -32_001;
/// A2A JSON-RPC code for `TaskNotCancelableError` (`-32002`).
pub const JSONRPC_TASK_NOT_CANCELABLE: i32 = -32_002;
/// A2A JSON-RPC code for `PushNotificationNotSupportedError` (`-32003`).
pub const JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED: i32 = -32_003;
/// A2A JSON-RPC code for `UnsupportedOperationError` (`-32004`).
pub const JSONRPC_UNSUPPORTED_OPERATION: i32 = -32_004;
/// A2A JSON-RPC code for `ContentTypeNotSupportedError` (`-32005`).
pub const JSONRPC_CONTENT_TYPE_NOT_SUPPORTED: i32 = -32_005;
/// A2A JSON-RPC code for `InvalidAgentResponseError` (`-32006`).
pub const JSONRPC_INVALID_AGENT_RESPONSE: i32 = -32_006;
/// A2A JSON-RPC code for `ExtendedAgentCardNotConfiguredError` (`-32007`).
pub const JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED: i32 = -32_007;
/// A2A JSON-RPC code for `ExtensionSupportRequiredError` (`-32008`).
pub const JSONRPC_EXTENSION_SUPPORT_REQUIRED: i32 = -32_008;
/// A2A JSON-RPC code for `VersionNotSupportedError` (`-32009`).
pub const JSONRPC_VERSION_NOT_SUPPORTED: i32 = -32_009;

/// Extended JSON-RPC server error code for authentication failures (`-32010`).
pub const JSONRPC_UNAUTHENTICATED: i32 = -32_010;
/// Extended JSON-RPC server error code for authorization failures (`-32011`).
pub const JSONRPC_PERMISSION_DENIED: i32 = -32_011;
/// Extended JSON-RPC server error code for rate limiting (`-32012`).
pub const JSONRPC_RATE_LIMITED: i32 = -32_012;
/// Extended JSON-RPC server error code for oversized payloads (`-32013`).
pub const JSONRPC_PAYLOAD_TOO_LARGE: i32 = -32_013;

/// Canonical gRPC status codes (`google.rpc.Code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum GrpcCode {
    /// `INVALID_ARGUMENT = 3`
    InvalidArgument = 3,
    /// `NOT_FOUND = 5`
    NotFound = 5,
    /// `PERMISSION_DENIED = 7`
    PermissionDenied = 7,
    /// `RESOURCE_EXHAUSTED = 8`
    ResourceExhausted = 8,
    /// `FAILED_PRECONDITION = 9`
    FailedPrecondition = 9,
    /// `UNIMPLEMENTED = 12`
    Unimplemented = 12,
    /// `INTERNAL = 13`
    Internal = 13,
    /// `UNAUTHENTICATED = 16`
    Unauthenticated = 16,
}

impl GrpcCode {
    /// Canonical `SCREAMING_SNAKE_CASE` gRPC status name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::NotFound => "NOT_FOUND",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Internal => "INTERNAL",
            Self::Unauthenticated => "UNAUTHENTICATED",
        }
    }

    /// Numeric `google.rpc.Code` value.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Convert from numeric `google.rpc.Code`.
    pub const fn from_i32(code: i32) -> Option<Self> {
        match code {
            3 => Some(Self::InvalidArgument),
            5 => Some(Self::NotFound),
            7 => Some(Self::PermissionDenied),
            8 => Some(Self::ResourceExhausted),
            9 => Some(Self::FailedPrecondition),
            12 => Some(Self::Unimplemented),
            13 => Some(Self::Internal),
            16 => Some(Self::Unauthenticated),
            _ => None,
        }
    }
}

/// Structured field-level parameter validation error (`google.rpc.BadRequest.FieldViolation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldViolation {
    /// Dot-separated field path (e.g. `"message.parts"`, `"pageSize"`).
    pub field: String,
    /// Human-readable description of the validation failure.
    pub description: String,
}

impl FieldViolation {
    /// Construct a new field violation.
    pub fn new(field: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            description: description.into(),
        }
    }
}

/// `ProtoJSON` `Any` detail object embedded inside JSON-RPC `error.data` and HTTP `error.details`.
///
/// Open-world by design: unknown `@type` payloads (such as `google.rpc.RetryInfo`,
/// `google.rpc.DebugInfo`, or non-standard JSON-RPC `error.data` values) deserialize cleanly into
/// [`ErrorDetail::Unknown`] rather than failing the error decoder.
#[derive(Debug, Clone, PartialEq)]
pub enum ErrorDetail {
    /// `type.googleapis.com/google.rpc.ErrorInfo`
    ErrorInfo {
        /// Reason constant in `UPPER_SNAKE_CASE` (e.g. `"TASK_NOT_FOUND"`).
        reason: String,
        /// Domain string (`"a2a-protocol.org"`).
        domain: String,
        /// Optional context metadata map.
        metadata: BTreeMap<String, String>,
    },
    /// `type.googleapis.com/google.rpc.BadRequest`
    BadRequest {
        /// Structured list of invalid fields.
        field_violations: Vec<FieldViolation>,
    },
    /// Unknown `ProtoJSON` `Any` detail (`@type`) or arbitrary JSON-RPC `error.data` payload.
    Unknown {
        /// `@type` URL if present on the object, or empty string for untyped JSON-RPC `data`.
        type_url: String,
        /// Original JSON value preserved losslessly.
        value: serde_json::Value,
    },
}

impl Serialize for ErrorDetail {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        match self {
            Self::ErrorInfo {
                reason,
                domain,
                metadata,
            } => {
                let len = if metadata.is_empty() { 3 } else { 4 };
                let mut map = serializer.serialize_map(Some(len))?;
                map.serialize_entry("@type", "type.googleapis.com/google.rpc.ErrorInfo")?;
                map.serialize_entry("reason", reason)?;
                map.serialize_entry("domain", domain)?;
                if !metadata.is_empty() {
                    map.serialize_entry("metadata", metadata)?;
                }
                map.end()
            }
            Self::BadRequest { field_violations } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("@type", "type.googleapis.com/google.rpc.BadRequest")?;
                map.serialize_entry("fieldViolations", field_violations)?;
                map.end()
            }
            Self::Unknown { value, .. } => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ErrorDetail {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(parse_error_detail_value(value))
    }
}

fn parse_error_detail_value(value: serde_json::Value) -> ErrorDetail {
    let type_url = value
        .as_object()
        .and_then(|obj| obj.get("@type"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    if type_url == "type.googleapis.com/google.rpc.ErrorInfo" {
        if let Some(obj) = value.as_object() {
            let reason = obj
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let domain = obj
                .get("domain")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let metadata = obj
                .get("metadata")
                .and_then(serde_json::Value::as_object)
                .map_or_default(|meta_obj| {
                    meta_obj
                        .iter()
                        .filter_map(|(key, val)| {
                            val.as_str().map(|text| (key.clone(), text.to_owned()))
                        })
                        .collect()
                });
            return ErrorDetail::ErrorInfo {
                reason,
                domain,
                metadata,
            };
        }
    } else if type_url == "type.googleapis.com/google.rpc.BadRequest" {
        if let Some(obj) = value.as_object() {
            let field_violations = obj
                .get("fieldViolations")
                .and_then(|raw| serde_json::from_value::<Vec<FieldViolation>>(raw.clone()).ok())
                .unwrap_or_default();
            return ErrorDetail::BadRequest { field_violations };
        }
    }

    ErrorDetail::Unknown { type_url, value }
}

fn deserialize_jsonrpc_error_data<'de, D>(deserializer: D) -> Result<Vec<ErrorDetail>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match raw {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            items.into_iter().map(parse_error_detail_value).collect()
        }
        Some(other) => vec![parse_error_detail_value(other)],
    })
}

fn deserialize_http_error_details<'de, D>(deserializer: D) -> Result<Vec<ErrorDetail>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    match raw {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            Ok(items.into_iter().map(parse_error_detail_value).collect())
        }
        Some(_) => Err(de::Error::custom(
            "HTTP error `details` must be a JSON array or null",
        )),
    }
}

/// JSON-RPC 2.0 `error` object per A2A Section 9.5.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorObject {
    /// Numeric JSON-RPC 2.0 or A2A error code.
    pub code: i32,
    /// Human-readable error message.
    pub message: String,
    /// Array of `ProtoJSON` `Any` error detail objects (`@type`), also tolerating `null`, a
    /// single JSON object, or scalar JSON-RPC 2.0 `error.data` values during deserialization.
    #[serde(
        default,
        deserialize_with = "deserialize_jsonrpc_error_data",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub data: Vec<ErrorDetail>,
}

/// Inner `google.rpc.Status`-compatible JSON error object for HTTP+JSON/REST responses
/// (Section 11.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpErrorBodyInner {
    /// HTTP status code integer (e.g. `404`, `400`, `500`).
    pub code: u16,
    /// Canonical gRPC status string (e.g. `"NOT_FOUND"`, `"FAILED_PRECONDITION"`).
    pub status: String,
    /// Human-readable error message.
    pub message: String,
    /// Array of `ProtoJSON` `Any` detail objects (`@type`).
    #[serde(
        default,
        deserialize_with = "deserialize_http_error_details",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub details: Vec<ErrorDetail>,
}

/// Outer HTTP+JSON/REST error envelope (`{"error": { ... }}`) per A2A Section 11.6.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpErrorBody {
    /// Error status payload.
    pub error: HttpErrorBodyInner,
}

/// Complete HTTP+JSON error representation including HTTP status code and optional headers.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpErrorResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Optional `WWW-Authenticate` header value for `401 Unauthorized`.
    pub www_authenticate: Option<String>,
    /// Optional `Retry-After` seconds for `429 Too Many Requests`.
    pub retry_after_secs: Option<u64>,
    /// JSON body conforming to A2A Section 11.6.
    pub body: HttpErrorBody,
}

/// Complete gRPC error status representation including encoded `grpc-status-details-bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcErrorStatus {
    /// Canonical gRPC status code.
    pub code: GrpcCode,
    /// Human-readable status message.
    pub message: String,
    /// Encoded `google.rpc.Status` protobuf bytes for `grpc-status-details-bin`.
    pub details_bin: Vec<u8>,
}

impl GrpcErrorStatus {
    /// Base64-encoded `grpc-status-details-bin` header value (standard unpadded per gRPC binary
    /// metadata rules).
    pub fn details_bin_base64(&self) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
        STANDARD_NO_PAD.encode(&self.details_bin)
    }

    /// Decode the embedded `google.rpc.Status` protobuf message.
    pub fn decode_status_proto(&self) -> Result<RpcStatus, A2aError> {
        RpcStatus::decode(self.details_bin.as_slice())
            .map_err(|err| A2aError::codec(format!("failed decoding google.rpc.Status: {err}")))
    }
}

/// Unified A2A v1.0.1 error covering standard JSON-RPC, all 9 A2A-specific errors, security/quota
/// errors, and codec/signing failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum A2aError {
    /// JSON-RPC `-32700` parse failure.
    #[error("JSON parse error: {message}")]
    JsonParse {
        /// Human-readable diagnostic message.
        message: String,
    },
    /// JSON-RPC `-32600` invalid request envelope.
    #[error("invalid request: {message}")]
    InvalidRequest {
        /// Human-readable diagnostic message.
        message: String,
    },
    /// JSON-RPC `-32601` method not found.
    #[error("method not found: {method}")]
    MethodNotFound {
        /// Unknown or unsupported method identifier.
        method: String,
    },
    /// JSON-RPC `-32602` invalid parameters with optional structured field violations.
    #[error("invalid parameters: {message}")]
    InvalidParams {
        /// Human-readable summary.
        message: String,
        /// Per-field validation failures (`google.rpc.BadRequest`).
        violations: Vec<FieldViolation>,
    },
    /// JSON-RPC `-32603` internal server error.
    #[error("internal error: {message}")]
    Internal {
        /// Safe, redacted diagnostic description.
        message: String,
    },
    /// A2A `-32001` (`TaskNotFoundError`).
    #[error("task not found: {message}")]
    TaskNotFound {
        /// Human-readable message (must not distinguish missing vs unauthorized).
        message: String,
        /// Optional context metadata.
        metadata: BTreeMap<String, String>,
    },
    /// A2A `-32002` (`TaskNotCancelableError`).
    #[error("task not cancelable: {message}")]
    TaskNotCancelable {
        /// Human-readable message.
        message: String,
        /// Optional context metadata.
        metadata: BTreeMap<String, String>,
    },
    /// A2A `-32003` (`PushNotificationNotSupportedError`).
    #[error("push notifications not supported: {message}")]
    PushNotificationNotSupported {
        /// Human-readable message.
        message: String,
    },
    /// A2A `-32004` (`UnsupportedOperationError`).
    #[error("unsupported operation: {message}")]
    UnsupportedOperation {
        /// Human-readable message.
        message: String,
        /// Optional context metadata.
        metadata: BTreeMap<String, String>,
    },
    /// A2A `-32005` (`ContentTypeNotSupportedError`).
    #[error("content type not supported: {message}")]
    ContentTypeNotSupported {
        /// Human-readable message.
        message: String,
        /// Optional context metadata (e.g. `mediaType`).
        metadata: BTreeMap<String, String>,
    },
    /// A2A `-32006` (`InvalidAgentResponseError`).
    #[error("invalid agent response: {message}")]
    InvalidAgentResponse {
        /// Human-readable message.
        message: String,
    },
    /// A2A `-32007` (`ExtendedAgentCardNotConfiguredError`).
    #[error("extended agent card not configured: {message}")]
    ExtendedAgentCardNotConfigured {
        /// Human-readable message.
        message: String,
    },
    /// A2A `-32008` (`ExtensionSupportRequiredError`).
    #[error("extension support required: {message}")]
    ExtensionSupportRequired {
        /// Human-readable message.
        message: String,
        /// Required extension URIs missing from the request.
        missing_extensions: Vec<String>,
    },
    /// A2A `-32009` (`VersionNotSupportedError`).
    #[error("protocol version not supported: {message}")]
    VersionNotSupported {
        /// Human-readable message.
        message: String,
        /// Version supplied by the client.
        requested_version: String,
        /// Supported `Major.Minor` versions.
        supported_versions: Vec<String>,
    },
    /// Missing or invalid authentication credentials (`401 Unauthorized` / `UNAUTHENTICATED`).
    #[error("unauthenticated: {message}")]
    Unauthenticated {
        /// Human-readable message.
        message: String,
        /// Optional HTTP `WWW-Authenticate` challenge value.
        challenge: Option<String>,
    },
    /// Authenticated caller lacks permissions/scopes (`403 Forbidden` / `PERMISSION_DENIED`).
    #[error("permission denied: {message}")]
    PermissionDenied {
        /// Human-readable message.
        message: String,
        /// Optional missing scope name.
        required_scope: Option<String>,
    },
    /// Rate limit or resource quota exceeded (`429 Too Many Requests` / `RESOURCE_EXHAUSTED`).
    #[error("rate limited: {message}")]
    RateLimited {
        /// Human-readable message.
        message: String,
        /// Optional retry delay hint in seconds.
        retry_after_secs: Option<u64>,
    },
    /// Request or message exceeded configured byte/count limit (`413` / `RESOURCE_EXHAUSTED`).
    #[error("payload too large: {message} (limit {limit_bytes} bytes)")]
    PayloadTooLarge {
        /// Human-readable message.
        message: String,
        /// Maximum permitted byte limit.
        limit_bytes: usize,
    },
    /// JWS signature creation, parsing, key lookup, or verification error.
    #[error("signature error: {message}")]
    Signature {
        /// Safe diagnostic description without exposing private keys.
        message: String,
    },
    /// RFC 8785 JCS canonicalization error.
    #[error("canonicalization error: {message}")]
    Canonicalization {
        /// Diagnostic description.
        message: String,
    },
    /// Protobuf, `ProtoJSON`, or v0.3.0 compatibility codec error.
    #[error("codec error: {message}")]
    Codec {
        /// Diagnostic description.
        message: String,
    },
}

impl From<std::convert::Infallible> for A2aError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

impl From<ValidationError> for A2aError {
    fn from(err: ValidationError) -> Self {
        Self::InvalidParams {
            message: err.to_string(),
            violations: Vec::new(),
        }
    }
}

impl A2aError {
    /// Create an `InvalidParams` error with a single field violation.
    pub fn invalid_field(field: impl Into<String>, description: impl Into<String>) -> Self {
        let desc = description.into();
        let field_name = field.into();
        Self::InvalidParams {
            message: format!("invalid field `{field_name}`: {desc}"),
            violations: vec![FieldViolation::new(field_name, desc)],
        }
    }

    /// Create an `InvalidParams` error with multiple field violations.
    pub fn invalid_params(message: impl Into<String>, violations: Vec<FieldViolation>) -> Self {
        Self::InvalidParams {
            message: message.into(),
            violations,
        }
    }

    /// Create a canonical `TaskNotFoundError` without leaking existence across callers/tenants.
    pub fn task_not_found(task_id: impl Into<String>) -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("taskId".to_owned(), task_id.into());
        Self::TaskNotFound {
            message: "The specified task ID does not exist or is not accessible".to_owned(),
            metadata,
        }
    }

    /// Create a `TaskNotCancelableError`.
    pub fn task_not_cancelable(task_id: impl Into<String>, state: impl Into<String>) -> Self {
        let state_str = state.into();
        let mut metadata = BTreeMap::new();
        metadata.insert("taskId".to_owned(), task_id.into());
        metadata.insert("state".to_owned(), state_str.clone());
        Self::TaskNotCancelable {
            message: format!("Task cannot be canceled in state {state_str}"),
            metadata,
        }
    }

    /// Create a `PushNotificationNotSupportedError`.
    pub fn push_notification_not_supported() -> Self {
        Self::PushNotificationNotSupported {
            message: "Push notifications are not supported by this agent".to_owned(),
        }
    }

    /// Create an `UnsupportedOperationError`.
    pub fn unsupported_operation(message: impl Into<String>) -> Self {
        Self::UnsupportedOperation {
            message: message.into(),
            metadata: BTreeMap::new(),
        }
    }

    /// Create a `ContentTypeNotSupportedError`.
    pub fn content_type_not_supported(media_type: impl Into<String>) -> Self {
        let media = media_type.into();
        let mut metadata = BTreeMap::new();
        metadata.insert("mediaType".to_owned(), media.clone());
        Self::ContentTypeNotSupported {
            message: format!("Media type `{media}` is not supported by this agent"),
            metadata,
        }
    }

    /// Create an `InvalidAgentResponseError`.
    pub fn invalid_agent_response(message: impl Into<String>) -> Self {
        Self::InvalidAgentResponse {
            message: message.into(),
        }
    }

    /// Create an `ExtendedAgentCardNotConfiguredError`.
    pub fn extended_agent_card_not_configured() -> Self {
        Self::ExtendedAgentCardNotConfigured {
            message: "Extended agent card is declared as supported but not configured".to_owned(),
        }
    }

    /// Create an `ExtensionSupportRequiredError`.
    pub fn extension_support_required(missing_extensions: Vec<String>) -> Self {
        Self::ExtensionSupportRequired {
            message: format!(
                "Client must declare support for required extension(s): {}",
                missing_extensions.join(", ")
            ),
            missing_extensions,
        }
    }

    /// Create a `VersionNotSupportedError`.
    pub fn version_not_supported(
        requested_version: impl Into<String>,
        supported_versions: Vec<String>,
    ) -> Self {
        let requested = requested_version.into();
        Self::VersionNotSupported {
            message: format!(
                "The requested A2A protocol version `{requested}` is not supported by this agent"
            ),
            requested_version: requested,
            supported_versions,
        }
    }

    /// Create a `PayloadTooLarge` error.
    pub fn payload_too_large(message: impl Into<String>, limit_bytes: usize) -> Self {
        Self::PayloadTooLarge {
            message: message.into(),
            limit_bytes,
        }
    }

    /// Create a `Signature` error.
    pub fn signature(message: impl Into<String>) -> Self {
        Self::Signature {
            message: message.into(),
        }
    }

    /// Create a `Canonicalization` error.
    pub fn canonicalization(message: impl Into<String>) -> Self {
        Self::Canonicalization {
            message: message.into(),
        }
    }

    /// Create a `Codec` error.
    pub fn codec(message: impl Into<String>) -> Self {
        Self::Codec {
            message: message.into(),
        }
    }

    /// Human-readable message text suitable for protocol error responses.
    pub fn public_message(&self) -> String {
        match self {
            Self::JsonParse { message }
            | Self::InvalidRequest { message }
            | Self::InvalidParams { message, .. }
            | Self::Internal { message }
            | Self::TaskNotFound { message, .. }
            | Self::TaskNotCancelable { message, .. }
            | Self::PushNotificationNotSupported { message }
            | Self::UnsupportedOperation { message, .. }
            | Self::ContentTypeNotSupported { message, .. }
            | Self::InvalidAgentResponse { message }
            | Self::ExtendedAgentCardNotConfigured { message }
            | Self::ExtensionSupportRequired { message, .. }
            | Self::VersionNotSupported { message, .. }
            | Self::Unauthenticated { message, .. }
            | Self::PermissionDenied { message, .. }
            | Self::RateLimited { message, .. }
            | Self::PayloadTooLarge { message, .. }
            | Self::Signature { message }
            | Self::Canonicalization { message }
            | Self::Codec { message } => message.clone(),
            Self::MethodNotFound { method } => format!("Method not found: {method}"),
        }
    }
}
