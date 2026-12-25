//! Canonical bidirectional mappings between [`A2aError`] and JSON-RPC 2.0, HTTP+JSON
//! (`google.rpc.Status`), and gRPC status + `grpc-status-details-bin` encodings (Sections 5.4,
//! 9.5, 10.6, and 11.6).

use std::collections::BTreeMap;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use http::StatusCode;
use prost::Message as _;

use crate::{
    error::{
        A2A_ERROR_DOMAIN, A2aError, ErrorDetail, FieldViolation, GrpcCode, GrpcErrorStatus,
        HttpErrorBody, HttpErrorBodyInner, HttpErrorResponse, JSONRPC_CONTENT_TYPE_NOT_SUPPORTED,
        JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED, JSONRPC_EXTENSION_SUPPORT_REQUIRED,
        JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_AGENT_RESPONSE, JSONRPC_INVALID_PARAMS,
        JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
        JSONRPC_PAYLOAD_TOO_LARGE, JSONRPC_PERMISSION_DENIED,
        JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED, JSONRPC_RATE_LIMITED, JSONRPC_TASK_NOT_CANCELABLE,
        JSONRPC_TASK_NOT_FOUND, JSONRPC_UNAUTHENTICATED, JSONRPC_UNSUPPORTED_OPERATION,
        JSONRPC_VERSION_NOT_SUPPORTED, JsonRpcErrorObject,
    },
    proto::well_known::{
        ProtoAny, RpcBadRequest, RpcErrorInfo, RpcFieldViolation, RpcStatus, TYPE_URL_BAD_REQUEST,
        TYPE_URL_ERROR_INFO,
    },
};

/// Maximum decoded byte size accepted for `grpc-status-details-bin` (`CS-37`).
pub const MAX_GRPC_STATUS_DETAILS_BIN_BYTES: usize = 64 * 1024;

/// Maximum number of `google.protobuf.Any` detail entries accepted inside `google.rpc.Status`.
pub const MAX_GRPC_STATUS_DETAIL_ITEMS: usize = 64;

impl A2aError {
    /// Canonical JSON-RPC 2.0 numeric error code (Section 5.4 & Section 9.5).
    pub const fn jsonrpc_code(&self) -> i32 {
        match self {
            Self::JsonParse { .. } => JSONRPC_PARSE_ERROR,
            Self::InvalidRequest { .. } => JSONRPC_INVALID_REQUEST,
            Self::MethodNotFound { .. } => JSONRPC_METHOD_NOT_FOUND,
            Self::InvalidParams { .. }
            | Self::Signature { .. }
            | Self::Canonicalization { .. }
            | Self::Codec { .. } => JSONRPC_INVALID_PARAMS,
            Self::Internal { .. } => JSONRPC_INTERNAL_ERROR,
            Self::TaskNotFound { .. } => JSONRPC_TASK_NOT_FOUND,
            Self::TaskNotCancelable { .. } => JSONRPC_TASK_NOT_CANCELABLE,
            Self::PushNotificationNotSupported { .. } => JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED,
            Self::UnsupportedOperation { .. } => JSONRPC_UNSUPPORTED_OPERATION,
            Self::ContentTypeNotSupported { .. } => JSONRPC_CONTENT_TYPE_NOT_SUPPORTED,
            Self::InvalidAgentResponse { .. } => JSONRPC_INVALID_AGENT_RESPONSE,
            Self::ExtendedAgentCardNotConfigured { .. } => {
                JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED
            }
            Self::ExtensionSupportRequired { .. } => JSONRPC_EXTENSION_SUPPORT_REQUIRED,
            Self::VersionNotSupported { .. } => JSONRPC_VERSION_NOT_SUPPORTED,
            Self::Unauthenticated { .. } => JSONRPC_UNAUTHENTICATED,
            Self::PermissionDenied { .. } => JSONRPC_PERMISSION_DENIED,
            Self::RateLimited { .. } => JSONRPC_RATE_LIMITED,
            Self::PayloadTooLarge { .. } => JSONRPC_PAYLOAD_TOO_LARGE,
        }
    }

    /// Canonical HTTP status code (Section 5.4 & Section 11.6).
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::JsonParse { .. }
            | Self::InvalidRequest { .. }
            | Self::InvalidParams { .. }
            | Self::TaskNotCancelable { .. }
            | Self::PushNotificationNotSupported { .. }
            | Self::UnsupportedOperation { .. }
            | Self::ContentTypeNotSupported { .. }
            | Self::ExtendedAgentCardNotConfigured { .. }
            | Self::ExtensionSupportRequired { .. }
            | Self::VersionNotSupported { .. }
            | Self::Signature { .. }
            | Self::Canonicalization { .. }
            | Self::Codec { .. } => StatusCode::BAD_REQUEST,
            Self::MethodNotFound { .. } | Self::TaskNotFound { .. } => StatusCode::NOT_FOUND,
            Self::Internal { .. } | Self::InvalidAgentResponse { .. } => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::Unauthenticated { .. } => StatusCode::UNAUTHORIZED,
            Self::PermissionDenied { .. } => StatusCode::FORBIDDEN,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    /// Canonical gRPC status code (Section 5.4 & Section 10.6).
    pub const fn grpc_code(&self) -> GrpcCode {
        match self {
            Self::JsonParse { .. }
            | Self::InvalidRequest { .. }
            | Self::InvalidParams { .. }
            | Self::ContentTypeNotSupported { .. }
            | Self::Signature { .. }
            | Self::Canonicalization { .. }
            | Self::Codec { .. } => GrpcCode::InvalidArgument,
            Self::MethodNotFound { .. } => GrpcCode::Unimplemented,
            Self::TaskNotFound { .. } => GrpcCode::NotFound,
            Self::TaskNotCancelable { .. }
            | Self::PushNotificationNotSupported { .. }
            | Self::UnsupportedOperation { .. }
            | Self::ExtendedAgentCardNotConfigured { .. }
            | Self::ExtensionSupportRequired { .. }
            | Self::VersionNotSupported { .. } => GrpcCode::FailedPrecondition,
            Self::Internal { .. } | Self::InvalidAgentResponse { .. } => GrpcCode::Internal,
            Self::Unauthenticated { .. } => GrpcCode::Unauthenticated,
            Self::PermissionDenied { .. } => GrpcCode::PermissionDenied,
            Self::RateLimited { .. } | Self::PayloadTooLarge { .. } => GrpcCode::ResourceExhausted,
        }
    }

    /// Canonical `google.rpc.ErrorInfo.reason` string (`UPPER_SNAKE_CASE` without `Error` suffix).
    pub const fn error_info_reason(&self) -> Option<&'static str> {
        match self {
            Self::TaskNotFound { .. } => Some("TASK_NOT_FOUND"),
            Self::TaskNotCancelable { .. } => Some("TASK_NOT_CANCELABLE"),
            Self::PushNotificationNotSupported { .. } => Some("PUSH_NOTIFICATION_NOT_SUPPORTED"),
            Self::UnsupportedOperation { .. } => Some("UNSUPPORTED_OPERATION"),
            Self::ContentTypeNotSupported { .. } => Some("CONTENT_TYPE_NOT_SUPPORTED"),
            Self::InvalidAgentResponse { .. } => Some("INVALID_AGENT_RESPONSE"),
            Self::ExtendedAgentCardNotConfigured { .. } => {
                Some("EXTENDED_AGENT_CARD_NOT_CONFIGURED")
            }
            Self::ExtensionSupportRequired { .. } => Some("EXTENSION_SUPPORT_REQUIRED"),
            Self::VersionNotSupported { .. } => Some("VERSION_NOT_SUPPORTED"),
            Self::Unauthenticated { .. } => Some("UNAUTHENTICATED"),
            Self::PermissionDenied { .. } => Some("PERMISSION_DENIED"),
            Self::RateLimited { .. } => Some("RATE_LIMITED"),
            Self::PayloadTooLarge { .. } => Some("PAYLOAD_TOO_LARGE"),
            Self::Signature { .. } => Some("INVALID_SIGNATURE"),
            Self::Canonicalization { .. } => Some("CANONICALIZATION_ERROR"),
            Self::Codec { .. } => Some("CODEC_ERROR"),
            Self::JsonParse { .. }
            | Self::InvalidRequest { .. }
            | Self::MethodNotFound { .. }
            | Self::InvalidParams { .. }
            | Self::Internal { .. } => None,
        }
    }

    /// Build the canonical `ProtoJSON` [`ErrorDetail`] array (`ErrorInfo` / `BadRequest`).
    pub fn error_details(&self) -> Vec<ErrorDetail> {
        let mut details = Vec::new();
        if let Some(reason) = self.error_info_reason() {
            let mut metadata = BTreeMap::new();
            match self {
                Self::TaskNotFound {
                    metadata: extra, ..
                }
                | Self::TaskNotCancelable {
                    metadata: extra, ..
                }
                | Self::UnsupportedOperation {
                    metadata: extra, ..
                }
                | Self::ContentTypeNotSupported {
                    metadata: extra, ..
                } => {
                    metadata.extend(extra.clone());
                }
                Self::ExtensionSupportRequired {
                    missing_extensions, ..
                } if !missing_extensions.is_empty() => {
                    metadata.insert("missingExtensions".to_owned(), missing_extensions.join(","));
                }
                Self::VersionNotSupported {
                    requested_version,
                    supported_versions,
                    ..
                } => {
                    metadata.insert("requestedVersion".to_owned(), requested_version.clone());
                    if !supported_versions.is_empty() {
                        metadata
                            .insert("supportedVersions".to_owned(), supported_versions.join(","));
                    }
                }
                Self::PermissionDenied {
                    required_scope: Some(scope),
                    ..
                } => {
                    metadata.insert("requiredScope".to_owned(), scope.clone());
                }
                Self::RateLimited {
                    retry_after_secs: Some(secs),
                    ..
                } => {
                    metadata.insert("retryAfterSeconds".to_owned(), secs.to_string());
                }
                Self::PayloadTooLarge { limit_bytes, .. } => {
                    metadata.insert("limitBytes".to_owned(), limit_bytes.to_string());
                }
                _ => {}
            }
            details.push(ErrorDetail::ErrorInfo {
                reason: reason.to_owned(),
                domain: A2A_ERROR_DOMAIN.to_owned(),
                metadata,
            });
        }
        if let Self::InvalidParams { violations, .. } = self {
            if !violations.is_empty() {
                details.push(ErrorDetail::BadRequest {
                    field_violations: violations.clone(),
                });
            }
        }
        details
    }

    /// Map this error to its canonical JSON-RPC 2.0 error object (Section 9.5).
    pub fn to_jsonrpc_error(&self) -> JsonRpcErrorObject {
        JsonRpcErrorObject {
            code: self.jsonrpc_code(),
            message: self.public_message(),
            data: self.error_details(),
        }
    }

    /// Map this error to its canonical HTTP+JSON/REST `google.rpc.Status` response (Section 11.6).
    pub fn to_http_error(&self) -> HttpErrorResponse {
        let status = self.http_status();
        let www_authenticate = match self {
            Self::Unauthenticated { challenge, .. } => challenge.clone(),
            _ => None,
        };
        let retry_after_secs = match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => *retry_after_secs,
            _ => None,
        };
        HttpErrorResponse {
            status,
            www_authenticate,
            retry_after_secs,
            body: HttpErrorBody {
                error: HttpErrorBodyInner {
                    code: status.as_u16(),
                    status: self.grpc_code().as_str().to_owned(),
                    message: self.public_message(),
                    details: self.error_details(),
                },
            },
        }
    }

    /// Map this error to its canonical gRPC status code and binary `grpc-status-details-bin`
    /// (`google.rpc.Status`) payload (Section 10.6).
    pub fn to_grpc_status(&self) -> GrpcErrorStatus {
        let code = self.grpc_code();
        let message = self.public_message();
        let mut proto_details = Vec::new();
        for detail in self.error_details() {
            match detail {
                ErrorDetail::ErrorInfo {
                    reason,
                    domain,
                    metadata,
                } => {
                    let info = RpcErrorInfo {
                        reason,
                        domain,
                        metadata,
                    };
                    proto_details.push(ProtoAny::pack(TYPE_URL_ERROR_INFO, &info));
                }
                ErrorDetail::BadRequest { field_violations } => {
                    let bad_req = RpcBadRequest {
                        field_violations: field_violations
                            .into_iter()
                            .map(|violation| RpcFieldViolation {
                                field: violation.field,
                                description: violation.description,
                            })
                            .collect(),
                    };
                    proto_details.push(ProtoAny::pack(TYPE_URL_BAD_REQUEST, &bad_req));
                }
                ErrorDetail::Unknown { .. } => {}
            }
        }
        let status = RpcStatus {
            code: code.as_i32(),
            message: message.clone(),
            details: proto_details,
        };
        GrpcErrorStatus {
            code,
            message,
            details_bin: status.encode_to_vec(),
        }
    }

    /// Reconstruct a typed [`A2aError`] from a JSON-RPC 2.0 error object.
    pub fn from_jsonrpc_error(err: &JsonRpcErrorObject) -> Self {
        if let Some(reconstructed) = reconstruct_from_details(&err.message, &err.data) {
            return reconstructed;
        }
        match err.code {
            JSONRPC_PARSE_ERROR => Self::JsonParse {
                message: err.message.clone(),
            },
            JSONRPC_INVALID_REQUEST => Self::InvalidRequest {
                message: err.message.clone(),
            },
            JSONRPC_METHOD_NOT_FOUND => Self::MethodNotFound {
                method: err.message.clone(),
            },
            JSONRPC_INVALID_PARAMS => Self::InvalidParams {
                message: err.message.clone(),
                violations: extract_violations(&err.data),
            },
            JSONRPC_TASK_NOT_FOUND => Self::TaskNotFound {
                message: err.message.clone(),
                metadata: BTreeMap::new(),
            },
            JSONRPC_TASK_NOT_CANCELABLE => Self::TaskNotCancelable {
                message: err.message.clone(),
                metadata: BTreeMap::new(),
            },
            JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED => Self::PushNotificationNotSupported {
                message: err.message.clone(),
            },
            JSONRPC_UNSUPPORTED_OPERATION => Self::UnsupportedOperation {
                message: err.message.clone(),
                metadata: BTreeMap::new(),
            },
            JSONRPC_CONTENT_TYPE_NOT_SUPPORTED => Self::ContentTypeNotSupported {
                message: err.message.clone(),
                metadata: BTreeMap::new(),
            },
            JSONRPC_INVALID_AGENT_RESPONSE => Self::InvalidAgentResponse {
                message: err.message.clone(),
            },
            JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED => Self::ExtendedAgentCardNotConfigured {
                message: err.message.clone(),
            },
            JSONRPC_EXTENSION_SUPPORT_REQUIRED => Self::ExtensionSupportRequired {
                message: err.message.clone(),
                missing_extensions: Vec::new(),
            },
            JSONRPC_VERSION_NOT_SUPPORTED => Self::VersionNotSupported {
                message: err.message.clone(),
                requested_version: String::new(),
                supported_versions: Vec::new(),
            },
            JSONRPC_UNAUTHENTICATED => Self::Unauthenticated {
                message: err.message.clone(),
                challenge: None,
            },
            JSONRPC_PERMISSION_DENIED => Self::PermissionDenied {
                message: err.message.clone(),
                required_scope: None,
            },
            JSONRPC_RATE_LIMITED => Self::RateLimited {
                message: err.message.clone(),
                retry_after_secs: None,
            },
            JSONRPC_PAYLOAD_TOO_LARGE => Self::PayloadTooLarge {
                message: err.message.clone(),
                limit_bytes: 0,
            },
            _ => Self::Internal {
                message: err.message.clone(),
            },
        }
    }

    /// Reconstruct a typed [`A2aError`] from an HTTP+JSON error body (Section 11.6).
    pub fn from_http_error(body: &HttpErrorBody) -> Self {
        let inner = &body.error;
        if let Some(reconstructed) = reconstruct_from_details(&inner.message, &inner.details) {
            return reconstructed;
        }
        match inner.code {
            401 => Self::Unauthenticated {
                message: inner.message.clone(),
                challenge: None,
            },
            403 => Self::PermissionDenied {
                message: inner.message.clone(),
                required_scope: None,
            },
            404 => Self::TaskNotFound {
                message: inner.message.clone(),
                metadata: BTreeMap::new(),
            },
            413 => Self::PayloadTooLarge {
                message: inner.message.clone(),
                limit_bytes: 0,
            },
            429 => Self::RateLimited {
                message: inner.message.clone(),
                retry_after_secs: None,
            },
            400 => Self::InvalidParams {
                message: inner.message.clone(),
                violations: extract_violations(&inner.details),
            },
            _ => Self::Internal {
                message: inner.message.clone(),
            },
        }
    }

    /// Reconstruct a typed [`A2aError`] from a gRPC `grpc-status-details-bin` base64 header value.
    pub fn from_grpc_status_details_base64(encoded: &str) -> Result<Self, Self> {
        let max_encoded_len = MAX_GRPC_STATUS_DETAILS_BIN_BYTES
            .checked_div(3)
            .and_then(|blocks| blocks.checked_add(2))
            .and_then(|blocks| blocks.checked_mul(4))
            .unwrap_or(usize::MAX);
        if encoded.len() > max_encoded_len {
            return Err(Self::payload_too_large(
                "grpc-status-details-bin header exceeds maximum permitted size",
                MAX_GRPC_STATUS_DETAILS_BIN_BYTES,
            ));
        }
        let bytes = STANDARD_NO_PAD
            .decode(encoded)
            .or_else(|_| STANDARD.decode(encoded))
            .map_err(|err| {
                Self::codec(format!(
                    "invalid base64 in grpc-status-details-bin header: {err}"
                ))
            })?;
        Self::from_grpc_status_details_bin(&bytes)
    }

    /// Reconstruct a typed [`A2aError`] from raw `google.rpc.Status` protobuf wire bytes.
    pub fn from_grpc_status_details_bin(bytes: &[u8]) -> Result<Self, Self> {
        if bytes.len() > MAX_GRPC_STATUS_DETAILS_BIN_BYTES {
            return Err(Self::payload_too_large(
                "grpc-status-details-bin payload exceeds maximum permitted size",
                MAX_GRPC_STATUS_DETAILS_BIN_BYTES,
            ));
        }
        let status = RpcStatus::decode(bytes)
            .map_err(|err| Self::codec(format!("failed decoding google.rpc.Status: {err}")))?;
        if status.details.len() > MAX_GRPC_STATUS_DETAIL_ITEMS {
            return Err(Self::payload_too_large(
                "google.rpc.Status contains too many detail entries",
                MAX_GRPC_STATUS_DETAIL_ITEMS,
            ));
        }
        let mut details = Vec::new();
        for any in &status.details {
            if any.type_url == TYPE_URL_ERROR_INFO {
                let info: RpcErrorInfo = any.unpack(TYPE_URL_ERROR_INFO).map_err(Self::codec)?;
                details.push(ErrorDetail::ErrorInfo {
                    reason: info.reason,
                    domain: info.domain,
                    metadata: info.metadata,
                });
            } else if any.type_url == TYPE_URL_BAD_REQUEST {
                let bad_req: RpcBadRequest =
                    any.unpack(TYPE_URL_BAD_REQUEST).map_err(Self::codec)?;
                details.push(ErrorDetail::BadRequest {
                    field_violations: bad_req
                        .field_violations
                        .into_iter()
                        .map(|violation| FieldViolation {
                            field: violation.field,
                            description: violation.description,
                        })
                        .collect(),
                });
            }
        }
        if let Some(reconstructed) = reconstruct_from_details(&status.message, &details) {
            return Ok(reconstructed);
        }
        let code = GrpcCode::from_i32(status.code);
        Ok(match code {
            Some(GrpcCode::NotFound) => Self::TaskNotFound {
                message: status.message,
                metadata: BTreeMap::new(),
            },
            Some(GrpcCode::InvalidArgument) => Self::InvalidParams {
                message: status.message,
                violations: extract_violations(&details),
            },
            Some(GrpcCode::Unauthenticated) => Self::Unauthenticated {
                message: status.message,
                challenge: None,
            },
            Some(GrpcCode::PermissionDenied) => Self::PermissionDenied {
                message: status.message,
                required_scope: None,
            },
            Some(GrpcCode::Unimplemented) => Self::MethodNotFound {
                method: status.message,
            },
            Some(GrpcCode::ResourceExhausted) => Self::RateLimited {
                message: status.message,
                retry_after_secs: None,
            },
            Some(GrpcCode::FailedPrecondition) => Self::UnsupportedOperation {
                message: status.message,
                metadata: BTreeMap::new(),
            },
            _ => Self::Internal {
                message: status.message,
            },
        })
    }
}

fn extract_violations(details: &[ErrorDetail]) -> Vec<FieldViolation> {
    let mut out = Vec::new();
    for detail in details {
        if let ErrorDetail::BadRequest { field_violations } = detail {
            out.extend(field_violations.clone());
        }
    }
    out
}

fn split_csv_metadata(metadata: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    metadata.get(key).map_or_else(Vec::new, |val| {
        val.split(',')
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}

fn reconstruct_from_details(message: &str, details: &[ErrorDetail]) -> Option<A2aError> {
    for detail in details {
        if let ErrorDetail::ErrorInfo {
            reason,
            domain,
            metadata,
        } = detail
        {
            if domain != A2A_ERROR_DOMAIN {
                continue;
            }
            return match reason.as_str() {
                "TASK_NOT_FOUND" => Some(A2aError::TaskNotFound {
                    message: message.to_owned(),
                    metadata: metadata.clone(),
                }),
                "TASK_NOT_CANCELABLE" => Some(A2aError::TaskNotCancelable {
                    message: message.to_owned(),
                    metadata: metadata.clone(),
                }),
                "PUSH_NOTIFICATION_NOT_SUPPORTED" => Some(A2aError::PushNotificationNotSupported {
                    message: message.to_owned(),
                }),
                "UNSUPPORTED_OPERATION" => Some(A2aError::UnsupportedOperation {
                    message: message.to_owned(),
                    metadata: metadata.clone(),
                }),
                "CONTENT_TYPE_NOT_SUPPORTED" => Some(A2aError::ContentTypeNotSupported {
                    message: message.to_owned(),
                    metadata: metadata.clone(),
                }),
                "INVALID_AGENT_RESPONSE" => Some(A2aError::InvalidAgentResponse {
                    message: message.to_owned(),
                }),
                "EXTENDED_AGENT_CARD_NOT_CONFIGURED" => {
                    Some(A2aError::ExtendedAgentCardNotConfigured {
                        message: message.to_owned(),
                    })
                }
                "EXTENSION_SUPPORT_REQUIRED" => Some(A2aError::ExtensionSupportRequired {
                    message: message.to_owned(),
                    missing_extensions: split_csv_metadata(metadata, "missingExtensions"),
                }),
                "VERSION_NOT_SUPPORTED" => Some(A2aError::VersionNotSupported {
                    message: message.to_owned(),
                    requested_version: metadata
                        .get("requestedVersion")
                        .cloned()
                        .unwrap_or_default(),
                    supported_versions: split_csv_metadata(metadata, "supportedVersions"),
                }),
                "UNAUTHENTICATED" => Some(A2aError::Unauthenticated {
                    message: message.to_owned(),
                    challenge: None,
                }),
                "PERMISSION_DENIED" => Some(A2aError::PermissionDenied {
                    message: message.to_owned(),
                    required_scope: metadata.get("requiredScope").cloned(),
                }),
                "RATE_LIMITED" => Some(A2aError::RateLimited {
                    message: message.to_owned(),
                    retry_after_secs: metadata
                        .get("retryAfterSeconds")
                        .and_then(|val| val.parse().ok()),
                }),
                "PAYLOAD_TOO_LARGE" => Some(A2aError::PayloadTooLarge {
                    message: message.to_owned(),
                    limit_bytes: metadata
                        .get("limitBytes")
                        .and_then(|val| val.parse().ok())
                        .unwrap_or(0),
                }),
                "INVALID_SIGNATURE" => Some(A2aError::Signature {
                    message: message.to_owned(),
                }),
                "CANONICALIZATION_ERROR" => Some(A2aError::Canonicalization {
                    message: message.to_owned(),
                }),
                "CODEC_ERROR" => Some(A2aError::Codec {
                    message: message.to_owned(),
                }),
                _ => None,
            };
        }
    }
    None
}
