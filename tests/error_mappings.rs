//! Integration tests verifying canonical A2A error mappings across JSON-RPC 2.0, HTTP+JSON
//! (`google.rpc.Status`), and gRPC (`google.rpc.Status` + `grpc-status-details-bin`).

use http::StatusCode;
use oms_a2a::error::{
    A2A_ERROR_DOMAIN, A2aError, ErrorDetail, FieldViolation, GrpcCode,
    JSONRPC_CONTENT_TYPE_NOT_SUPPORTED, JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED,
    JSONRPC_EXTENSION_SUPPORT_REQUIRED, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_AGENT_RESPONSE,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
    JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED, JSONRPC_TASK_NOT_CANCELABLE, JSONRPC_TASK_NOT_FOUND,
    JSONRPC_UNSUPPORTED_OPERATION, JSONRPC_VERSION_NOT_SUPPORTED,
};

#[test]
fn all_nine_a2a_errors_map_canonically_across_jsonrpc_http_and_grpc() {
    let cases = [
        (
            A2aError::task_not_found("task-404"),
            JSONRPC_TASK_NOT_FOUND,
            StatusCode::NOT_FOUND,
            GrpcCode::NotFound,
            "TASK_NOT_FOUND",
        ),
        (
            A2aError::task_not_cancelable("task-done", "TASK_STATE_COMPLETED"),
            JSONRPC_TASK_NOT_CANCELABLE,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "TASK_NOT_CANCELABLE",
        ),
        (
            A2aError::push_notification_not_supported(),
            JSONRPC_PUSH_NOTIFICATION_NOT_SUPPORTED,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "PUSH_NOTIFICATION_NOT_SUPPORTED",
        ),
        (
            A2aError::unsupported_operation("streaming disabled"),
            JSONRPC_UNSUPPORTED_OPERATION,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "UNSUPPORTED_OPERATION",
        ),
        (
            A2aError::content_type_not_supported("video/mp4"),
            JSONRPC_CONTENT_TYPE_NOT_SUPPORTED,
            StatusCode::BAD_REQUEST,
            GrpcCode::InvalidArgument,
            "CONTENT_TYPE_NOT_SUPPORTED",
        ),
        (
            A2aError::invalid_agent_response("missing task"),
            JSONRPC_INVALID_AGENT_RESPONSE,
            StatusCode::INTERNAL_SERVER_ERROR,
            GrpcCode::Internal,
            "INVALID_AGENT_RESPONSE",
        ),
        (
            A2aError::extended_agent_card_not_configured(),
            JSONRPC_EXTENDED_AGENT_CARD_NOT_CONFIGURED,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "EXTENDED_AGENT_CARD_NOT_CONFIGURED",
        ),
        (
            A2aError::extension_support_required(vec!["https://example.com/ext/v1".to_owned()]),
            JSONRPC_EXTENSION_SUPPORT_REQUIRED,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "EXTENSION_SUPPORT_REQUIRED",
        ),
        (
            A2aError::version_not_supported("0.5", vec!["0.3".to_owned(), "1.0".to_owned()]),
            JSONRPC_VERSION_NOT_SUPPORTED,
            StatusCode::BAD_REQUEST,
            GrpcCode::FailedPrecondition,
            "VERSION_NOT_SUPPORTED",
        ),
    ];

    for (err, expected_rpc, expected_http, expected_grpc, expected_reason) in cases {
        assert_eq!(err.jsonrpc_code(), expected_rpc);
        assert_eq!(err.http_status(), expected_http);
        assert_eq!(err.grpc_code(), expected_grpc);
        assert_eq!(err.error_info_reason(), Some(expected_reason));

        // JSON-RPC mapping & round-trip.
        let rpc = err.to_jsonrpc_error();
        assert_eq!(rpc.code, expected_rpc);
        assert!(matches!(
            rpc.data.first(),
            Some(ErrorDetail::ErrorInfo { reason, domain, .. })
                if reason == expected_reason && domain == A2A_ERROR_DOMAIN
        ));
        let rpc_json = serde_json::to_value(&rpc).unwrap();
        assert_eq!(
            rpc_json["data"][0]["@type"],
            "type.googleapis.com/google.rpc.ErrorInfo"
        );
        assert_eq!(A2aError::from_jsonrpc_error(&rpc), err);

        // HTTP+JSON google.rpc.Status mapping & round-trip.
        let http_resp = err.to_http_error();
        assert_eq!(http_resp.status, expected_http);
        assert_eq!(http_resp.body.error.code, expected_http.as_u16());
        assert_eq!(http_resp.body.error.status, expected_grpc.as_str());
        assert_eq!(A2aError::from_http_error(&http_resp.body), err);

        // gRPC status + binary grpc-status-details-bin mapping & round-trip.
        let grpc = err.to_grpc_status();
        assert_eq!(grpc.code, expected_grpc);
        let b64 = grpc.details_bin_base64();
        let decoded_grpc = A2aError::from_grpc_status_details_base64(&b64).unwrap();
        assert_eq!(decoded_grpc, err);
    }
}

#[test]
fn standard_jsonrpc_and_enterprise_errors_preserve_bad_request_and_headers() {
    assert_eq!(
        A2aError::JsonParse {
            message: "bad json".to_owned()
        }
        .jsonrpc_code(),
        JSONRPC_PARSE_ERROR
    );
    assert_eq!(
        A2aError::InvalidRequest {
            message: "bad envelope".to_owned()
        }
        .jsonrpc_code(),
        JSONRPC_INVALID_REQUEST
    );
    assert_eq!(
        A2aError::MethodNotFound {
            method: "Foo".to_owned()
        }
        .jsonrpc_code(),
        JSONRPC_METHOD_NOT_FOUND
    );
    assert_eq!(
        A2aError::Internal {
            message: "boom".to_owned()
        }
        .jsonrpc_code(),
        JSONRPC_INTERNAL_ERROR
    );

    let bad_params = A2aError::invalid_params(
        "Invalid parameters",
        vec![
            FieldViolation::new("pageSize", "Must be between 1 and 100 inclusive, got 150"),
            FieldViolation::new("historyLength", "Must be non-negative integer, got -5"),
        ],
    );
    assert_eq!(bad_params.jsonrpc_code(), JSONRPC_INVALID_PARAMS);
    let rpc = bad_params.to_jsonrpc_error();
    let rpc_json = serde_json::to_value(&rpc).unwrap();
    assert_eq!(
        rpc_json["data"][0]["@type"],
        "type.googleapis.com/google.rpc.BadRequest"
    );
    assert_eq!(
        rpc_json["data"][0]["fieldViolations"][0]["field"],
        "pageSize"
    );
    assert_eq!(A2aError::from_jsonrpc_error(&rpc), bad_params);

    let grpc = bad_params.to_grpc_status();
    assert_eq!(grpc.code, GrpcCode::InvalidArgument);
    assert_eq!(
        A2aError::from_grpc_status_details_bin(&grpc.details_bin).unwrap(),
        bad_params
    );

    let unauth = A2aError::Unauthenticated {
        message: "missing bearer token".to_owned(),
        challenge: Some("Bearer realm=\"oms-a2a\"".to_owned()),
    };
    let http_unauth = unauth.to_http_error();
    assert_eq!(http_unauth.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        http_unauth.www_authenticate.as_deref(),
        Some("Bearer realm=\"oms-a2a\"")
    );
    assert_eq!(unauth.grpc_code(), GrpcCode::Unauthenticated);

    let denied = A2aError::PermissionDenied {
        message: "insufficient scope".to_owned(),
        required_scope: Some("tasks:write".to_owned()),
    };
    assert_eq!(denied.http_status(), StatusCode::FORBIDDEN);
    assert_eq!(denied.grpc_code(), GrpcCode::PermissionDenied);
    assert_eq!(
        A2aError::from_http_error(&denied.to_http_error().body),
        denied
    );

    let limited = A2aError::RateLimited {
        message: "too many requests".to_owned(),
        retry_after_secs: Some(30),
    };
    let http_limited = limited.to_http_error();
    assert_eq!(http_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(http_limited.retry_after_secs, Some(30));
    assert_eq!(limited.grpc_code(), GrpcCode::ResourceExhausted);
    assert_eq!(A2aError::from_http_error(&http_limited.body), limited);

    let too_large = A2aError::payload_too_large("raw part too big", 1024);
    assert_eq!(too_large.http_status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        A2aError::from_http_error(&too_large.to_http_error().body),
        too_large
    );
}
