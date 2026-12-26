//! Canonical Protobuf wire codec for `lf.a2a.v1` and Google well-known/RPC types using `prost`
//! with zero external `protoc` dependency.

pub mod convert_card;
pub mod convert_core;
pub mod convert_requests;
pub mod messages;
pub mod well_known;

pub use messages::{
    ProtoAgentCapabilities, ProtoAgentCard, ProtoAgentCardSignature, ProtoAgentExtension,
    ProtoAgentInterface, ProtoAgentProvider, ProtoAgentSkill, ProtoApiKeySecurityScheme,
    ProtoArtifact, ProtoAuthenticationInfo, ProtoAuthorizationCodeOAuthFlow,
    ProtoCancelTaskRequest, ProtoClientCredentialsOAuthFlow,
    ProtoDeleteTaskPushNotificationConfigRequest, ProtoDeviceCodeOAuthFlow,
    ProtoGetExtendedAgentCardRequest, ProtoGetTaskPushNotificationConfigRequest,
    ProtoGetTaskRequest, ProtoHttpAuthSecurityScheme, ProtoImplicitOAuthFlow,
    ProtoListTaskPushNotificationConfigsRequest, ProtoListTaskPushNotificationConfigsResponse,
    ProtoListTasksRequest, ProtoListTasksResponse, ProtoMessage, ProtoMutualTlsSecurityScheme,
    ProtoOAuth2SecurityScheme, ProtoOAuthFlowKind, ProtoOAuthFlows,
    ProtoOpenIdConnectSecurityScheme, ProtoPart, ProtoPartContent, ProtoPasswordOAuthFlow,
    ProtoRole, ProtoSecurityRequirement, ProtoSecurityScheme, ProtoSecuritySchemeKind,
    ProtoSendMessageConfiguration, ProtoSendMessageRequest, ProtoSendMessageResponse,
    ProtoSendMessageResponsePayload, ProtoStreamResponse, ProtoStreamResponsePayload,
    ProtoStringList, ProtoSubscribeToTaskRequest, ProtoTask, ProtoTaskArtifactUpdateEvent,
    ProtoTaskPushNotificationConfig, ProtoTaskState, ProtoTaskStatus, ProtoTaskStatusUpdateEvent,
};
pub use well_known::{
    MAX_PROTO_STRUCT_DEPTH, ProtoAny, ProtoEmpty, ProtoListValue, ProtoStruct, ProtoTimestamp,
    ProtoValue, ProtoValueKind, RpcBadRequest, RpcErrorInfo, RpcFieldViolation, RpcStatus,
    TYPE_URL_BAD_REQUEST, TYPE_URL_ERROR_INFO, json_to_proto_value, metadata_to_proto_struct,
    proto_struct_to_metadata, proto_value_to_json,
};

use crate::error::A2aError;

/// Maximum permitted wire payload byte length when decoding a protobuf message (32 MiB).
pub const MAX_PROTO_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// Encode a canonical domain value into `lf.a2a.v1` protobuf wire bytes.
pub fn encode_domain<D, P>(domain: &D) -> Result<Vec<u8>, A2aError>
where
    P: prost::Message + for<'a> TryFrom<&'a D>,
    for<'a> <P as TryFrom<&'a D>>::Error: Into<A2aError>,
{
    let wire = P::try_from(domain).map_err(Into::into)?;
    Ok(wire.encode_to_vec())
}

/// Decode `lf.a2a.v1` protobuf wire bytes into a validated canonical domain value.
pub fn decode_domain<D, P>(bytes: &[u8]) -> Result<D, A2aError>
where
    P: prost::Message + Default,
    D: TryFrom<P>,
    D::Error: Into<A2aError>,
{
    if bytes.len() > MAX_PROTO_MESSAGE_BYTES {
        return Err(A2aError::payload_too_large(
            "protobuf message exceeds maximum permitted wire size",
            MAX_PROTO_MESSAGE_BYTES,
        ));
    }
    let wire = P::decode(bytes)
        .map_err(|err| A2aError::codec(format!("protobuf wire decode failed: {err}")))?;
    D::try_from(wire).map_err(Into::into)
}
