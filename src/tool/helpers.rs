//! Helper types, argument builders, secret-scrubbing JSON traversal, and UTF-8 truncation for
//! [`crate::tool::A2aClientTool`].

use oms_contracts::{NetworkProtocol, SecretHandleId};
use serde::Deserialize;

use crate::{
    client::ProtocolBinding,
    error::A2aError,
    model::{
        ContextId, ListTasksRequest, Message, MetadataMap, Part, PushConfigId, Role, SecretString,
        SendMessageConfiguration, SendMessageRequest, TaskId, TaskState, TenantId, Timestamp,
        ids::redact_url_for_debug, redact_secrets_in_text,
    },
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct A2aToolInput {
    pub(crate) operation: String,
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) binding: Option<String>,
    #[serde(default)]
    pub(crate) protocol_version: Option<String>,
    #[serde(default)]
    pub(crate) tenant: Option<String>,
    #[serde(default)]
    pub(crate) text: Option<String>,
    #[serde(default)]
    pub(crate) data: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) task_id: Option<String>,
    #[serde(default)]
    pub(crate) context_id: Option<String>,
    #[serde(default)]
    pub(crate) return_immediately: Option<bool>,
    #[serde(default)]
    pub(crate) history_length: Option<i32>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) page_size: Option<i32>,
    #[serde(default)]
    pub(crate) page_token: Option<String>,
    #[serde(default)]
    pub(crate) status_timestamp_after: Option<String>,
    #[serde(default)]
    pub(crate) include_artifacts: Option<bool>,
    #[serde(default)]
    pub(crate) config_id: Option<String>,
    #[serde(default)]
    pub(crate) webhook_url: Option<String>,
    #[serde(default)]
    pub(crate) webhook_token_handle: Option<SecretHandleId>,
    #[serde(default)]
    pub(crate) webhook_auth_scheme: Option<String>,
    #[serde(default)]
    pub(crate) webhook_auth_credentials_handle: Option<SecretHandleId>,
    #[serde(default)]
    pub(crate) metadata: Option<MetadataMap>,
    #[serde(default)]
    pub(crate) force_refresh: Option<bool>,
    #[serde(default)]
    pub(crate) card_json: Option<String>,
    #[serde(default)]
    pub(crate) jwks_json: Option<String>,
    #[serde(default)]
    pub(crate) jwks_url: Option<String>,
    #[serde(default)]
    pub(crate) verify_mode: Option<String>,
    #[serde(default)]
    pub(crate) allow_jku_fetch: Option<bool>,
}

pub(crate) fn build_send_request(input: &A2aToolInput) -> Result<SendMessageRequest, A2aError> {
    let mut parts = Vec::new();
    if let Some(text) = &input.text {
        parts.push(Part::text(text.clone()));
    }
    if let Some(data) = &input.data {
        parts.push(Part::data(data.clone()).with_media_type("application/json"));
    }
    if parts.is_empty() {
        return Err(A2aError::invalid_field(
            "text",
            "send/stream requires at least one of `text` or `data`",
        ));
    }

    let task_id = input
        .task_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(TaskId::new)
        .transpose()?;
    let context_id = input
        .context_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(ContextId::new)
        .transpose()?;
    let tenant = input
        .tenant
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(TenantId::new)
        .transpose()?;

    let mut msg = Message {
        message_id: crate::model::MessageId::generate(),
        context_id,
        task_id,
        role: Role::User,
        parts,
        metadata: input.metadata.clone(),
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    };
    if msg.metadata.as_ref().is_some_and(MetadataMap::is_empty) {
        msg.metadata = None;
    }

    let configuration = if input.return_immediately.is_some() || input.history_length.is_some() {
        Some(SendMessageConfiguration {
            accepted_output_modes: Vec::new(),
            task_push_notification_config: None,
            history_length: input.history_length,
            return_immediately: input.return_immediately.unwrap_or(false),
        })
    } else {
        None
    };

    Ok(SendMessageRequest {
        tenant,
        message: msg,
        configuration,
        metadata: None,
    })
}

pub(crate) fn build_list_tasks_request(
    input: &A2aToolInput,
    tenant: Option<TenantId>,
) -> Result<ListTasksRequest, A2aError> {
    let context_id = input
        .context_id
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(ContextId::new)
        .transpose()?;
    let status = match input.status.as_deref() {
        Some(raw) if !raw.is_empty() => Some(TaskState::from_proto_name(raw).ok_or_else(|| {
            A2aError::invalid_field("status", format!("invalid TaskState `{raw}`"))
        })?),
        _ => None,
    };
    let status_timestamp_after = input
        .status_timestamp_after
        .as_deref()
        .filter(|val| !val.is_empty())
        .map(Timestamp::parse_iso8601_utc)
        .transpose()?;
    Ok(ListTasksRequest {
        tenant,
        context_id,
        status,
        page_size: input.page_size,
        page_token: input.page_token.clone(),
        history_length: input.history_length,
        status_timestamp_after,
        include_artifacts: input.include_artifacts,
    })
}

pub(crate) fn required_task_id(input: &A2aToolInput) -> Result<TaskId, A2aError> {
    let raw = input
        .task_id
        .as_deref()
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            A2aError::invalid_field("taskId", "taskId is required for this operation")
        })?;
    Ok(TaskId::new(raw.trim())?)
}

pub(crate) fn required_config_id(input: &A2aToolInput) -> Result<PushConfigId, A2aError> {
    let raw = input
        .config_id
        .as_deref()
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            A2aError::invalid_field("configId", "configId is required for this operation")
        })?;
    Ok(PushConfigId::new(raw.trim())?)
}

pub(crate) fn parse_binding_arg(raw: &str) -> Result<ProtocolBinding, A2aError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "JSONRPC" | "JSON-RPC" => Ok(ProtocolBinding::JsonRpc),
        "HTTP+JSON" | "REST" => Ok(ProtocolBinding::HttpJson),
        "GRPC" => Ok(ProtocolBinding::Grpc),
        other => Err(A2aError::invalid_field(
            "binding",
            format!("unsupported binding `{other}` (expected JSONRPC, HTTP+JSON, or GRPC)"),
        )),
    }
}

pub(crate) fn url_to_network_protocol(url: &url::Url) -> NetworkProtocol {
    if url.scheme() == "https" {
        NetworkProtocol::Https
    } else {
        NetworkProtocol::Http
    }
}

pub(crate) fn scrub_tool_details_json(value: &mut serde_json::Value, secrets: &[&SecretString]) {
    scrub_tool_details_json_inner(value, secrets, 0);
}

fn scrub_tool_details_json_inner(
    value: &mut serde_json::Value,
    secrets: &[&SecretString],
    depth: usize,
) {
    if depth >= 64 {
        *value = serde_json::Value::String("<REDACTED_DEEP_VALUE>".to_owned());
        return;
    }
    match value {
        serde_json::Value::String(text) => {
            let mut scrubbed = redact_secrets_in_text(text, secrets);
            if (scrubbed.starts_with("http://") || scrubbed.starts_with("https://"))
                && (scrubbed.contains('?') || scrubbed.contains('@'))
            {
                scrubbed = redact_url_for_debug(&scrubbed);
            }
            *text = scrubbed;
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_tool_details_json_inner(item, secrets, depth.saturating_add(1));
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if is_secret_json_key(key) && !item.is_null() {
                    *item = serde_json::Value::String("<REDACTED>".to_owned());
                } else {
                    scrub_tool_details_json_inner(item, secrets, depth.saturating_add(1));
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn is_secret_json_key(key: &str) -> bool {
    matches!(
        key,
        "token"
            | "credentials"
            | "webhookToken"
            | "webhookAuthCredentials"
            | "access_token"
            | "refresh_token"
            | "client_secret"
            | "password"
            | "apiKey"
            | "authorization"
    )
}

pub(crate) fn to_json_value<T: serde::Serialize>(val: &T) -> Result<serde_json::Value, A2aError> {
    serde_json::to_value(val)
        .map_err(|err| A2aError::codec(format!("failed serializing tool result JSON: {err}")))
}

const TRUNCATION_SUFFIX: &str = "\n...<truncated>";

pub(crate) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes <= TRUNCATION_SUFFIX.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        return input.get(..end).unwrap_or("").to_owned();
    }
    let mut end = max_bytes.saturating_sub(TRUNCATION_SUFFIX.len());
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = input.get(..end).unwrap_or("");
    format!("{prefix}{TRUNCATION_SUFFIX}")
}

#[cfg(test)]
mod tests {
    use super::{TRUNCATION_SUFFIX, truncate_utf8};

    #[test]
    fn truncate_utf8_respects_exact_byte_budget_across_ascii_and_multibyte() {
        let ascii = "abcdefghij".repeat(20);
        let multibyte = "é🚀hello".repeat(30);

        for budget in [0, 1, 2, 3, 4, 10, 14, 15, 16, 17, 20, 64, 1_024] {
            let out_ascii = truncate_utf8(&ascii, budget);
            assert!(
                out_ascii.len() <= budget,
                "ASCII output {} exceeded budget {budget}",
                out_ascii.len()
            );

            let out_multi = truncate_utf8(&multibyte, budget);
            assert!(
                out_multi.len() <= budget,
                "UTF-8 output {} exceeded budget {budget}",
                out_multi.len()
            );
            if budget > TRUNCATION_SUFFIX.len() && multibyte.len() > budget {
                assert!(out_multi.ends_with(TRUNCATION_SUFFIX));
            }
        }

        // Inputs already within budget are returned verbatim without appending the suffix.
        assert_eq!(truncate_utf8("exact-15-bytes!", 15), "exact-15-bytes!");
        assert_eq!(truncate_utf8("short", 100), "short");
    }
}
