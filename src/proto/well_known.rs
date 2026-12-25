//! Hand-authored `prost::Message` wire definitions for Google well-known protobuf types
//! (`google.protobuf.{Timestamp, Struct, Value, ListValue, Empty, Any}`) and Google RPC error
//! types (`google.rpc.{Status, ErrorInfo, BadRequest, FieldViolation}`), requiring zero `protoc`
//! binary.

use std::collections::BTreeMap;

use crate::model::{MetadataMap, Timestamp};

/// Type URL for `google.rpc.ErrorInfo` inside `google.protobuf.Any` and `ProtoJSON` `@type`.
pub const TYPE_URL_ERROR_INFO: &str = "type.googleapis.com/google.rpc.ErrorInfo";

/// Type URL for `google.rpc.BadRequest` inside `google.protobuf.Any` and `ProtoJSON` `@type`.
pub const TYPE_URL_BAD_REQUEST: &str = "type.googleapis.com/google.rpc.BadRequest";

/// Maximum recursion depth when converting nested `google.protobuf.Value`/`Struct` graphs.
pub const MAX_PROTO_STRUCT_DEPTH: usize = 128;

/// Maximum total value/field nodes permitted when converting a `google.protobuf.Value`/`Struct`
/// graph (prevents 2-byte/element protobuf memory amplification, `CS-37`).
pub const MAX_PROTO_VALUE_NODES: usize = 16_384;

/// Wire representation of `google.protobuf.Timestamp`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ProtoTimestamp {
    /// Seconds of UTC time since Unix epoch `1970-01-01T00:00:00Z`.
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    /// Non-negative fractions of a second at nanosecond resolution (`0..=999_999_999`).
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

impl From<Timestamp> for ProtoTimestamp {
    fn from(value: Timestamp) -> Self {
        Self {
            seconds: value.seconds(),
            nanos: value.nanos(),
        }
    }
}

impl TryFrom<ProtoTimestamp> for Timestamp {
    type Error = crate::model::ValidationError;

    fn try_from(value: ProtoTimestamp) -> Result<Self, Self::Error> {
        Self::new(value.seconds, value.nanos)
    }
}

/// Wire representation of `google.protobuf.Empty`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ProtoEmpty {}

/// Wire representation of `google.protobuf.Any`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAny {
    /// Type URL identifying the serialized protobuf message type.
    #[prost(string, tag = "1")]
    pub type_url: String,
    /// Serialized protobuf wire bytes of the packed message.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// Wire representation of `google.protobuf.Struct`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoStruct {
    /// Ordered map of dynamically typed field values.
    #[prost(btree_map = "string, message", tag = "1")]
    pub fields: BTreeMap<String, ProtoValue>,
}

/// Wire representation of `google.protobuf.ListValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoListValue {
    /// Ordered sequence of dynamically typed values.
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<ProtoValue>,
}

/// Discriminated union of values inside `google.protobuf.Value`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoValueKind {
    /// JSON `null` (`NullValue.NULL_VALUE = 0`).
    #[prost(int32, tag = "1")]
    NullValue(i32),
    /// JSON IEEE-754 double number.
    #[prost(double, tag = "2")]
    NumberValue(f64),
    /// JSON UTF-8 string.
    #[prost(string, tag = "3")]
    StringValue(String),
    /// JSON boolean.
    #[prost(bool, tag = "4")]
    BoolValue(bool),
    /// JSON object (`google.protobuf.Struct`).
    #[prost(message, tag = "5")]
    StructValue(ProtoStruct),
    /// JSON array (`google.protobuf.ListValue`).
    #[prost(message, tag = "6")]
    ListValue(ProtoListValue),
}

/// Wire representation of `google.protobuf.Value`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoValue {
    /// Active value variant.
    #[prost(oneof = "ProtoValueKind", tags = "1, 2, 3, 4, 5, 6")]
    pub kind: Option<ProtoValueKind>,
}

/// Wire representation of `google.rpc.Status`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RpcStatus {
    /// gRPC canonical status code (`google.rpc.Code`).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Human-readable developer-facing error message.
    #[prost(string, tag = "2")]
    pub message: String,
    /// Structured error details packed as `google.protobuf.Any`.
    #[prost(message, repeated, tag = "3")]
    pub details: Vec<ProtoAny>,
}

/// Wire representation of `google.rpc.ErrorInfo`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RpcErrorInfo {
    /// Reason constant in `UPPER_SNAKE_CASE` (e.g. `TASK_NOT_FOUND`).
    #[prost(string, tag = "1")]
    pub reason: String,
    /// Logical error domain (e.g. `a2a-protocol.org`).
    #[prost(string, tag = "2")]
    pub domain: String,
    /// Additional structured string context metadata.
    #[prost(btree_map = "string, string", tag = "3")]
    pub metadata: BTreeMap<String, String>,
}

/// Wire representation of `google.rpc.BadRequest.FieldViolation`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RpcFieldViolation {
    /// Dot-separated path of the invalid request field.
    #[prost(string, tag = "1")]
    pub field: String,
    /// Human-readable description of why the field failed validation.
    #[prost(string, tag = "2")]
    pub description: String,
}

/// Wire representation of `google.rpc.BadRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RpcBadRequest {
    /// List of all parameter field violations.
    #[prost(message, repeated, tag = "1")]
    pub field_violations: Vec<RpcFieldViolation>,
}

impl ProtoAny {
    /// Pack a `prost::Message` into `google.protobuf.Any`.
    pub fn pack<M: prost::Message>(type_url: impl Into<String>, message: &M) -> Self {
        Self {
            type_url: type_url.into(),
            value: message.encode_to_vec(),
        }
    }

    /// Decode this `Any` payload into `M` if `type_url` matches `expected_type_url`.
    pub fn unpack<M: prost::Message + Default>(
        &self,
        expected_type_url: &str,
    ) -> Result<M, String> {
        if self.type_url != expected_type_url {
            return Err(format!(
                "Any type_url mismatch: expected `{expected_type_url}`, got `{}`",
                self.type_url
            ));
        }
        M::decode(self.value.as_slice())
            .map_err(|err| format!("failed decoding `{expected_type_url}` from Any: {err}"))
    }
}

/// Convert a [`MetadataMap`] into a `google.protobuf.Struct` with bounded nesting depth and node
/// count.
pub fn metadata_to_proto_struct(map: &MetadataMap) -> Result<ProtoStruct, String> {
    let mut budget = MAX_PROTO_VALUE_NODES;
    json_object_to_proto_struct(map, 0, &mut budget)
}

/// Convert a `google.protobuf.Struct` into a [`MetadataMap`] with bounded nesting depth and node
/// count.
pub fn proto_struct_to_metadata(proto: &ProtoStruct) -> Result<MetadataMap, String> {
    let mut budget = MAX_PROTO_VALUE_NODES;
    proto_struct_to_metadata_inner(proto, 0, &mut budget)
}

/// Convert an arbitrary `serde_json::Value` into `google.protobuf.Value`.
pub fn json_to_proto_value(value: &serde_json::Value) -> Result<ProtoValue, String> {
    let mut budget = MAX_PROTO_VALUE_NODES;
    json_to_proto_value_inner(value, 0, &mut budget)
}

/// Convert a `google.protobuf.Value` into `serde_json::Value`.
pub fn proto_value_to_json(value: &ProtoValue) -> Result<serde_json::Value, String> {
    let mut budget = MAX_PROTO_VALUE_NODES;
    proto_value_to_json_inner(value, 0, &mut budget)
}

fn consume_node_budget(budget: &mut usize, count: usize) -> Result<(), String> {
    *budget = budget.checked_sub(count).ok_or_else(|| {
        format!("Protobuf Struct/Value node count exceeds maximum of {MAX_PROTO_VALUE_NODES}")
    })?;
    Ok(())
}

fn json_object_to_proto_struct(
    map: &BTreeMap<String, serde_json::Value>,
    depth: usize,
    budget: &mut usize,
) -> Result<ProtoStruct, String> {
    if depth >= MAX_PROTO_STRUCT_DEPTH {
        return Err(format!(
            "JSON struct nesting exceeds maximum depth of {MAX_PROTO_STRUCT_DEPTH}"
        ));
    }
    consume_node_budget(budget, 1)?;
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| "depth counter overflow".to_owned())?;
    let mut fields = BTreeMap::new();
    for (key, val) in map {
        fields.insert(
            key.clone(),
            json_to_proto_value_inner(val, next_depth, budget)?,
        );
    }
    Ok(ProtoStruct { fields })
}

fn json_to_proto_value_inner(
    value: &serde_json::Value,
    depth: usize,
    budget: &mut usize,
) -> Result<ProtoValue, String> {
    if depth >= MAX_PROTO_STRUCT_DEPTH {
        return Err(format!(
            "JSON value nesting exceeds maximum depth of {MAX_PROTO_STRUCT_DEPTH}"
        ));
    }
    consume_node_budget(budget, 1)?;
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| "depth counter overflow".to_owned())?;
    let kind = match value {
        serde_json::Value::Null => ProtoValueKind::NullValue(0),
        serde_json::Value::Bool(flag) => ProtoValueKind::BoolValue(*flag),
        serde_json::Value::Number(num) => {
            let float = num
                .as_f64()
                .ok_or_else(|| "JSON number cannot be represented as finite f64".to_owned())?;
            if !float.is_finite() {
                return Err(
                    "non-finite floating point numbers are not valid in Protobuf Struct/Value"
                        .to_owned(),
                );
            }
            ProtoValueKind::NumberValue(float)
        }
        serde_json::Value::String(text) => ProtoValueKind::StringValue(text.clone()),
        serde_json::Value::Array(items) => {
            if items.len() > *budget {
                return Err(format!(
                    "Protobuf ListValue exceeds maximum node budget of {MAX_PROTO_VALUE_NODES}"
                ));
            }
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(json_to_proto_value_inner(item, next_depth, budget)?);
            }
            ProtoValueKind::ListValue(ProtoListValue { values })
        }
        serde_json::Value::Object(obj) => {
            if obj.len() > *budget {
                return Err(format!(
                    "Protobuf Struct exceeds maximum node budget of {MAX_PROTO_VALUE_NODES}"
                ));
            }
            let mut fields = BTreeMap::new();
            for (key, item) in obj {
                fields.insert(
                    key.clone(),
                    json_to_proto_value_inner(item, next_depth, budget)?,
                );
            }
            ProtoValueKind::StructValue(ProtoStruct { fields })
        }
    };
    Ok(ProtoValue { kind: Some(kind) })
}

fn proto_struct_to_metadata_inner(
    proto: &ProtoStruct,
    depth: usize,
    budget: &mut usize,
) -> Result<MetadataMap, String> {
    if depth >= MAX_PROTO_STRUCT_DEPTH {
        return Err(format!(
            "Protobuf Struct nesting exceeds maximum depth of {MAX_PROTO_STRUCT_DEPTH}"
        ));
    }
    consume_node_budget(budget, 1)?;
    if proto.fields.len() > *budget {
        return Err(format!(
            "Protobuf Struct exceeds maximum node budget of {MAX_PROTO_VALUE_NODES}"
        ));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| "depth counter overflow".to_owned())?;
    let mut out = BTreeMap::new();
    for (key, val) in &proto.fields {
        out.insert(
            key.clone(),
            proto_value_to_json_inner(val, next_depth, budget)?,
        );
    }
    Ok(out)
}

fn proto_value_to_json_inner(
    value: &ProtoValue,
    depth: usize,
    budget: &mut usize,
) -> Result<serde_json::Value, String> {
    if depth >= MAX_PROTO_STRUCT_DEPTH {
        return Err(format!(
            "Protobuf Value nesting exceeds maximum depth of {MAX_PROTO_STRUCT_DEPTH}"
        ));
    }
    consume_node_budget(budget, 1)?;
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| "depth counter overflow".to_owned())?;
    let Some(kind) = &value.kind else {
        return Ok(serde_json::Value::Null);
    };
    match kind {
        ProtoValueKind::NullValue(_) => Ok(serde_json::Value::Null),
        ProtoValueKind::BoolValue(flag) => Ok(serde_json::Value::Bool(*flag)),
        ProtoValueKind::StringValue(text) => Ok(serde_json::Value::String(text.clone())),
        ProtoValueKind::NumberValue(float) => {
            if !float.is_finite() {
                return Err(
                    "non-finite floating point number in google.protobuf.Value cannot map to JSON"
                        .to_owned(),
                );
            }
            let number = serde_json::Number::from_f64(*float).ok_or_else(|| {
                "floating point number in google.protobuf.Value cannot map to serde_json::Number"
                    .to_owned()
            })?;
            Ok(serde_json::Value::Number(number))
        }
        ProtoValueKind::ListValue(list) => {
            if list.values.len() > *budget {
                return Err(format!(
                    "Protobuf ListValue exceeds maximum node budget of {MAX_PROTO_VALUE_NODES}"
                ));
            }
            let mut items = Vec::with_capacity(list.values.len());
            for item in &list.values {
                items.push(proto_value_to_json_inner(item, next_depth, budget)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        ProtoValueKind::StructValue(struct_val) => {
            if struct_val.fields.len() > *budget {
                return Err(format!(
                    "Protobuf Struct exceeds maximum node budget of {MAX_PROTO_VALUE_NODES}"
                ));
            }
            let mut obj = serde_json::Map::with_capacity(struct_val.fields.len());
            for (key, item) in &struct_val.fields {
                obj.insert(
                    key.clone(),
                    proto_value_to_json_inner(item, next_depth, budget)?,
                );
            }
            Ok(serde_json::Value::Object(obj))
        }
    }
}
