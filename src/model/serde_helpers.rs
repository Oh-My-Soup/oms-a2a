//! Shared `ProtoJSON` deserialization helpers handling explicit JSON `null` as proto3 default
//! values and empty strings `""` as `None` for optional proto3 identifier/timestamp fields.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, de};

use crate::model::ids::Timestamp;

/// Deserialize a non-`Option` proto3 field, treating explicit JSON `null` as `T::default()`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Deserialize an optional proto3 string identifier (`Option<TaskId>`, `Option<ContextId>`,
/// `Option<TenantId>`, `Option<PushConfigId>`), treating both JSON `null` and `""` as `None`
/// (matching protobuf wire `"" -> None` and `EmitDefaultValues`).
pub(crate) fn deserialize_opt_id<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: FromStr,
    T::Err: fmt::Display,
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) if raw.is_empty() => Ok(None),
        Some(raw) => T::from_str(&raw).map(Some).map_err(de::Error::custom),
    }
}

/// Deserialize an optional proto3 `Timestamp`, treating both JSON `null` and `""` as `None`.
pub(crate) fn deserialize_opt_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<Timestamp>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) if raw.is_empty() => Ok(None),
        Some(raw) => Timestamp::parse_iso8601_utc(&raw)
            .map(Some)
            .map_err(de::Error::custom),
    }
}
