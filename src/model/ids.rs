//! Typed validated identifiers, redacted secret strings, metadata maps, and ISO 8601 UTC
//! timestamps for the canonical A2A v1.0.1 data model.

use std::{
    collections::BTreeMap,
    fmt,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use oms_security_runtime::{MAX_PROTECTED_SECRET_BYTES, ProtectedSecret, StreamingLiteralRedactor};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq as _;
use url::Url;
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Maximum UTF-8 byte length for A2A opaque resource identifiers (`TaskId`, `ContextId`, etc.).
pub const MAX_IDENTIFIER_BYTES: usize = 256;

/// Maximum UTF-8 byte length for an A2A extension URI.
pub const MAX_EXTENSION_URI_BYTES: usize = 2_048;

/// Minimum supported `google.protobuf.Timestamp` seconds (`0001-01-01T00:00:00Z`).
pub const MIN_TIMESTAMP_SECONDS: i64 = -62_135_596_800;

/// Maximum supported `google.protobuf.Timestamp` seconds (`9999-12-31T23:59:59Z`).
pub const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;

/// Maximum supported `google.protobuf.Timestamp` nanoseconds (`999_999_999`).
pub const MAX_TIMESTAMP_NANOS: i32 = 999_999_999;

/// Ordered key-value map corresponding to `google.protobuf.Struct` in `ProtoJSON`.
pub type MetadataMap = BTreeMap<String, serde_json::Value>;

/// Validation error returned when constructing a typed A2A identifier or timestamp.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// Identifier is empty or whitespace-only.
    #[error("{kind} must not be empty")]
    Empty {
        /// Human-readable identifier type name.
        kind: &'static str,
    },
    /// Identifier exceeds its maximum permitted byte length.
    #[error("{kind} exceeds maximum length of {max_bytes} bytes (got {actual_bytes})")]
    TooLong {
        /// Human-readable identifier type name.
        kind: &'static str,
        /// Maximum permitted byte length.
        max_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Identifier contains disallowed characters (control characters, null bytes, or path
    /// separators / traversal segments).
    #[error("{kind} contains disallowed character or sequence: {reason}")]
    InvalidCharacters {
        /// Human-readable identifier type name.
        kind: &'static str,
        /// Diagnostic description without echoing raw unsafe payloads.
        reason: &'static str,
    },
    /// Extension URI is not a valid absolute URI.
    #[error("invalid extension URI: {reason}")]
    InvalidUri {
        /// Reason the URI failed validation.
        reason: String,
    },
    /// Timestamp is out of range or does not conform to ISO 8601 UTC (`Z`) format.
    #[error("invalid ISO 8601 UTC timestamp: {reason}")]
    InvalidTimestamp {
        /// Diagnostic reason the timestamp failed validation.
        reason: String,
    },
}

fn validate_opaque_id(kind: &'static str, raw: &str) -> Result<(), ValidationError> {
    if raw.trim().is_empty() {
        return Err(ValidationError::Empty { kind });
    }
    if raw.len() > MAX_IDENTIFIER_BYTES {
        return Err(ValidationError::TooLong {
            kind,
            max_bytes: MAX_IDENTIFIER_BYTES,
            actual_bytes: raw.len(),
        });
    }
    if raw != raw.trim() {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "leading or trailing whitespace is forbidden",
        });
    }
    if raw.bytes().any(|byte| byte == 0) {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "null byte is forbidden",
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "control characters are forbidden",
        });
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "path separators ('/' or '\\\\') are forbidden",
        });
    }
    if raw.contains(['?', '#', '%', ':']) {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "URL structural characters ('?', '#', '%', ':') are forbidden",
        });
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(ValidationError::InvalidCharacters {
            kind,
            reason: "path traversal sequence '..' is forbidden",
        });
    }
    Ok(())
}

macro_rules! define_validated_id {
    ($name:ident, $kind:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct a new identifier from a string value.
            pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
                let text = value.into();
                validate_opaque_id($kind, &text)?;
                Ok(Self(text))
            }

            /// Generate a fresh random UUID v4 identifier.
            pub fn generate() -> Self {
                Self(Uuid::new_v4().to_string())
            }

            /// Borrow the validated identifier string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume this identifier and return the underlying `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&self.0)
                    .finish()
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                Self::new(text)
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(de::Error::custom)
            }
        }
    };
}

define_validated_id!(
    TaskId,
    "TaskId",
    "Validated server-generated unique identifier for an A2A `Task`."
);
define_validated_id!(
    ContextId,
    "ContextId",
    "Validated conversation/session context identifier grouping related A2A tasks and messages."
);
define_validated_id!(
    MessageId,
    "MessageId",
    "Validated unique identifier for an A2A `Message`."
);
define_validated_id!(
    ArtifactId,
    "ArtifactId",
    "Validated identifier for an A2A `Artifact` unique within its parent task."
);
define_validated_id!(
    PushConfigId,
    "PushConfigId",
    "Validated unique identifier for an A2A `TaskPushNotificationConfig`."
);
define_validated_id!(
    TenantId,
    "TenantId",
    "Validated opaque tenant routing identifier declared in `AgentInterface.tenant`."
);

/// Validated absolute URI identifying an A2A protocol extension (RFC 3986).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionUri(String);

impl ExtensionUri {
    /// Validate and construct an A2A extension URI.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let text = value.into();
        if text.is_empty() {
            return Err(ValidationError::Empty {
                kind: "ExtensionUri",
            });
        }
        if text.len() > MAX_EXTENSION_URI_BYTES {
            return Err(ValidationError::TooLong {
                kind: "ExtensionUri",
                max_bytes: MAX_EXTENSION_URI_BYTES,
                actual_bytes: text.len(),
            });
        }
        if text.bytes().any(|byte| byte == 0)
            || text.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            || text.contains(',')
        {
            return Err(ValidationError::InvalidCharacters {
                kind: "ExtensionUri",
                reason: "control characters, null bytes, whitespace, and ',' are forbidden",
            });
        }
        let parsed = Url::parse(&text).map_err(|err| ValidationError::InvalidUri {
            reason: err.to_string(),
        })?;
        if parsed.scheme().is_empty() {
            return Err(ValidationError::InvalidUri {
                reason: "URI scheme must not be empty".to_owned(),
            });
        }
        Ok(Self(text))
    }

    /// Borrow the validated URI string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume this URI and return the underlying `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for ExtensionUri {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ExtensionUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for ExtensionUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ExtensionUri")
            .field(&self.0)
            .finish()
    }
}

impl FromStr for ExtensionUri {
    type Err = ValidationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for ExtensionUri {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for ExtensionUri {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl Serialize for ExtensionUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ExtensionUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

/// Redacted, zeroize-on-drop secret string used for authentication tokens and credentials.
///
/// Equality comparisons run in constant time via `subtle::ConstantTimeEq`.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Construct a new secret string that is zeroized on drop and redacted in `Debug`/`Display`.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Expose the raw secret string slice strictly at security boundaries (e.g. wire serialization
    /// or outbound HTTP header injection).
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the underlying secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Byte length of the underlying secret string.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("\"<REDACTED>\"")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<REDACTED>")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

/// Redact credentials, query parameters, fragments, and opaque non-hierarchical payloads (such as
/// `data:` or `mailto:` URIs) from a URL string for safe `Debug` logging.
pub(crate) fn redact_url_for_debug(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return "<INVALID_OR_REDACTED_URL>".to_owned();
    };
    if parsed.cannot_be_a_base()
        || parsed.scheme().eq_ignore_ascii_case("data")
        || parsed.scheme().eq_ignore_ascii_case("blob")
    {
        return format!("{}:<REDACTED>", parsed.scheme());
    }
    let mut out = String::new();
    out.push_str(parsed.scheme());
    out.push_str("://");
    if !parsed.username().is_empty() || parsed.password().is_some() {
        out.push_str("<REDACTED>@");
    }
    if let Some(host) = parsed.host_str() {
        out.push_str(host);
    }
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(parsed.path());
    if parsed.query().is_some() {
        out.push_str("?<REDACTED>");
    }
    if parsed.fragment().is_some() {
        out.push_str("#<REDACTED>");
    }
    out
}

/// Redact all occurrences of the provided [`SecretString`] values inside `text` using the
/// Verus-backed [`StreamingLiteralRedactor`] from `oms-security-runtime` (failing closed on
/// oversized secrets rather than skipping them).
pub fn redact_secrets_in_text(text: &str, secrets: &[&SecretString]) -> String {
    let mut working = text.to_owned();
    let mut rules = Vec::new();
    let mut had_non_empty_secret = false;

    for (idx, secret) in secrets.iter().enumerate() {
        let raw = secret.expose_secret();
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        had_non_empty_secret = true;
        if bytes.len() > MAX_PROTECTED_SECRET_BYTES {
            // Never skip oversized secrets fail-open: scrub exact occurrences directly and also
            // register bounded chunks with the streaming redactor to catch truncated fragments.
            if working.contains(raw) {
                working = working.replace(raw, "<REDACTED>");
            }
            for (chunk_idx, chunk) in bytes.chunks(MAX_PROTECTED_SECRET_BYTES).enumerate() {
                if chunk.len() >= 16 {
                    rules.push(ProtectedSecret::new(
                        format!("a2a-secret-{idx}-chunk-{chunk_idx}"),
                        chunk.to_vec(),
                        b"<REDACTED>".to_vec(),
                    ));
                }
            }
            continue;
        }
        rules.push(ProtectedSecret::new(
            format!("a2a-secret-{idx}"),
            bytes.to_vec(),
            b"<REDACTED>".to_vec(),
        ));
    }

    if !had_non_empty_secret {
        return working;
    }
    if rules.is_empty() {
        // Fail closed if non-empty secrets were provided yet no streaming rules were built.
        return "<REDACTED>".to_owned();
    }
    let Ok(redactor) = StreamingLiteralRedactor::new(rules, MAX_PROTECTED_SECRET_BYTES) else {
        return "<REDACTED>".to_owned();
    };
    let redacted = redactor.redact_bytes(working.as_bytes());
    String::from_utf8_lossy(&redacted).into_owned()
}

/// Canonical UTC timestamp matching `google.protobuf.Timestamp` and ISO 8601 UTC (`Z`) `ProtoJSON`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    seconds: i64,
    nanos: i32,
}

impl Timestamp {
    /// Construct a validated UTC timestamp from Unix epoch seconds and non-negative sub-second
    /// nanoseconds (`0..=999_999_999`).
    pub fn new(seconds: i64, nanos: i32) -> Result<Self, ValidationError> {
        if !(MIN_TIMESTAMP_SECONDS..=MAX_TIMESTAMP_SECONDS).contains(&seconds) {
            return Err(ValidationError::InvalidTimestamp {
                reason: format!(
                    "seconds {seconds} outside valid range {MIN_TIMESTAMP_SECONDS}..={MAX_TIMESTAMP_SECONDS}"
                ),
            });
        }
        if !(0..=MAX_TIMESTAMP_NANOS).contains(&nanos) {
            return Err(ValidationError::InvalidTimestamp {
                reason: format!("nanos {nanos} outside valid range 0..={MAX_TIMESTAMP_NANOS}"),
            });
        }
        Ok(Self { seconds, nanos })
    }

    /// Capture the current wall-clock UTC timestamp.
    pub fn now_utc() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => {
                let secs = i64::try_from(duration.as_secs()).unwrap_or(MAX_TIMESTAMP_SECONDS);
                let subsec = i32::try_from(duration.subsec_nanos()).unwrap_or(0);
                Self {
                    seconds: secs.clamp(MIN_TIMESTAMP_SECONDS, MAX_TIMESTAMP_SECONDS),
                    nanos: subsec.clamp(0, MAX_TIMESTAMP_NANOS),
                }
            }
            Err(err) => {
                let before = err.duration();
                let secs = i64::try_from(before.as_secs()).unwrap_or(0);
                let subsec = i32::try_from(before.subsec_nanos()).unwrap_or(0);
                if subsec == 0 {
                    Self {
                        seconds: secs.saturating_neg().max(MIN_TIMESTAMP_SECONDS),
                        nanos: 0,
                    }
                } else {
                    let adj_secs = secs
                        .saturating_add(1)
                        .saturating_neg()
                        .max(MIN_TIMESTAMP_SECONDS);
                    let adj_nanos = 1_000_000_000_i32.saturating_sub(subsec);
                    Self {
                        seconds: adj_secs,
                        nanos: adj_nanos.clamp(0, MAX_TIMESTAMP_NANOS),
                    }
                }
            }
        }
    }

    /// Seconds since the Unix epoch (`1970-01-01T00:00:00Z`).
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    /// Non-negative nanoseconds fraction (`0..=999_999_999`).
    pub const fn nanos(self) -> i32 {
        self.nanos
    }

    /// Parse an ISO 8601 UTC timestamp ending in `'Z'` (e.g. `2025-10-28T10:30:00.000Z`).
    ///
    /// Per A2A Section 5.6.1, non-UTC timezone offsets are rejected.
    pub fn parse_iso8601_utc(input: &str) -> Result<Self, ValidationError> {
        let Some(body) = input.strip_suffix('Z') else {
            return Err(ValidationError::InvalidTimestamp {
                reason: "timestamp must use UTC 'Z' suffix".to_owned(),
            });
        };
        let Some((date_part, time_part)) = body.split_once('T') else {
            return Err(ValidationError::InvalidTimestamp {
                reason: "timestamp must separate date and time with 'T'".to_owned(),
            });
        };

        let (year, month, day) = parse_date_ymd(date_part)?;
        let (hour, minute, second, nanos) = parse_time_hms_frac(time_part)?;

        let days = days_from_civil(year, month, day);
        let day_secs =
            days.checked_mul(86_400)
                .ok_or_else(|| ValidationError::InvalidTimestamp {
                    reason: "timestamp day calculation overflowed".to_owned(),
                })?;
        let time_secs = i64::from(hour)
            .checked_mul(3_600)
            .and_then(|val| val.checked_add(i64::from(minute).checked_mul(60)?))
            .and_then(|val| val.checked_add(i64::from(second)))
            .ok_or_else(|| ValidationError::InvalidTimestamp {
                reason: "timestamp time calculation overflowed".to_owned(),
            })?;
        let total_secs =
            day_secs
                .checked_add(time_secs)
                .ok_or_else(|| ValidationError::InvalidTimestamp {
                    reason: "timestamp seconds overflowed".to_owned(),
                })?;

        Self::new(total_secs, nanos)
    }

    /// Format as canonical ISO 8601 UTC (`Z`) string following `ProtoJSON` precision rules
    /// (0, 3, 6, or 9 fractional digits).
    pub fn to_iso8601_utc(self) -> String {
        let days = self.seconds.div_euclid(86_400);
        let secs_of_day = self.seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;

        if self.nanos == 0 {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        } else if self.nanos % 1_000_000 == 0 {
            let millis = self.nanos / 1_000_000;
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
        } else if self.nanos % 1_000 == 0 {
            let micros = self.nanos / 1_000;
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
        } else {
            let nanos = self.nanos;
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_iso8601_utc())
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Timestamp")
            .field(&self.to_iso8601_utc())
            .finish()
    }
}

impl FromStr for Timestamp {
    type Err = ValidationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse_iso8601_utc(text)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_iso8601_utc())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_iso8601_utc(&raw).map_err(de::Error::custom)
    }
}

fn parse_fixed_digits<T>(raw: &str, expected_len: usize, field: &str) -> Result<T, ValidationError>
where
    T: FromStr,
{
    if raw.len() != expected_len || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ValidationError::InvalidTimestamp {
            reason: format!("{field} must be exactly {expected_len} ASCII digits"),
        });
    }
    raw.parse::<T>()
        .map_err(|_err| ValidationError::InvalidTimestamp {
            reason: format!("invalid {field} digits"),
        })
}

fn parse_date_ymd(date_part: &str) -> Result<(i32, u32, u32), ValidationError> {
    let mut parts = date_part.split('-');
    let Some(year_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing year".to_owned(),
        });
    };
    let Some(month_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing month".to_owned(),
        });
    };
    let Some(day_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing day".to_owned(),
        });
    };
    if parts.next().is_some() {
        return Err(ValidationError::InvalidTimestamp {
            reason: "unexpected extra date components".to_owned(),
        });
    }
    let year: i32 = parse_fixed_digits(year_str, 4, "year")?;
    let month: u32 = parse_fixed_digits(month_str, 2, "month")?;
    let day: u32 = parse_fixed_digits(day_str, 2, "day")?;
    if !(1..=9_999).contains(&year) {
        return Err(ValidationError::InvalidTimestamp {
            reason: "year must be in 0001..=9999".to_owned(),
        });
    }
    if !(1..=12).contains(&month) {
        return Err(ValidationError::InvalidTimestamp {
            reason: "month must be in 01..=12".to_owned(),
        });
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(ValidationError::InvalidTimestamp {
            reason: format!("day {day} invalid for {year:04}-{month:02}"),
        });
    }
    Ok((year, month, day))
}

fn parse_time_hms_frac(time_part: &str) -> Result<(u32, u32, u32, i32), ValidationError> {
    let (hms_part, frac_opt) = match time_part.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_part, None),
    };
    let mut parts = hms_part.split(':');
    let Some(hour_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing hour".to_owned(),
        });
    };
    let Some(minute_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing minute".to_owned(),
        });
    };
    let Some(second_str) = parts.next() else {
        return Err(ValidationError::InvalidTimestamp {
            reason: "missing second".to_owned(),
        });
    };
    if parts.next().is_some() {
        return Err(ValidationError::InvalidTimestamp {
            reason: "unexpected extra time components".to_owned(),
        });
    }
    let hour: u32 = parse_fixed_digits(hour_str, 2, "hour")?;
    let minute: u32 = parse_fixed_digits(minute_str, 2, "minute")?;
    let second: u32 = parse_fixed_digits(second_str, 2, "second")?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(ValidationError::InvalidTimestamp {
            reason: "time component out of range".to_owned(),
        });
    }

    let nanos = match frac_opt {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(ValidationError::InvalidTimestamp {
                    reason: "fractional seconds must be 1..=9 ASCII digits".to_owned(),
                });
            }
            let mut value: i32 = 0;
            for byte in frac.bytes() {
                let digit = i32::from(byte.saturating_sub(b'0'));
                value = value
                    .checked_mul(10)
                    .and_then(|acc| acc.checked_add(digit))
                    .ok_or_else(|| ValidationError::InvalidTimestamp {
                        reason: "fractional seconds overflowed".to_owned(),
                    })?;
            }
            let remaining = 9_usize.saturating_sub(frac.len());
            for _ in 0..remaining {
                value = value
                    .checked_mul(10)
                    .ok_or_else(|| ValidationError::InvalidTimestamp {
                        reason: "fractional seconds scaling overflowed".to_owned(),
                    })?;
            }
            value
        }
    };
    Ok((hour, minute, second, nanos))
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian calendar algorithm converting civil date to Unix days.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let adj_year = i64::from(year).saturating_sub(i64::from(month <= 2));
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.saturating_sub(era.saturating_mul(400));
    let adj_month = if month > 2 {
        i64::from(month).saturating_sub(3)
    } else {
        i64::from(month).saturating_add(9)
    };
    let doy = adj_month
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5)
        .saturating_add(i64::from(day))
        .saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.div_euclid(4))
        .saturating_sub(yoe.div_euclid(100))
        .saturating_add(doy);
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// Howard Hinnant's proleptic Gregorian calendar algorithm converting Unix days to civil date.
fn civil_from_days(unix_days: i64) -> (i64, i64, i64) {
    let shifted = unix_days.saturating_add(719_468);
    let era = shifted.div_euclid(146_097);
    let doe = shifted.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe.div_euclid(1_460))
        .saturating_add(doe.div_euclid(36_524))
        .saturating_sub(doe.div_euclid(146_096))
        .div_euclid(365);
    let base_year = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.div_euclid(4))
            .saturating_sub(yoe.div_euclid(100)),
    );
    let mp = doy.saturating_mul(5).saturating_add(2).div_euclid(153);
    let day = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).div_euclid(5))
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = base_year.saturating_add(i64::from(month <= 2));
    (year, month, day)
}
