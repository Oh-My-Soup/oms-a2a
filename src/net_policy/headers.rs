//! A2A service parameter (`A2A-Version`, `A2A-Extensions`) negotiation and validation helpers
//! (Spec Sections 3.2.6, 3.3.4, 3.6, 4.6, 14.2.1, and 14.2.2).

use std::collections::BTreeSet;

use http::HeaderMap;

use crate::{
    HEADER_A2A_EXTENSIONS, HEADER_A2A_VERSION,
    compat::ProtocolVersion,
    error::A2aError,
    model::{AgentCard, ExtensionUri},
    net_policy::MAX_REQUEST_EXTENSIONS,
};

/// Maximum cumulative byte length permitted across all `A2A-Extensions` header values (`CS-37`).
pub const MAX_EXTENSIONS_HEADER_BYTES: usize = 16 * 1024;

/// Maximum raw comma-separated segments scanned across all `A2A-Extensions` headers before failing
/// closed (prevents CPU exhaustion from repeated commas or duplicate URI floods).
pub const MAX_EXTENSION_HEADER_SEGMENTS: usize = 128;

/// Negotiate the `A2A-Version` service parameter from HTTP / gRPC metadata headers and optional
/// `?A2A-Version=` query parameter per A2A Section 3.6.
///
/// - Checks both the `A2A-Version` header and `?A2A-Version=` query parameter (Section 3.6.1).
/// - Rejects conflicting duplicate headers, conflicting query values, or conflicting header vs
///   query values with [`A2aError::VersionNotSupported`] (`-32009`).
/// - Ignores patch numbers (`"1.0.1"` -> `1.0`, `"0.3.0"` -> `0.3`) per Section 3.6.
/// - Interprets absent or empty value as [`ProtocolVersion::V0_3`] per Section 3.6.2 (verified
///   against `supported`).
pub fn negotiate_a2a_version(
    headers: &HeaderMap,
    query: Option<&str>,
    supported: &[ProtocolVersion],
) -> Result<ProtocolVersion, A2aError> {
    let supported_strs = || {
        supported
            .iter()
            .map(|ver| ver.as_str().to_owned())
            .collect::<Vec<_>>()
    };

    let mut selected: Option<ProtocolVersion> = None;

    for value in headers.get_all(HEADER_A2A_VERSION) {
        let raw = value
            .to_str()
            .map_err(|_err| A2aError::version_not_supported("<non-ascii>", supported_strs()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = ProtocolVersion::negotiate(Some(trimmed), supported)?;
        if let Some(prev) = selected {
            if prev != parsed {
                return Err(A2aError::version_not_supported(
                    format!("{prev},{parsed}"),
                    supported_strs(),
                ));
            }
        } else {
            selected = Some(parsed);
        }
    }

    if let Some(raw_query) = query {
        for (key, val) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if key.eq_ignore_ascii_case(HEADER_A2A_VERSION) {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = ProtocolVersion::negotiate(Some(trimmed), supported)?;
                if let Some(prev) = selected {
                    if prev != parsed {
                        return Err(A2aError::version_not_supported(
                            format!("{prev},{parsed}"),
                            supported_strs(),
                        ));
                    }
                } else {
                    selected = Some(parsed);
                }
            }
        }
    }

    match selected {
        Some(ver) => Ok(ver),
        None => ProtocolVersion::negotiate(None, supported),
    }
}

/// Negotiate the `A2A-Version` HTTP / gRPC metadata header (Section 3.6 & 14.2.1).
///
/// - When the header is present and non-empty, validates `Major.Minor` (ignoring optional patch)
///   against `supported`, returning [`A2aError::VersionNotSupported`] (`-32009`) for unsupported or
///   conflicting versions.
/// - Per Section 3.6.2, absent or empty values are interpreted as [`ProtocolVersion::V0_3`].
pub fn negotiate_a2a_version_headers(
    headers: &HeaderMap,
    supported: &[ProtocolVersion],
) -> Result<ProtocolVersion, A2aError> {
    negotiate_a2a_version(headers, None, supported)
}

/// Parse all `A2A-Extensions` header / gRPC metadata values into validated [`ExtensionUri`]s
/// (Section 3.2.6 & 14.2.2) with strict byte-length and segment-count bounds.
pub fn parse_a2a_extensions_headers(headers: &HeaderMap) -> Result<Vec<ExtensionUri>, A2aError> {
    let mut extensions = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total_bytes: usize = 0;
    let mut total_segments: usize = 0;

    for value in headers.get_all(HEADER_A2A_EXTENSIONS) {
        total_bytes = total_bytes.saturating_add(value.as_bytes().len());
        if total_bytes > MAX_EXTENSIONS_HEADER_BYTES {
            return Err(A2aError::invalid_field(
                HEADER_A2A_EXTENSIONS,
                format!(
                    "A2A-Extensions headers exceed maximum size of {MAX_EXTENSIONS_HEADER_BYTES} bytes"
                ),
            ));
        }
        let raw = value.to_str().map_err(|_err| {
            A2aError::invalid_field(
                HEADER_A2A_EXTENSIONS,
                "A2A-Extensions header must be valid ASCII/UTF-8",
            )
        })?;
        for part in raw.split(',') {
            total_segments = total_segments.saturating_add(1);
            if total_segments > MAX_EXTENSION_HEADER_SEGMENTS {
                return Err(A2aError::invalid_field(
                    HEADER_A2A_EXTENSIONS,
                    format!(
                        "A2A-Extensions exceeds maximum of {MAX_EXTENSION_HEADER_SEGMENTS} header segments"
                    ),
                ));
            }
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if extensions.len() >= MAX_REQUEST_EXTENSIONS {
                return Err(A2aError::invalid_field(
                    HEADER_A2A_EXTENSIONS,
                    format!(
                        "A2A-Extensions exceeds maximum of {MAX_REQUEST_EXTENSIONS} extensions"
                    ),
                ));
            }
            let uri = ExtensionUri::new(trimmed).map_err(|err| {
                A2aError::invalid_field(
                    HEADER_A2A_EXTENSIONS,
                    format!("invalid extension URI in A2A-Extensions header: {err}"),
                )
            })?;
            if seen.insert(uri.clone()) {
                extensions.push(uri);
            }
        }
    }

    Ok(extensions)
}

/// Enforce that `requested` includes every extension marked `required: true` in `card`
/// (Section 3.3.4 & 4.6.3), returning [`A2aError::ExtensionSupportRequired`] (`-32008`) if any
/// required extension is missing.
pub fn enforce_required_extensions(
    card: &AgentCard,
    requested: &[ExtensionUri],
) -> Result<(), A2aError> {
    let missing: Vec<String> = card
        .capabilities
        .extensions
        .iter()
        .filter(|ext| ext.required)
        .filter(|ext| !requested.contains(&ext.uri))
        .map(|ext| ext.uri.as_str().to_owned())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(A2aError::extension_support_required(missing))
    }
}

/// Compute the subset of `requested` extensions that are declared as supported on `card`, formatted
/// as a comma-separated `A2A-Extensions` response header value (Section 4.6).
pub fn activated_extensions_header(card: &AgentCard, requested: &[ExtensionUri]) -> Option<String> {
    if requested.is_empty() || card.capabilities.extensions.is_empty() {
        return None;
    }
    let supported: BTreeSet<&str> = card
        .capabilities
        .extensions
        .iter()
        .map(|ext| ext.uri.as_str())
        .collect();
    let activated: Vec<&str> = requested
        .iter()
        .map(ExtensionUri::as_str)
        .filter(|uri| supported.contains(uri))
        .collect();
    if activated.is_empty() {
        None
    } else {
        Some(activated.join(","))
    }
}
