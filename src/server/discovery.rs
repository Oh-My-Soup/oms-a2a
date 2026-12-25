//! Public Agent Card discovery endpoints (`/.well-known/agent-card.json`, optional v0.3.0
//! `/.well-known/agent.json`, and optional `/.well-known/jwks.json`) with deterministic SHA-256
//! `ETag`, `Cache-Control`, and conditional `If-None-Match` -> `304 Not Modified` handling
//! (Section 8.2, 8.6, 14.3).

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode, header};
use sha2::{Digest as _, Sha256};

use crate::{
    compat::v1_card_to_v03, error::A2aError, model::AgentCard, server::sse::ChannelBody,
    signing::Jwks,
};

/// Well-known v0.3.0 legacy Agent Card discovery path.
pub const WELL_KNOWN_V03_AGENT_CARD_PATH: &str = "/.well-known/agent.json";

/// Well-known JWKS public key discovery path.
pub const WELL_KNOWN_JWKS_PATH: &str = "/.well-known/jwks.json";

/// Pre-rendered public discovery documents with deterministic SHA-256 strong `ETag`s.
#[derive(Debug, Clone)]
pub(crate) struct DiscoveryDocuments {
    v1_card_bytes: Bytes,
    v1_card_etag: String,
    v03_card: Option<(Bytes, String)>,
    jwks: Option<(Bytes, String)>,
    cache_control: String,
}

impl DiscoveryDocuments {
    pub(crate) fn build(
        public_card: &AgentCard,
        enable_v03_alias: bool,
        jwks: Option<&Jwks>,
        cache_control: String,
    ) -> Result<Self, A2aError> {
        let v1_vec = serde_json::to_vec(public_card).map_err(|err| {
            A2aError::codec(format!("failed serializing public AgentCard JSON: {err}"))
        })?;
        let v1_card_etag = sha256_etag(&v1_vec);
        let v1_card_bytes = Bytes::from(v1_vec);

        let v03_card = if enable_v03_alias {
            let v03 = v1_card_to_v03(public_card)?;
            let v03_vec = serde_json::to_vec(&v03).map_err(|err| {
                A2aError::codec(format!("failed serializing v0.3.0 AgentCard JSON: {err}"))
            })?;
            let etag = sha256_etag(&v03_vec);
            Some((Bytes::from(v03_vec), etag))
        } else {
            None
        };

        let jwks_doc = match jwks {
            Some(set) => {
                let bytes = serde_json::to_vec(set).map_err(|err| {
                    A2aError::codec(format!("failed serializing public JWKS JSON: {err}"))
                })?;
                let etag = sha256_etag(&bytes);
                Some((Bytes::from(bytes), etag))
            }
            None => None,
        };

        Ok(Self {
            v1_card_bytes,
            v1_card_etag,
            v03_card,
            jwks: jwks_doc,
            cache_control,
        })
    }

    pub(crate) fn serve_v1_card(
        &self,
        req_headers: &HeaderMap,
        hsts_value: Option<&str>,
    ) -> Response<ChannelBody> {
        serve_cached_json(
            req_headers,
            &self.v1_card_bytes,
            &self.v1_card_etag,
            &self.cache_control,
            hsts_value,
        )
    }

    pub(crate) fn serve_v03_card(
        &self,
        req_headers: &HeaderMap,
        hsts_value: Option<&str>,
    ) -> Option<Response<ChannelBody>> {
        self.v03_card.as_ref().map(|(bytes, etag)| {
            serve_cached_json(req_headers, bytes, etag, &self.cache_control, hsts_value)
        })
    }

    pub(crate) fn serve_jwks(
        &self,
        req_headers: &HeaderMap,
        hsts_value: Option<&str>,
    ) -> Option<Response<ChannelBody>> {
        self.jwks.as_ref().map(|(bytes, etag)| {
            serve_cached_json(req_headers, bytes, etag, &self.cache_control, hsts_value)
        })
    }
}

/// Compute a deterministic quoted SHA-256 strong `ETag` (`"<64 hex chars>"`).
pub fn sha256_etag(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(66);
    out.push('"');
    for byte in digest {
        use std::fmt::Write as _;
        if write!(out, "{byte:02x}").is_err() {
            break;
        }
    }
    out.push('"');
    out
}

fn serve_cached_json(
    req_headers: &HeaderMap,
    payload: &Bytes,
    etag: &str,
    cache_control: &str,
    hsts_value: Option<&str>,
) -> Response<ChannelBody> {
    if if_none_match_matches(req_headers, etag) {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, cache_control);
        if let Some(hsts) = hsts_value {
            builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
        }
        return builder
            .body(ChannelBody::empty())
            .unwrap_or_else(|_| Response::new(ChannelBody::empty()));
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, cache_control);
    if let Some(hsts) = hsts_value {
        builder = builder.header(header::STRICT_TRANSPORT_SECURITY, hsts);
    }
    builder
        .body(ChannelBody::from_bytes(payload.clone()))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let normalized_current = strip_weak_prefix(current_etag);
    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" || strip_weak_prefix(trimmed) == normalized_current {
                return true;
            }
        }
    }
    false
}

fn strip_weak_prefix(etag: &str) -> &str {
    etag.strip_prefix("W/")
        .or_else(|| etag.strip_prefix("w/"))
        .unwrap_or(etag)
        .trim()
}
