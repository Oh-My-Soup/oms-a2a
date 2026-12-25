//! Agent Card discovery (`/.well-known/agent-card.json` + v0.3.0 `/.well-known/agent.json`
//! fallback), RFC 9111 HTTP `ETag` / `Cache-Control` / `If-None-Match` (`304 Not Modified`)
//! caching, and optional strict JWS signature verification against trusted keys or SSRF-checked
//! `jku` JWKS endpoints (Section 8.2, 8.4, 8.6).

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use url::Url;

use crate::{
    WELL_KNOWN_AGENT_CARD_PATH,
    compat::{DetectedCardVersion, parse_agent_card_any_version},
    error::A2aError,
    model::AgentCard,
    net_policy::{RedirectMode, UrlPurpose, canonical_origin},
    server::discovery::WELL_KNOWN_V03_AGENT_CARD_PATH,
    signing::{
        Jwks, KeyStore, VerificationPolicy, VerificationReport, parse_protected_header,
        verify_agent_card_json,
    },
    transport::{PinnedHttpClient, TransportRequest},
};

/// Default client cache TTL when the server omits `Cache-Control: max-age`.
pub const DEFAULT_CARD_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum number of discovered Agent Cards retained in the client discovery cache.
pub const MAX_CACHED_CARDS: usize = 256;

/// Policy governing JWS signature verification during Agent Card discovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CardVerificationMode {
    /// Do not verify JWS signatures during discovery.
    #[default]
    Disabled,
    /// Verify JWS signatures whenever the discovered Agent Card includes a `signatures` array.
    VerifyIfPresent,
    /// Require at least one valid JWS signature (failing closed on unsigned cards).
    Required,
}

/// Configuration for Agent Card JWS verification in [`crate::client::A2aClient`].
#[derive(Debug, Clone)]
pub struct CardVerificationConfig {
    /// Whether signatures are ignored, verified if present, or strictly required.
    pub mode: CardVerificationMode,
    /// Static trusted verification keys (pinned keys and revoked keys here are NEVER overwritten by
    /// remote `jku` fetches).
    pub trusted_keys: KeyStore,
    /// JWS verification policy (timestamps, `AnyValid` vs `AllValid`, allowed algorithms).
    pub policy: VerificationPolicy,
    /// Allow fetching missing keys from protected header `jku` URLs via SSRF-checked
    /// [`PinnedHttpClient`]. Defaults to `false` (explicit opt-in) and ALWAYS requires a non-empty
    /// [`Self::allowed_jku_origins`] pin list.
    pub allow_jku_fetch: bool,
    /// Explicit allowlist of canonical `https://host:port` (or origin URL) pins trusted for remote
    /// `jku` JWKS fetches when [`Self::allow_jku_fetch`] is enabled. Fail-closed: an empty list
    /// rejects all `jku` fetches even if `allow_jku_fetch` is `true`.
    pub allowed_jku_origins: Vec<String>,
}

impl Default for CardVerificationConfig {
    fn default() -> Self {
        Self {
            mode: CardVerificationMode::Disabled,
            trusted_keys: KeyStore::new(),
            policy: VerificationPolicy::default(),
            allow_jku_fetch: false,
            allowed_jku_origins: Vec::new(),
        }
    }
}

/// Result returned by [`crate::client::A2aClient::discover_with_metadata`].
#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    /// Normalized canonical A2A v1.0.1 [`AgentCard`].
    pub card: AgentCard,
    /// Wire specification version detected on the fetched card (`V1_0` or `V0_3`).
    pub detected_version: DetectedCardVersion,
    /// Resolved discovery endpoint URL (redacted for safe logging).
    pub discovery_url: String,
    /// `true` if served directly from the RFC 9111 cache or after `304 Not Modified` revalidation.
    pub from_cache: bool,
    /// `true` if an `If-None-Match` conditional request received `304 Not Modified`.
    pub revalidated_304: bool,
    /// `ETag` returned by the server, if any.
    pub etag: Option<String>,
    /// JWS verification report when signature verification ran.
    pub verification_report: Option<VerificationReport>,
}

#[derive(Clone)]
struct CachedCardEntry {
    card: AgentCard,
    detected_version: DetectedCardVersion,
    discovery_url: String,
    etag: Option<String>,
    expires_at: Option<Instant>,
    verification_report: Option<VerificationReport>,
}

pub(crate) struct DiscoveryCache {
    entries: Mutex<DiscoveryCacheInner>,
}

struct DiscoveryCacheInner {
    map: HashMap<String, CachedCardEntry>,
    order: VecDeque<String>,
    capacity: usize,
}

impl DiscoveryCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(DiscoveryCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                capacity: capacity.max(16),
            }),
        }
    }

    fn get(&self, key: &str) -> Option<CachedCardEntry> {
        self.entries
            .lock()
            .ok()
            .and_then(|guard| guard.map.get(key).cloned())
    }

    fn put(&self, key: String, entry: CachedCardEntry) {
        let Ok(mut guard) = self.entries.lock() else {
            return;
        };
        if !guard.map.contains_key(&key) {
            while guard.map.len() >= guard.capacity {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.map.remove(&oldest);
                } else {
                    break;
                }
            }
            guard.order.push_back(key.clone());
        }
        guard.map.insert(key, entry);
    }
}

/// Discover, cache/revalidate (`ETag` / `If-None-Match`), normalize (v1.0.1 & v0.3.0), and
/// optionally JWS-verify an Agent Card from `base_or_card_url`.
pub(crate) async fn discover_agent_card(
    http_client: &PinnedHttpClient,
    cache: &DiscoveryCache,
    verification: &CardVerificationConfig,
    redirect_mode: RedirectMode,
    base_or_card_url: &str,
    force_revalidate: bool,
) -> Result<DiscoveryResult, A2aError> {
    let (primary_url, fallback_v03_url) = build_discovery_urls(base_or_card_url)?;
    let cache_key = primary_url.clone();

    let cached = cache.get(&cache_key);
    if !force_revalidate {
        if let Some(entry) = &cached {
            if entry.expires_at.is_some_and(|exp| Instant::now() < exp) {
                return Ok(DiscoveryResult {
                    card: entry.card.clone(),
                    detected_version: entry.detected_version,
                    discovery_url: entry.discovery_url.clone(),
                    from_cache: true,
                    revalidated_304: false,
                    etag: entry.etag.clone(),
                    verification_report: entry.verification_report.clone(),
                });
            }
        }
    }

    let prior_etag = cached.as_ref().and_then(|entry| entry.etag.clone());
    let target_url = cached
        .as_ref()
        .map_or_else(|| primary_url.clone(), |entry| entry.discovery_url.clone());

    let mut fetched_url = target_url.clone();
    let mut resp = fetch_card_url(
        http_client,
        &fetched_url,
        prior_etag.as_deref(),
        redirect_mode,
    )
    .await?;

    if resp.status == StatusCode::NOT_FOUND {
        if let Some(fallback) = fallback_v03_url {
            if fetched_url != fallback {
                fetched_url = fallback;
                resp = fetch_card_url(http_client, &fetched_url, None, redirect_mode).await?;
            }
        }
    }

    if resp.status == StatusCode::NOT_MODIFIED {
        if let Some(mut entry) = cached {
            let directive = parse_cache_control(&resp.headers);
            if let Some(new_etag) = extract_etag(&resp.headers) {
                entry.etag = Some(new_etag);
            }
            if !directive.no_store {
                entry.expires_at = compute_expires_at(directive);
                cache.put(cache_key, entry.clone());
            }
            return Ok(DiscoveryResult {
                card: entry.card,
                detected_version: entry.detected_version,
                discovery_url: entry.discovery_url,
                from_cache: true,
                revalidated_304: true,
                etag: entry.etag,
                verification_report: entry.verification_report,
            });
        }
        return Err(A2aError::invalid_agent_response(
            "server returned 304 Not Modified without a cached AgentCard",
        ));
    }

    if !resp.status.is_success() {
        return Err(A2aError::invalid_agent_response(format!(
            "AgentCard discovery failed with HTTP {}",
            resp.status.as_u16()
        )));
    }

    let body_text = std::str::from_utf8(&resp.body).map_err(|_| {
        A2aError::invalid_agent_response("AgentCard response body is not valid UTF-8")
    })?;
    let raw_value: serde_json::Value = serde_json::from_str(body_text).map_err(|err| {
        A2aError::invalid_agent_response(format!("AgentCard response is not valid JSON: {err}"))
    })?;
    let (card, detected_version) = parse_agent_card_any_version(body_text)?;

    let verification_report =
        verify_discovered_card(http_client, &raw_value, &card, verification).await?;

    let etag = extract_etag(&resp.headers);
    let directive = parse_cache_control(&resp.headers);
    if !directive.no_store {
        let entry = CachedCardEntry {
            card: card.clone(),
            detected_version,
            discovery_url: fetched_url.clone(),
            etag: etag.clone(),
            expires_at: compute_expires_at(directive),
            verification_report: verification_report.clone(),
        };
        cache.put(cache_key, entry);
    }

    Ok(DiscoveryResult {
        card,
        detected_version,
        discovery_url: fetched_url,
        from_cache: false,
        revalidated_304: false,
        etag,
        verification_report,
    })
}

async fn fetch_card_url(
    http_client: &PinnedHttpClient,
    url: &str,
    if_none_match: Option<&str>,
    redirect_mode: RedirectMode,
) -> Result<crate::transport::BufferedResponse, A2aError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/json, application/a2a+json"),
    );
    if let Some(etag) = if_none_match {
        if let Ok(hdr_val) = HeaderValue::from_str(etag) {
            headers.insert(header::IF_NONE_MATCH, hdr_val);
        }
    }
    http_client
        .send_buffered(TransportRequest {
            method: Method::GET,
            url,
            purpose: UrlPurpose::A2aEndpoint,
            headers,
            body: Bytes::new(),
            redirect_mode: Some(redirect_mode),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
}

async fn verify_discovered_card(
    http_client: &PinnedHttpClient,
    raw_value: &serde_json::Value,
    card: &AgentCard,
    config: &CardVerificationConfig,
) -> Result<Option<VerificationReport>, A2aError> {
    match config.mode {
        CardVerificationMode::Disabled => Ok(None),
        CardVerificationMode::VerifyIfPresent if card.signatures.is_empty() => Ok(None),
        CardVerificationMode::VerifyIfPresent | CardVerificationMode::Required => {
            if card.signatures.is_empty() {
                return Err(A2aError::signature(
                    "AgentCard signature verification is required but card has no signatures",
                ));
            }
            let mut key_store = config.trusted_keys.clone();
            if config.allow_jku_fetch {
                let pinned_origins = normalize_pinned_origins(&config.allowed_jku_origins)?;
                let mut fetched_jkus: HashMap<String, KeyStore> = HashMap::new();
                for sig in &card.signatures {
                    if let Ok(header) = parse_protected_header(&sig.protected) {
                        // Never overwrite an already pinned or revoked key in `trusted_keys`.
                        if key_store.get(&header.kid).is_some() {
                            continue;
                        }
                        if let Some(jku) = header.jku {
                            if pinned_origins.is_empty() {
                                return Err(A2aError::signature(
                                    "remote `jku` fetching is disabled without explicit `allowed_jku_origins` pins",
                                ));
                            }
                            let parsed_jku = http_client
                                .net_policy()
                                .validate_url_syntax(&jku, UrlPurpose::Jwks)?;
                            let jku_origin = canonical_origin(&parsed_jku);
                            if !pinned_origins.contains(&jku_origin) {
                                return Err(A2aError::signature(format!(
                                    "JWS `jku` origin `{jku_origin}` is not in `allowed_jku_origins`"
                                )));
                            }
                            let remote_store = if let Some(cached_store) = fetched_jkus.get(&jku) {
                                cached_store
                            } else {
                                if fetched_jkus.len() >= 4 {
                                    continue;
                                }
                                let jwks = fetch_jwks(http_client, &jku).await?;
                                let parsed_store = KeyStore::from_jwks(&jwks)?;
                                fetched_jkus.insert(jku.clone(), parsed_store);
                                fetched_jkus.get(&jku).ok_or_else(|| {
                                    A2aError::signature("failed caching fetched JWKS")
                                })?
                            };
                            if let Some(entry) = remote_store.get(&header.kid) {
                                // Only insert the requested `kid` if absent (never overwriting
                                // pinned or revoked entries in `trusted_keys`).
                                let _inserted = key_store.insert_if_absent(entry.clone());
                            }
                        }
                    }
                }
            }
            let report = verify_agent_card_json(raw_value, &key_store, &config.policy)?;
            Ok(Some(report))
        }
    }
}

fn normalize_pinned_origins(raw_origins: &[String]) -> Result<Vec<String>, A2aError> {
    let mut normalized = Vec::with_capacity(raw_origins.len());
    for raw in raw_origins {
        let parsed = Url::parse(raw.trim()).map_err(|err| {
            A2aError::signature(format!("invalid `allowed_jku_origins` entry: {err}"))
        })?;
        normalized.push(canonical_origin(&parsed));
    }
    Ok(normalized)
}

/// Fetch and parse a remote JWKS document from an SSRF-checked `jku` URL.
pub async fn fetch_jwks(http_client: &PinnedHttpClient, jku_url: &str) -> Result<Jwks, A2aError> {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    let resp = http_client
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: jku_url,
            purpose: UrlPurpose::Jwks,
            headers,
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await?;
    if !resp.status.is_success() {
        return Err(A2aError::signature(format!(
            "fetching JWKS from `jku` failed with HTTP {}",
            resp.status.as_u16()
        )));
    }
    let text = std::str::from_utf8(&resp.body)
        .map_err(|_| A2aError::signature("JWKS response body is not valid UTF-8"))?;
    Jwks::from_json(text)
}

fn build_discovery_urls(base_or_card_url: &str) -> Result<(String, Option<String>), A2aError> {
    let parsed = Url::parse(base_or_card_url.trim())
        .map_err(|err| A2aError::invalid_field("url", format!("invalid discovery URL: {err}")))?;
    let path = parsed.path();
    if path.ends_with("/.well-known/agent-card.json") {
        let mut fallback = parsed.clone();
        let prefix = path
            .strip_suffix(WELL_KNOWN_AGENT_CARD_PATH)
            .unwrap_or_default();
        fallback.set_path(&format!("{prefix}{WELL_KNOWN_V03_AGENT_CARD_PATH}"));
        return Ok((parsed.to_string(), Some(fallback.to_string())));
    }
    if path.ends_with("/.well-known/agent.json")
        || path
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("json"))
    {
        return Ok((parsed.to_string(), None));
    }

    let trimmed_path = path.trim_end_matches('/').to_owned();
    let mut primary = parsed.clone();
    primary.set_path(&format!("{trimmed_path}{WELL_KNOWN_AGENT_CARD_PATH}"));
    let mut fallback = parsed;
    fallback.set_path(&format!("{trimmed_path}{WELL_KNOWN_V03_AGENT_CARD_PATH}"));
    Ok((primary.to_string(), Some(fallback.to_string())))
}

#[derive(Debug, Clone, Copy, Default)]
struct CacheControlDirectives {
    no_store: bool,
    no_cache: bool,
    max_age: Option<Duration>,
}

fn parse_cache_control(headers: &HeaderMap) -> CacheControlDirectives {
    let mut out = CacheControlDirectives::default();
    for val in headers.get_all(header::CACHE_CONTROL) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if trimmed == "no-store" {
                out.no_store = true;
            } else if trimmed == "no-cache" {
                out.no_cache = true;
            } else if let Some(secs_str) = trimmed.strip_prefix("max-age=") {
                if let Ok(secs) = secs_str.trim().parse::<u64>() {
                    out.max_age = Some(Duration::from_secs(secs.min(86_400)));
                }
            }
        }
    }
    out
}

fn compute_expires_at(directives: CacheControlDirectives) -> Option<Instant> {
    if directives.no_store || directives.no_cache {
        return None;
    }
    let ttl = directives.max_age.unwrap_or(DEFAULT_CARD_CACHE_TTL);
    if ttl.is_zero() {
        None
    } else {
        Instant::now().checked_add(ttl)
    }
}

fn extract_etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::ETAG)
        .and_then(|val| val.to_str().ok())
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}
