//! RFC 7519 JWT Bearer authenticator (`EdDSA`, `ES256`, `RS256` via static [`KeyStore`] or
//! SSRF-checked remote JWKS with single-flight refresh & miss cooldown) and bounded per-caller
//! token-bucket rate limiter.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::Mutex,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, header};
use tokio::sync::{Mutex as AsyncMutex, RwLock};

use crate::{
    auth::inbound::{AuthContext, InboundAuthenticator, extract_bearer_token},
    error::A2aError,
    model::{
        MAX_TIMESTAMP_SECONDS, MIN_TIMESTAMP_SECONDS, SecretString, TenantId, Timestamp,
        ids::redact_url_for_debug,
    },
    net_policy::{RedirectMode, UrlPurpose},
    runtime::CallerIdentity,
    signing::{Jwks, JwsAlgorithm, KeyStore, PrivateSigningKey, PublicSigningKey},
    transport::{PinnedHttpClient, TransportRequest},
};

/// Maximum incoming JWT string length accepted (16 KiB).
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Default maximum distinct caller buckets tracked by [`TokenBucketRateLimiter`].
pub const DEFAULT_MAX_RATE_LIMIT_BUCKETS: usize = 16_384;

/// Default minimum cooldown between outbound remote JWKS refreshes (prevents unknown-`kid`
/// stampede `DoS`).
pub const DEFAULT_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Maximum idle-eviction probe steps performed per `TokenBucketRateLimiter::check_and_consume`
/// call (bounds lock hold time to O(1)).
const MAX_RATE_LIMIT_EVICTION_PROBES: usize = 16;

/// Optional SSRF-checked remote JWKS configuration for [`JwtAuthenticator`].
#[derive(Clone)]
pub struct RemoteJwksSource {
    /// JWKS endpoint URL (validated via `NetPolicy::validate_jku_url`).
    pub jwks_url: String,
    /// Shared SSRF-pinned transport client used to refresh JWKS keys.
    pub http_client: PinnedHttpClient,
    /// Cache TTL between automatic refreshes.
    pub cache_ttl: Duration,
}

impl fmt::Debug for RemoteJwksSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteJwksSource")
            .field("jwks_url", &redact_url_for_debug(&self.jwks_url))
            .field("cache_ttl", &self.cache_ttl)
            .finish_non_exhaustive()
    }
}

/// Verification rules for [`JwtAuthenticator`].
#[derive(Debug, Clone)]
pub struct JwtValidationConfig {
    /// Optional required JWT `iss` (issuer) claim.
    pub expected_issuer: Option<String>,
    /// Optional required JWT `aud` (audience) claim.
    pub expected_audience: Option<String>,
    /// Allowed asymmetric JWS algorithms (fail-closed: empty rejects all algorithms; defaults to
    /// `EdDSA`, `ES256`, `RS256`).
    pub allowed_algorithms: Vec<JwsAlgorithm>,
    /// Clock skew leeway in seconds for `exp` and `nbf`.
    pub clock_skew_secs: i64,
    /// Require the `exp` expiration claim to be present (defaults to `true` fail-closed).
    pub require_exp: bool,
    /// Optional claim name containing a tenant identifier (default `"tenant"`).
    pub tenant_claim: String,
}

impl Default for JwtValidationConfig {
    fn default() -> Self {
        Self {
            expected_issuer: None,
            expected_audience: None,
            allowed_algorithms: vec![
                JwsAlgorithm::EdDsa,
                JwsAlgorithm::Es256,
                JwsAlgorithm::Rs256,
            ],
            clock_skew_secs: 30,
            require_exp: true,
            tenant_claim: "tenant".to_owned(),
        }
    }
}

struct CachedJwksState {
    store: Option<KeyStore>,
    store_fetched_at: Option<Instant>,
    last_refresh_attempt: Instant,
    last_refresh_failed: bool,
}

/// RFC 7519 JWT Bearer authenticator verifying `EdDSA`, `ES256`, and `RS256` signatures via static
/// [`KeyStore`] or SSRF-checked JWKS URL with single-flight refresh locking and miss caching.
pub struct JwtAuthenticator {
    realm: String,
    static_keys: KeyStore,
    remote_jwks: Option<RemoteJwksSource>,
    cached_remote: RwLock<Option<CachedJwksState>>,
    refresh_lock: AsyncMutex<()>,
    refresh_cooldown: Duration,
    validation: JwtValidationConfig,
}

impl fmt::Debug for JwtAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwtAuthenticator")
            .field("realm", &self.realm)
            .field("has_remote_jwks", &self.remote_jwks.is_some())
            .field("refresh_cooldown", &self.refresh_cooldown)
            .field("validation", &self.validation)
            .finish_non_exhaustive()
    }
}

impl JwtAuthenticator {
    /// Construct a JWT authenticator backed by a static [`KeyStore`].
    pub fn from_key_store(static_keys: KeyStore, validation: JwtValidationConfig) -> Self {
        Self {
            realm: "a2a".to_owned(),
            static_keys,
            remote_jwks: None,
            cached_remote: RwLock::new(None),
            refresh_lock: AsyncMutex::new(()),
            refresh_cooldown: DEFAULT_JWKS_REFRESH_COOLDOWN,
            validation,
        }
    }

    /// Construct a JWT authenticator that fetches keys from an SSRF-checked JWKS URL.
    pub fn from_remote_jwks(source: RemoteJwksSource, validation: JwtValidationConfig) -> Self {
        Self {
            realm: "a2a".to_owned(),
            static_keys: KeyStore::new(),
            remote_jwks: Some(source),
            cached_remote: RwLock::new(None),
            refresh_lock: AsyncMutex::new(()),
            refresh_cooldown: DEFAULT_JWKS_REFRESH_COOLDOWN,
            validation,
        }
    }

    /// Override the minimum cooldown between outbound remote JWKS refreshes (default 30s).
    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown =
            cooldown.clamp(Duration::from_millis(100), Duration::from_secs(3_600));
        self
    }

    async fn resolve_key(&self, kid: &str, now: Timestamp) -> Result<PublicSigningKey, A2aError> {
        if let Some(entry) = self.static_keys.get(kid) {
            entry.check_active(now)?;
            return Ok(entry.key.clone());
        }

        let Some(remote) = &self.remote_jwks else {
            return Err(self.unauth(&format!("unknown JWT signing key `kid`: `{kid}`")));
        };

        // Fast-path read cache: serves known keys within cache_ttl AND suppresses repeated
        // unknown-`kid` outbound fetches during `refresh_cooldown`.
        if let Some(result) = self.try_cached_remote(kid, now, remote.cache_ttl).await {
            return result;
        }

        // Single-flight refresh lock: coalesce concurrent refreshes into one outbound HTTP GET.
        let _refresh_guard = self.refresh_lock.lock().await;

        // Re-check cache after acquiring single-flight lock (another caller may have refreshed).
        if let Some(result) = self.try_cached_remote(kid, now, remote.cache_ttl).await {
            return result;
        }

        let fetch_result = fetch_remote_jwks_store(remote).await;
        let attempt_at = Instant::now();

        match fetch_result {
            Ok(store) => {
                // ALWAYS update cache BEFORE checking whether `kid` exists in the JWKS so unknown
                // `kid` misses are cached for `refresh_cooldown` instead of triggering a stampede.
                let lookup = store
                    .get(kid)
                    .ok_or_else(|| self.unauth(&format!("JWT `kid` `{kid}` not found in JWKS")))
                    .and_then(|entry| {
                        entry.check_active(now)?;
                        Ok(entry.key.clone())
                    });
                let mut write_guard = self.cached_remote.write().await;
                *write_guard = Some(CachedJwksState {
                    store: Some(store),
                    store_fetched_at: Some(attempt_at),
                    last_refresh_attempt: attempt_at,
                    last_refresh_failed: false,
                });
                lookup
            }
            Err(err) => {
                // Record failed refresh timestamp to enforce cooldown on upstream JWKS outages
                // WITHOUT overwriting `store_fetched_at` so stale keys never get their TTL
                // extended by a failing refresh.
                let mut write_guard = self.cached_remote.write().await;
                let (existing_store, existing_fetched_at) =
                    write_guard.as_ref().map_or((None, None), |state| {
                        (state.store.clone(), state.store_fetched_at)
                    });
                *write_guard = Some(CachedJwksState {
                    store: existing_store,
                    store_fetched_at: existing_fetched_at,
                    last_refresh_attempt: attempt_at,
                    last_refresh_failed: true,
                });
                Err(self.unauth(&err.public_message()))
            }
        }
    }

    async fn try_cached_remote(
        &self,
        kid: &str,
        now: Timestamp,
        cache_ttl: Duration,
    ) -> Option<Result<PublicSigningKey, A2aError>> {
        let guard = self.cached_remote.read().await;
        let state = guard.as_ref()?;
        let store_fresh = state
            .store_fetched_at
            .is_some_and(|fetched_at| fetched_at.elapsed() < cache_ttl);
        let elapsed_since_attempt = state.last_refresh_attempt.elapsed();

        if store_fresh {
            if let Some(store) = &state.store {
                if let Some(entry) = store.get(kid) {
                    return Some(entry.check_active(now).map(|()| entry.key.clone()));
                }
            }
            // Store is still within `cache_ttl` and does not contain `kid`: suppress unknown-`kid`
            // refresh stampedes until `refresh_cooldown` elapses.
            if elapsed_since_attempt < self.refresh_cooldown {
                return Some(Err(
                    self.unauth(&format!("JWT `kid` `{kid}` not found in cached JWKS"))
                ));
            }
            return None;
        }

        // Cached store is absent or expired past `cache_ttl`. Allow an immediate TTL refresh
        // unless a recent refresh attempt *failed* within `refresh_cooldown` (upstream outage
        // backoff), never rejecting a known active key solely because `cache_ttl < refresh_cooldown`.
        if state.last_refresh_failed && elapsed_since_attempt < self.refresh_cooldown {
            return Some(Err(self.unauth(
                "remote JWKS refresh is in cooldown after a recent failure",
            )));
        }

        // Guard against unknown-`kid` storms even when `cache_ttl` is shorter than
        // `refresh_cooldown`.
        let known_in_expired_store = state
            .store
            .as_ref()
            .is_some_and(|store| store.get(kid).is_some());
        if !known_in_expired_store && elapsed_since_attempt < self.refresh_cooldown {
            return Some(Err(
                self.unauth(&format!("JWT `kid` `{kid}` not found in cached JWKS"))
            ));
        }
        None
    }

    fn unauth(&self, message: &str) -> A2aError {
        A2aError::Unauthenticated {
            message: message.to_owned(),
            challenge: self.www_authenticate_challenge(),
        }
    }
}

async fn fetch_remote_jwks_store(remote: &RemoteJwksSource) -> Result<KeyStore, A2aError> {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    let resp = remote
        .http_client
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &remote.jwks_url,
            purpose: UrlPurpose::Jwks,
            headers,
            body: bytes::Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await?;
    if !resp.status.is_success() {
        return Err(A2aError::Unauthenticated {
            message: format!(
                "failed fetching JWKS for JWT verification (HTTP {})",
                resp.status.as_u16()
            ),
            challenge: None,
        });
    }
    let body_str = std::str::from_utf8(&resp.body).map_err(|_| A2aError::Unauthenticated {
        message: "JWKS document is not valid UTF-8".to_owned(),
        challenge: None,
    })?;
    let jwks = Jwks::from_json(body_str)?;
    KeyStore::from_jwks(&jwks)
}

#[async_trait]
impl InboundAuthenticator for JwtAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let token = extract_bearer_token(ctx.headers)
            .map_err(|err| self.unauth(&err.public_message()))?
            .ok_or_else(|| self.unauth("missing Bearer JWT"))?;
        if token.len() > MAX_JWT_BYTES {
            return Err(self.unauth("JWT exceeds maximum permitted length"));
        }

        let mut segments = token.split('.');
        let Some(header_b64) = segments.next() else {
            return Err(self.unauth("malformed JWT structure"));
        };
        let Some(payload_b64) = segments.next() else {
            return Err(self.unauth("malformed JWT structure"));
        };
        let Some(sig_b64) = segments.next() else {
            return Err(self.unauth("malformed JWT structure"));
        };
        if segments.next().is_some() {
            return Err(self.unauth("JWT must have exactly three dot-separated segments"));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| self.unauth("invalid base64url in JWT header"))?;
        let header_val: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| self.unauth("invalid JSON in JWT header"))?;
        let Some(header_obj) = header_val.as_object() else {
            return Err(self.unauth("JWT header must be a JSON object"));
        };
        if header_obj.contains_key("crit") {
            return Err(self.unauth("JWT contains unsupported `crit` header extensions"));
        }
        if let Some(b64_val) = header_obj.get("b64") {
            if b64_val.as_bool() != Some(true) {
                return Err(self.unauth("JWT `b64: false` unencoded payloads are not supported"));
            }
        }

        let alg_str = header_obj
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| self.unauth("JWT header missing string `alg`"))?;
        let alg = JwsAlgorithm::parse_strict(alg_str)
            .map_err(|err| self.unauth(&err.public_message()))?;
        if !self.validation.allowed_algorithms.contains(&alg) {
            return Err(self.unauth("JWT algorithm is not permitted"));
        }
        let raw_kid = header_obj
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| self.unauth("JWT header missing required `kid`"))?;
        if raw_kid.is_empty()
            || raw_kid.len() > 256
            || raw_kid.chars().any(char::is_control)
            || raw_kid != raw_kid.trim()
        {
            return Err(self.unauth("JWT header `kid` is invalid"));
        }

        let now = Timestamp::now_utc();
        let key = self
            .resolve_key(raw_kid, now)
            .await
            .map_err(|err| self.unauth(&err.public_message()))?;
        if key.algorithm() != alg {
            return Err(self.unauth("JWT algorithm does not match key algorithm"));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| self.unauth("invalid base64url in JWT signature"))?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        verify_jwt_signature(&key, signing_input.as_bytes(), &sig_bytes)
            .map_err(|err| self.unauth(&err.public_message()))?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| self.unauth("invalid base64url in JWT payload"))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| self.unauth("invalid JSON in JWT payload"))?;
        let Some(obj) = claims.as_object() else {
            return Err(self.unauth("JWT payload must be a JSON object"));
        };

        #[expect(
            clippy::cast_precision_loss,
            reason = "Unix timestamps (~1.7e9) fit comfortably within IEEE-754 f64 53-bit significand"
        )]
        let now_f64 = (now.seconds() as f64) + (f64::from(now.nanos()) / 1_000_000_000.0);
        #[expect(
            clippy::cast_precision_loss,
            reason = "clock skew seconds are small non-negative integers"
        )]
        let skew_f64 = self.validation.clock_skew_secs.max(0) as f64;

        match obj.get("exp") {
            Some(exp_val) => {
                let exp =
                    parse_rfc7519_numeric_date(exp_val, "exp").map_err(|msg| self.unauth(&msg))?;
                // RFC 7519 Section 4.1.4: current time MUST be strictly before `exp` (+ skew).
                if now_f64 >= exp + skew_f64 {
                    return Err(self.unauth("JWT has expired"));
                }
            }
            None if self.validation.require_exp => {
                return Err(self.unauth("JWT missing required `exp` claim"));
            }
            None => {}
        }

        if let Some(nbf_val) = obj.get("nbf") {
            let nbf =
                parse_rfc7519_numeric_date(nbf_val, "nbf").map_err(|msg| self.unauth(&msg))?;
            // RFC 7519 Section 4.1.5: current time (+ skew) MUST be >= `nbf`.
            if now_f64 + skew_f64 < nbf {
                return Err(self.unauth("JWT is not valid yet"));
            }
        }

        if let Some(expected_iss) = &self.validation.expected_issuer {
            let iss = obj.get("iss").and_then(serde_json::Value::as_str);
            if iss != Some(expected_iss.as_str()) {
                return Err(self.unauth("JWT issuer (`iss`) mismatch"));
            }
        }
        if let Some(expected_aud) = &self.validation.expected_audience {
            let aud_matches = match obj.get("aud") {
                Some(serde_json::Value::String(val)) => val == expected_aud,
                Some(serde_json::Value::Array(items)) => items
                    .iter()
                    .any(|item| item.as_str() == Some(expected_aud.as_str())),
                _ => false,
            };
            if !aud_matches {
                return Err(self.unauth("JWT audience (`aud`) mismatch"));
            }
        }

        let subject = obj
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .ok_or_else(|| self.unauth("JWT missing required `sub` claim"))?;

        let tenant = match obj
            .get(&self.validation.tenant_claim)
            .and_then(serde_json::Value::as_str)
        {
            Some(raw) if !raw.trim().is_empty() => Some(TenantId::new(raw.trim())?),
            _ => None,
        };

        let mut scopes = Vec::new();
        if let Some(scope_str) = obj.get("scope").and_then(serde_json::Value::as_str) {
            scopes.extend(
                scope_str
                    .split_whitespace()
                    .filter(|scope| !scope.is_empty())
                    .map(ToOwned::to_owned),
            );
        }
        if let Some(scp_arr) = obj.get("scp").and_then(serde_json::Value::as_array) {
            for item in scp_arr {
                if let Some(scope) = item.as_str() {
                    if !scope.trim().is_empty() {
                        scopes.push(scope.trim().to_owned());
                    }
                }
            }
        }

        CallerIdentity::new(subject, tenant, scopes, "Bearer")
    }

    fn www_authenticate_challenge(&self) -> Option<String> {
        Some(format!(
            "Bearer realm=\"{}\", error=\"invalid_token\"",
            self.realm
        ))
    }
}

fn parse_rfc7519_numeric_date(val: &serde_json::Value, claim: &str) -> Result<f64, String> {
    let Some(num) = val.as_number() else {
        return Err(format!(
            "JWT `{claim}` claim must be an RFC 7519 NumericDate JSON number"
        ));
    };
    let Some(float) = num.as_f64() else {
        return Err(format!("JWT `{claim}` claim is not a finite NumericDate"));
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "timestamp bounds are checked against finite f64 NumericDate range"
    )]
    let (min_ts, max_ts) = (MIN_TIMESTAMP_SECONDS as f64, MAX_TIMESTAMP_SECONDS as f64);
    if !float.is_finite() || float < min_ts || float > max_ts {
        return Err(format!(
            "JWT `{claim}` claim is outside valid timestamp range"
        ));
    }
    Ok(float)
}

/// Sign a compact RFC 7519 JWT (`EdDSA`, `ES256`, or `RS256`) using a [`PrivateSigningKey`].
pub fn sign_compact_jwt(
    signer: &PrivateSigningKey,
    claims: &serde_json::Value,
) -> Result<SecretString, A2aError> {
    let header = serde_json::json!({
        "alg": signer.algorithm().as_str(),
        "typ": "JWT",
        "kid": signer.kid(),
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header)
            .map_err(|err| A2aError::signature(format!("failed serializing JWT header: {err}")))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(claims)
            .map_err(|err| A2aError::signature(format!("failed serializing JWT claims: {err}")))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let raw_sig = signer.sign_raw(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(raw_sig);
    Ok(SecretString::new(format!("{signing_input}.{sig_b64}")))
}

fn verify_jwt_signature(
    key: &PublicSigningKey,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), A2aError> {
    match key {
        PublicSigningKey::Ed25519(verifying) => {
            let sig = ed25519_dalek::Signature::from_slice(sig_bytes)
                .map_err(|_| A2aError::signature("EdDSA JWT signature must be 64 bytes"))?;
            verifying
                .verify_strict(signing_input, &sig)
                .map_err(|_| A2aError::signature("EdDSA JWT signature verification failed"))
        }
        PublicSigningKey::P256(verifying) => {
            if sig_bytes.len() != 64 {
                return Err(A2aError::signature("ES256 JWT signature must be 64 bytes"));
            }
            let sig = p256::ecdsa::Signature::from_slice(sig_bytes)
                .map_err(|_| A2aError::signature("malformed ES256 JWT signature"))?;
            if sig.normalize_s().is_some() {
                return Err(A2aError::signature(
                    "ES256 JWT signature rejected due to non-canonical high-S value",
                ));
            }
            p256::ecdsa::signature::Verifier::verify(verifying, signing_input, &sig)
                .map_err(|_| A2aError::signature("ES256 JWT signature verification failed"))
        }
        PublicSigningKey::Rsa(public) => {
            use rsa::{pkcs1v15::VerifyingKey, signature::Verifier as _};
            let verifier = VerifyingKey::<sha2::Sha256>::new(public.clone());
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| A2aError::signature("malformed RS256 JWT signature"))?;
            verifier
                .verify(signing_input, &sig)
                .map_err(|_| A2aError::signature("RS256 JWT signature verification failed"))
        }
    }
}

struct RateLimitInner {
    buckets: HashMap<String, BucketState>,
    order: VecDeque<String>,
}

/// Bounded per-caller token-bucket rate limiter returning [`A2aError::RateLimited`] when exceeded.
///
/// Uses O(1) amortized bounded idle eviction and NEVER evicts active/exhausted buckets (preventing
/// cardinality-flood eviction-reset bypasses and O(N) mutex scans).
pub struct TokenBucketRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_buckets: usize,
    state: Mutex<RateLimitInner>,
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl fmt::Debug for TokenBucketRateLimiter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenBucketRateLimiter")
            .field("capacity", &self.capacity)
            .field("refill_per_sec", &self.refill_per_sec)
            .field("max_buckets", &self.max_buckets)
            .finish_non_exhaustive()
    }
}

impl TokenBucketRateLimiter {
    /// Construct a token-bucket rate limiter allowing bursts up to `capacity` tokens refilling at
    /// `refill_per_sec` tokens per second.
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        let cap = f64::from(capacity.max(1));
        let rate = if refill_per_sec.is_finite() && refill_per_sec > 0.0 {
            refill_per_sec
        } else {
            1.0
        };
        Self {
            capacity: cap,
            refill_per_sec: rate,
            max_buckets: DEFAULT_MAX_RATE_LIMIT_BUCKETS,
            state: Mutex::new(RateLimitInner {
                buckets: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Override the maximum number of tracked caller keys to bound memory under high-cardinality
    /// abuse.
    pub fn with_max_buckets(mut self, max_buckets: usize) -> Self {
        self.max_buckets = max_buckets.max(16);
        self
    }

    /// Attempt to consume one request token for `key`.
    pub fn check_and_consume(&self, key: &str) -> Result<(), A2aError> {
        let now = Instant::now();
        let mut inner = self.state.lock().map_err(|_| A2aError::Internal {
            message: "rate limiter lock poisoned".to_owned(),
        })?;

        if !inner.buckets.contains_key(key) {
            if inner.buckets.len() >= self.max_buckets {
                // Bounded O(1) probe: evict ONLY fully replenished (idle) buckets so an attacker
                // cannot flood distinct keys to evict and reset an active exhausted bucket.
                let mut evicted = false;
                let probes = inner.order.len().min(MAX_RATE_LIMIT_EVICTION_PROBES);
                for _ in 0..probes {
                    let Some(candidate) = inner.order.pop_front() else {
                        break;
                    };
                    let is_idle = inner.buckets.get(&candidate).is_none_or(|bucket| {
                        let elapsed = now
                            .saturating_duration_since(bucket.last_refill)
                            .as_secs_f64();
                        bucket.tokens + elapsed * self.refill_per_sec >= self.capacity
                    });
                    if is_idle {
                        inner.buckets.remove(&candidate);
                        evicted = true;
                        break;
                    }
                    inner.order.push_back(candidate);
                }
                if !evicted {
                    return Err(A2aError::RateLimited {
                        message: "rate limiter capacity saturated by active callers".to_owned(),
                        retry_after_secs: Some(1),
                    });
                }
            }
            let owned_key = key.to_owned();
            inner.order.push_back(owned_key.clone());
            inner.buckets.insert(
                owned_key,
                BucketState {
                    tokens: self.capacity,
                    last_refill: now,
                },
            );
        }

        let bucket = inner
            .buckets
            .get_mut(key)
            .ok_or_else(|| A2aError::Internal {
                message: "rate limiter bucket missing after insert".to_owned(),
            })?;

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let wait_secs = (deficit / self.refill_per_sec).ceil();
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "wait_secs is non-negative and clamped to a bounded u64 ceiling"
            )]
            let retry_after = (wait_secs.clamp(1.0, 3_600.0)) as u64;
            Err(A2aError::RateLimited {
                message: "caller exceeded request rate limit".to_owned(),
                retry_after_secs: Some(retry_after),
            })
        }
    }
}
