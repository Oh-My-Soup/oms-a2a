//! RFC 7519 JWT Bearer authenticator (`EdDSA`, `ES256`, `RS256` via static [`KeyStore`] or
//! SSRF-checked remote JWKS) and bounded per-caller token-bucket rate limiter.

use std::{
    collections::HashMap,
    fmt,
    sync::Mutex,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, header};
use serde::Deserialize;
use tokio::sync::RwLock;

use crate::{
    auth::inbound::{AuthContext, InboundAuthenticator, extract_bearer_token},
    error::A2aError,
    model::{SecretString, TenantId, Timestamp, ids::redact_url_for_debug},
    net_policy::{RedirectMode, UrlPurpose},
    runtime::CallerIdentity,
    signing::{Jwks, JwsAlgorithm, KeyStore, PrivateSigningKey, PublicSigningKey},
    transport::{PinnedHttpClient, TransportRequest},
};

/// Maximum incoming JWT string length accepted (16 KiB).
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Default maximum distinct caller buckets tracked by [`TokenBucketRateLimiter`].
pub const DEFAULT_MAX_RATE_LIMIT_BUCKETS: usize = 16_384;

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
    /// Allowed asymmetric JWS algorithms (defaults to `EdDSA`, `ES256`, `RS256`).
    pub allowed_algorithms: Vec<JwsAlgorithm>,
    /// Clock skew leeway in seconds for `exp` and `nbf`.
    pub clock_skew_secs: i64,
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
            tenant_claim: "tenant".to_owned(),
        }
    }
}

/// RFC 7519 JWT Bearer authenticator verifying `EdDSA`, `ES256`, and `RS256` signatures via static
/// [`KeyStore`] or SSRF-checked JWKS URL.
pub struct JwtAuthenticator {
    realm: String,
    static_keys: KeyStore,
    remote_jwks: Option<RemoteJwksSource>,
    cached_remote: RwLock<Option<(KeyStore, Instant)>>,
    validation: JwtValidationConfig,
}

impl fmt::Debug for JwtAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwtAuthenticator")
            .field("realm", &self.realm)
            .field("has_remote_jwks", &self.remote_jwks.is_some())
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
            validation,
        }
    }

    async fn resolve_key(&self, kid: &str, now: Timestamp) -> Result<PublicSigningKey, A2aError> {
        if let Some(entry) = self.static_keys.get(kid) {
            entry.check_active(now)?;
            return Ok(entry.key.clone());
        }

        let Some(remote) = &self.remote_jwks else {
            return Err(A2aError::Unauthenticated {
                message: format!("unknown JWT signing key `kid`: `{kid}`"),
                challenge: self.www_authenticate_challenge(),
            });
        };

        {
            let guard = self.cached_remote.read().await;
            if let Some((store, fetched_at)) = guard.as_ref() {
                if fetched_at.elapsed() < remote.cache_ttl {
                    if let Some(entry) = store.get(kid) {
                        entry.check_active(now)?;
                        return Ok(entry.key.clone());
                    }
                }
            }
        }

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
                challenge: self.www_authenticate_challenge(),
            });
        }
        let body_str = std::str::from_utf8(&resp.body).map_err(|_| A2aError::Unauthenticated {
            message: "JWKS document is not valid UTF-8".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })?;
        let jwks = Jwks::from_json(body_str)?;
        let store = KeyStore::from_jwks(&jwks)?;
        let key = store
            .get(kid)
            .ok_or_else(|| A2aError::Unauthenticated {
                message: format!("JWT `kid` `{kid}` not found in JWKS"),
                challenge: self.www_authenticate_challenge(),
            })
            .and_then(|entry| {
                entry.check_active(now)?;
                Ok(entry.key.clone())
            })?;

        let mut write_guard = self.cached_remote.write().await;
        *write_guard = Some((store, Instant::now()));
        Ok(key)
    }

    fn unauth(&self, message: &str) -> A2aError {
        A2aError::Unauthenticated {
            message: message.to_owned(),
            challenge: self.www_authenticate_challenge(),
        }
    }
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
}

#[async_trait]
impl InboundAuthenticator for JwtAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let token = extract_bearer_token(ctx.headers).ok_or_else(|| A2aError::Unauthenticated {
            message: "missing Bearer JWT".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })?;
        if token.len() > MAX_JWT_BYTES {
            return Err(A2aError::Unauthenticated {
                message: "JWT exceeds maximum permitted length".to_owned(),
                challenge: self.www_authenticate_challenge(),
            });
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
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| self.unauth("invalid JSON in JWT header"))?;
        let alg = JwsAlgorithm::parse_strict(&header.alg)
            .map_err(|err| self.unauth(&err.public_message()))?;
        if !self.validation.allowed_algorithms.is_empty()
            && !self.validation.allowed_algorithms.contains(&alg)
        {
            return Err(self.unauth("JWT algorithm is not permitted"));
        }
        let kid = header
            .kid
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .ok_or_else(|| self.unauth("JWT header missing required `kid`"))?;

        let now = Timestamp::now_utc();
        let key = self
            .resolve_key(kid, now)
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

        let now_secs = now.seconds();
        let skew = self.validation.clock_skew_secs.max(0);
        if let Some(exp) = obj.get("exp").and_then(serde_json::Value::as_i64) {
            if now_secs > exp.saturating_add(skew) {
                return Err(self.unauth("JWT has expired"));
            }
        }
        if let Some(nbf) = obj.get("nbf").and_then(serde_json::Value::as_i64) {
            if now_secs.saturating_add(skew) < nbf {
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

/// Bounded per-caller token-bucket rate limiter returning [`A2aError::RateLimited`] when exceeded.
pub struct TokenBucketRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_buckets: usize,
    buckets: Mutex<HashMap<String, BucketState>>,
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
            buckets: Mutex::new(HashMap::new()),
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
        let mut map = self.buckets.lock().map_err(|_| A2aError::Internal {
            message: "rate limiter lock poisoned".to_owned(),
        })?;

        if !map.contains_key(key) && map.len() >= self.max_buckets {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, state)| state.last_refill)
                .map(|(bucket_key, _)| bucket_key.clone())
            {
                map.remove(&oldest_key);
            }
        }

        let bucket = map.entry(key.to_owned()).or_insert(BucketState {
            tokens: self.capacity,
            last_refill: now,
        });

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
