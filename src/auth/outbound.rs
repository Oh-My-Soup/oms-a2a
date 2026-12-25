//! Outbound client authentication: API Key (`header`/`query`/`cookie`), HTTP `Bearer`/`Basic`,
//! OAuth 2.0 Client Credentials, Authorization Code + PKCE (RFC 7636), Device Code Flow
//! (RFC 8628), OIDC / RFC 8414 Discovery, and `oms-security-runtime` secret redaction.
//!
//! # Security Guarantees
//!
//! - Every secret material container uses [`SecretString`] (`ZeroizeOnDrop`) and custom `Debug`
//!   formatters emitting `"<REDACTED>"`.
//! - Query API keys are NEVER placed into error strings or debug outputs.
//! - Sensitive header names are tracked alongside every authenticated request so cross-origin
//!   redirects strip credentials fail-closed.

use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use oms_contracts::SecretHandleId;
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use url::Url;
use zeroize::ZeroizeOnDrop;

use crate::{
    error::A2aError,
    model::{SecretString, ids::redact_url_for_debug},
    net_policy::{RedirectMode, UrlPurpose},
    transport::{PinnedHttpClient, TransportRequest},
};

/// Minimum early refresh window before cached OAuth access token expiry.
const TOKEN_REFRESH_SKEW: Duration = Duration::from_secs(30);

/// Maximum polling window permitted for RFC 8628 Device Code token exchange.
pub const MAX_DEVICE_POLL_DURATION: Duration = Duration::from_secs(600);

/// Location where an API key is injected on outbound requests (Section 4.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiKeyLocation {
    /// Inject as an HTTP header (`<name>: <value>`).
    Header,
    /// Inject as a URL query parameter (`?<name>=<value>`).
    Query,
    /// Inject inside the HTTP `Cookie` header (`<name>=<value>`).
    Cookie,
}

impl ApiKeyLocation {
    /// Parse an A2A `APIKeySecurityScheme.location` string (`"header"`, `"query"`, or `"cookie"`).
    pub fn parse(raw: &str) -> Result<Self, A2aError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "header" => Ok(Self::Header),
            "query" => Ok(Self::Query),
            "cookie" => Ok(Self::Cookie),
            other => Err(A2aError::invalid_field(
                "location",
                format!("API key location must be `header`, `query`, or `cookie`, got `{other}`"),
            )),
        }
    }
}

/// OAuth 2.0 token endpoint response with zeroized tokens and redacted `Debug`.
#[derive(Clone, Deserialize, ZeroizeOnDrop)]
pub struct OAuthTokenResponse {
    /// Issued access token.
    pub access_token: SecretString,
    /// Token type (typically `"Bearer"`).
    #[serde(default = "default_bearer_type")]
    #[zeroize(skip)]
    pub token_type: String,
    /// Optional lifetime in seconds.
    #[serde(default)]
    #[zeroize(skip)]
    pub expires_in: Option<u64>,
    /// Optional refresh token.
    #[serde(default)]
    pub refresh_token: Option<SecretString>,
    /// Optional space-delimited granted scope string.
    #[serde(default)]
    #[zeroize(skip)]
    pub scope: Option<String>,
}

fn default_bearer_type() -> String {
    "Bearer".to_owned()
}

impl fmt::Debug for OAuthTokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthTokenResponse")
            .field("token_type", &self.token_type)
            .field("access_token", &"<REDACTED>")
            .field("expires_in", &self.expires_in)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("scope", &self.scope)
            .finish()
    }
}

/// RFC 7636 PKCE (`S256`) challenge & verifier pair with zeroized verifier.
#[derive(Clone, ZeroizeOnDrop)]
pub struct PkceChallenge {
    /// High-entropy secret `code_verifier` (43 URL-safe characters from 32 random bytes).
    pub code_verifier: SecretString,
    /// `BASE64URL(SHA256(ASCII(code_verifier)))` sent on the authorization request.
    #[zeroize(skip)]
    pub code_challenge: String,
    /// Always `"S256"`.
    #[zeroize(skip)]
    pub method: &'static str,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PkceChallenge")
            .field("code_verifier", &"<REDACTED>")
            .field("code_challenge", &self.code_challenge)
            .field("method", &self.method)
            .finish()
    }
}

impl PkceChallenge {
    /// Generate a fresh CSPRNG-backed RFC 7636 `S256` PKCE verifier and challenge.
    pub fn generate() -> Self {
        let mut entropy = [0_u8; 32];
        OsRng.fill_bytes(&mut entropy);
        let verifier = URL_SAFE_NO_PAD.encode(entropy);
        Self::from_verifier(SecretString::new(verifier))
    }

    /// Derive the `S256` challenge for an explicit `code_verifier` (useful for RFC 7636 test
    /// vectors).
    pub fn from_verifier(code_verifier: SecretString) -> Self {
        let digest = Sha256::digest(code_verifier.expose_secret().as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            code_verifier,
            code_challenge: challenge,
            method: "S256",
        }
    }
}

/// Result of building an OAuth 2.0 Authorization Code + PKCE redirect URL.
#[derive(Clone)]
pub struct AuthorizationRequestBundle {
    /// Validated authorization endpoint URL with query parameters (`client_id`, `redirect_uri`,
    /// `state`, `code_challenge`, `code_challenge_method=S256`, optional `scope`).
    pub authorization_url: Url,
    /// Anti-CSRF opaque `state` parameter to verify on callback.
    pub state: SecretString,
    /// PKCE pair whose `code_verifier` must be submitted to [`exchange_authorization_code`].
    pub pkce: PkceChallenge,
}

impl fmt::Debug for AuthorizationRequestBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationRequestBundle")
            .field(
                "authorization_url",
                &redact_url_for_debug(self.authorization_url.as_str()),
            )
            .field("state", &"<REDACTED>")
            .field("pkce", &self.pkce)
            .finish()
    }
}

/// Parameters for starting an OAuth 2.0 Authorization Code + PKCE (RFC 7636) flow.
#[derive(Clone)]
pub struct AuthorizationCodeConfig {
    /// Authorization endpoint URL (must pass `NetPolicy::validate_oauth_metadata_url`).
    pub authorization_url: String,
    /// Token endpoint URL (must pass `NetPolicy::validate_oauth_metadata_url`).
    pub token_url: String,
    /// OAuth 2.0 client identifier.
    pub client_id: String,
    /// Optional client secret for confidential clients.
    pub client_secret: Option<SecretString>,
    /// Registered callback redirect URI.
    pub redirect_uri: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
}

impl fmt::Debug for AuthorizationCodeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationCodeConfig")
            .field(
                "authorization_url",
                &redact_url_for_debug(&self.authorization_url),
            )
            .field("token_url", &redact_url_for_debug(&self.token_url))
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("redirect_uri", &redact_url_for_debug(&self.redirect_uri))
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Build an SSRF-checked OAuth 2.0 Authorization Code + PKCE (`S256`) authorization URL.
pub fn build_authorization_code_pkce_request(
    client: &PinnedHttpClient,
    config: &AuthorizationCodeConfig,
) -> Result<AuthorizationRequestBundle, A2aError> {
    let mut auth_url = client
        .net_policy()
        .validate_url_syntax(&config.authorization_url, UrlPurpose::OAuthMetadata)?;
    let _token_url = client
        .net_policy()
        .validate_url_syntax(&config.token_url, UrlPurpose::OAuthMetadata)?;

    let pkce = PkceChallenge::generate();
    let mut state_bytes = [0_u8; 24];
    OsRng.fill_bytes(&mut state_bytes);
    let state = SecretString::new(URL_SAFE_NO_PAD.encode(state_bytes));

    {
        let mut pairs = auth_url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", &config.client_id);
        pairs.append_pair("redirect_uri", &config.redirect_uri);
        pairs.append_pair("state", state.expose_secret());
        pairs.append_pair("code_challenge", &pkce.code_challenge);
        pairs.append_pair("code_challenge_method", pkce.method);
        if !config.scopes.is_empty() {
            pairs.append_pair("scope", &config.scopes.join(" "));
        }
    }

    Ok(AuthorizationRequestBundle {
        authorization_url: auth_url,
        state,
        pkce,
    })
}

/// Exchange an OAuth 2.0 authorization code + PKCE `code_verifier` for tokens at `config.token_url`.
pub async fn exchange_authorization_code(
    client: &PinnedHttpClient,
    config: &AuthorizationCodeConfig,
    code: &SecretString,
    pkce: &PkceChallenge,
) -> Result<OAuthTokenResponse, A2aError> {
    let mut form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.expose_secret().to_owned()),
        ("redirect_uri", config.redirect_uri.clone()),
        ("client_id", config.client_id.clone()),
        (
            "code_verifier",
            pkce.code_verifier.expose_secret().to_owned(),
        ),
    ];
    let mut secrets: Vec<&SecretString> = vec![code, &pkce.code_verifier];
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.expose_secret().to_owned()));
        secrets.push(secret);
    }
    post_oauth_token_form(client, &config.token_url, &form, &secrets).await
}

/// Exchange a refresh token for a fresh access token at `token_url`.
pub async fn exchange_refresh_token(
    client: &PinnedHttpClient,
    token_url: &str,
    client_id: &str,
    client_secret: Option<&SecretString>,
    refresh_token: &SecretString,
    scopes: &[String],
) -> Result<OAuthTokenResponse, A2aError> {
    let mut form = vec![
        ("grant_type", "refresh_token".to_owned()),
        ("refresh_token", refresh_token.expose_secret().to_owned()),
        ("client_id", client_id.to_owned()),
    ];
    if !scopes.is_empty() {
        form.push(("scope", scopes.join(" ")));
    }
    let mut secrets: Vec<&SecretString> = vec![refresh_token];
    if let Some(secret) = client_secret {
        form.push(("client_secret", secret.expose_secret().to_owned()));
        secrets.push(secret);
    }
    post_oauth_token_form(client, token_url, &form, &secrets).await
}

/// RFC 8628 Device Authorization endpoint response.
#[derive(Clone, Deserialize, ZeroizeOnDrop)]
pub struct DeviceAuthorizationResponse {
    /// Device verification code polled against the token endpoint.
    pub device_code: SecretString,
    /// End-user verification code displayed to the user.
    #[zeroize(skip)]
    pub user_code: String,
    /// End-user verification URI.
    #[zeroize(skip)]
    pub verification_uri: String,
    /// Optional verification URI with `user_code` pre-populated.
    #[serde(default)]
    #[zeroize(skip)]
    pub verification_uri_complete: Option<String>,
    /// Lifetime in seconds of `device_code` and `user_code`.
    #[zeroize(skip)]
    pub expires_in: u64,
    /// Minimum polling interval in seconds (default `5` per RFC 8628 Section 3.2).
    #[serde(default = "default_device_interval")]
    #[zeroize(skip)]
    pub interval: u64,
}

const fn default_device_interval() -> u64 {
    5
}

impl fmt::Debug for DeviceAuthorizationResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceAuthorizationResponse")
            .field("device_code", &"<REDACTED>")
            .field("user_code", &self.user_code)
            .field(
                "verification_uri",
                &redact_url_for_debug(&self.verification_uri),
            )
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Start an RFC 8628 OAuth 2.0 Device Authorization Grant flow.
pub async fn start_device_authorization(
    client: &PinnedHttpClient,
    device_authorization_url: &str,
    client_id: &str,
    scopes: &[String],
) -> Result<DeviceAuthorizationResponse, A2aError> {
    let mut form = vec![("client_id", client_id.to_owned())];
    if !scopes.is_empty() {
        form.push(("scope", scopes.join(" ")));
    }
    let body = encode_form_urlencoded(&form);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    let resp = client
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: device_authorization_url,
            purpose: UrlPurpose::OAuthMetadata,
            headers,
            body: Bytes::from(body),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await?;

    if !resp.status.is_success() {
        return Err(A2aError::Unauthenticated {
            message: format!(
                "OAuth2 device authorization request failed with HTTP {}",
                resp.status.as_u16()
            ),
            challenge: None,
        });
    }

    serde_json::from_slice(&resp.body).map_err(|err| {
        A2aError::codec(format!(
            "invalid OAuth2 device authorization JSON response: {err}"
        ))
    })
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
}

/// Poll an RFC 8628 token endpoint until authorization completes, fails permanently, or hits the
/// bounded poll deadline.
pub async fn poll_device_token(
    client: &PinnedHttpClient,
    token_url: &str,
    client_id: &str,
    device: &DeviceAuthorizationResponse,
    max_wait: Duration,
    poll_interval_override: Option<Duration>,
) -> Result<OAuthTokenResponse, A2aError> {
    let clamped_wait = max_wait
        .min(MAX_DEVICE_POLL_DURATION)
        .min(Duration::from_secs(device.expires_in.max(1)));
    let deadline = Instant::now()
        .checked_add(clamped_wait)
        .unwrap_or_else(Instant::now);
    let mut interval =
        poll_interval_override.unwrap_or_else(|| Duration::from_secs(device.interval.clamp(1, 30)));
    let secrets: [&SecretString; 1] = [&device.device_code];

    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
        ),
        ("device_code", device.device_code.expose_secret().to_owned()),
        ("client_id", client_id.to_owned()),
    ];
    let encoded_body = Bytes::from(encode_form_urlencoded(&form));

    loop {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

        let resp = client
            .send_buffered(TransportRequest {
                method: Method::POST,
                url: token_url,
                purpose: UrlPurpose::OAuthMetadata,
                headers,
                body: encoded_body.clone(),
                redirect_mode: Some(RedirectMode::DenyAll),
                timeout: None,
                extra_sensitive_headers: &[],
                secrets_to_scrub: &secrets,
            })
            .await?;

        if resp.status.is_success() {
            return serde_json::from_slice(&resp.body).map_err(|err| {
                A2aError::codec(format!("invalid OAuth2 device token JSON response: {err}"))
            });
        }

        let err_code = serde_json::from_slice::<OAuthErrorBody>(&resp.body).map_or_else(
            |_| format!("http_{}", resp.status.as_u16()),
            |parsed| parsed.error,
        );

        match err_code.as_str() {
            "authorization_pending" => {}
            "slow_down" => {
                interval = interval.saturating_add(Duration::from_secs(5));
            }
            "access_denied" => {
                return Err(A2aError::PermissionDenied {
                    message: "OAuth2 device authorization was denied by the user".to_owned(),
                    required_scope: None,
                });
            }
            "expired_token" => {
                return Err(A2aError::Unauthenticated {
                    message: "OAuth2 device code expired before authorization completed".to_owned(),
                    challenge: None,
                });
            }
            other => {
                return Err(A2aError::Unauthenticated {
                    message: format!("OAuth2 device token exchange failed: {other}"),
                    challenge: None,
                });
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(A2aError::Unauthenticated {
                message: "OAuth2 device token polling timed out".to_owned(),
                challenge: None,
            });
        }
        let sleep_dur = interval.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_dur).await;
    }
}

/// Discovered `OpenID` Connect / RFC 8414 OAuth 2.0 Authorization Server metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthServerMetadata {
    /// Issuer identifier URL.
    pub issuer: String,
    /// Optional Authorization endpoint URL.
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    /// Optional Token endpoint URL.
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// Optional Device Authorization endpoint URL (RFC 8628).
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    /// Optional JWKS endpoint URL.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Optional supported PKCE methods (e.g. `["S256"]`).
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// Fetch and SSRF-validate an `OpenID` Connect Discovery (`/.well-known/openid-configuration`) or
/// RFC 8414 (`/.well-known/oauth-authorization-server`) metadata document.
pub async fn discover_oauth_metadata(
    client: &PinnedHttpClient,
    metadata_url: &str,
) -> Result<OAuthServerMetadata, A2aError> {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    let resp = client
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: metadata_url,
            purpose: UrlPurpose::OAuthMetadata,
            headers,
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await?;

    if !resp.status.is_success() {
        return Err(A2aError::Internal {
            message: format!(
                "OAuth/OIDC discovery failed with HTTP {}",
                resp.status.as_u16()
            ),
        });
    }

    let metadata: OAuthServerMetadata = serde_json::from_slice(&resp.body).map_err(|err| {
        A2aError::codec(format!("invalid OAuth/OIDC discovery metadata JSON: {err}"))
    })?;

    // Validate every discovered endpoint URL against NetPolicy syntax rules fail-closed.
    let policy = client.net_policy();
    let _issuer = policy.validate_url_syntax(&metadata.issuer, UrlPurpose::OAuthMetadata)?;
    if let Some(ref url) = metadata.authorization_endpoint {
        let _ = policy.validate_url_syntax(url, UrlPurpose::OAuthMetadata)?;
    }
    if let Some(ref url) = metadata.token_endpoint {
        let _ = policy.validate_url_syntax(url, UrlPurpose::OAuthMetadata)?;
    }
    if let Some(ref url) = metadata.device_authorization_endpoint {
        let _ = policy.validate_url_syntax(url, UrlPurpose::OAuthMetadata)?;
    }
    if let Some(ref url) = metadata.jwks_uri {
        let _ = policy.validate_url_syntax(url, UrlPurpose::Jwks)?;
    }

    Ok(metadata)
}

/// Caching OAuth 2.0 Client Credentials token provider.
pub struct OAuth2ClientCredentialsProvider {
    token_url: String,
    client_id: String,
    client_secret: SecretString,
    scopes: Vec<String>,
    cache: Mutex<Option<CachedToken>>,
}

struct CachedToken {
    access_token: SecretString,
    expires_at: Instant,
}

impl fmt::Debug for OAuth2ClientCredentialsProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuth2ClientCredentialsProvider")
            .field("token_url", &redact_url_for_debug(&self.token_url))
            .field("client_id", &self.client_id)
            .field("client_secret", &"<REDACTED>")
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl OAuth2ClientCredentialsProvider {
    /// Construct a new OAuth 2.0 Client Credentials provider.
    pub fn new(
        token_url: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretString,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            token_url: token_url.into(),
            client_id: client_id.into(),
            client_secret,
            scopes,
            cache: Mutex::new(None),
        }
    }

    /// Obtain a valid access token, refreshing through `client` when empty or near expiry.
    pub async fn access_token(&self, client: &PinnedHttpClient) -> Result<SecretString, A2aError> {
        let mut guard = self.cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if Instant::now() < cached.expires_at {
                return Ok(cached.access_token.clone());
            }
        }

        let mut form = vec![
            ("grant_type", "client_credentials".to_owned()),
            ("client_id", self.client_id.clone()),
            (
                "client_secret",
                self.client_secret.expose_secret().to_owned(),
            ),
        ];
        if !self.scopes.is_empty() {
            form.push(("scope", self.scopes.join(" ")));
        }
        let secrets = [&self.client_secret];
        let resp = post_oauth_token_form(client, &self.token_url, &form, &secrets).await?;

        let ttl_secs = resp.expires_in.unwrap_or(300);
        let effective_ttl = Duration::from_secs(ttl_secs).saturating_sub(TOKEN_REFRESH_SKEW);
        let expires_at = Instant::now()
            .checked_add(effective_ttl.max(Duration::from_secs(1)))
            .unwrap_or_else(Instant::now);
        let token = resp.access_token.clone();
        *guard = Some(CachedToken {
            access_token: token.clone(),
            expires_at,
        });
        Ok(token)
    }
}

/// Brokered credential reference linking an OMS [`SecretHandleId`] to an injected outbound header.
#[derive(Clone)]
pub struct BrokeredHeaderCredential {
    /// Opaque OMS secret handle registered with the host credential broker.
    pub secret_handle: SecretHandleId,
    /// Target HTTP header name (e.g. `"authorization"` or `"x-api-key"`).
    pub header_name: HeaderName,
    /// Optional prefix (e.g. `"Bearer "`).
    pub prefix: Option<String>,
    /// Secret value resolved at the security boundary (zeroized on drop).
    pub secret_value: SecretString,
}

impl fmt::Debug for BrokeredHeaderCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BrokeredHeaderCredential")
            .field("secret_handle", &self.secret_handle)
            .field("header_name", &self.header_name)
            .field("prefix", &self.prefix)
            .field("secret_value", &"<REDACTED>")
            .finish()
    }
}

/// Outbound authentication configuration applied to A2A client requests.
#[derive(Clone, Default)]
pub enum OutboundAuth {
    /// Unauthenticated requests (e.g. public discovery or mTLS-only client config).
    #[default]
    None,
    /// API key injected via HTTP header, query parameter, or `Cookie` header.
    ApiKey {
        /// Injection location (`header`, `query`, or `cookie`).
        location: ApiKeyLocation,
        /// Header, query parameter, or cookie name.
        name: String,
        /// Secret API key value.
        value: SecretString,
    },
    /// HTTP `Authorization: Bearer <token>` authentication.
    HttpBearer {
        /// Secret bearer token.
        token: SecretString,
    },
    /// HTTP `Authorization: Basic <base64(user:pass)>` authentication.
    HttpBasic {
        /// Basic auth username.
        username: String,
        /// Secret Basic auth password.
        password: SecretString,
    },
    /// OAuth 2.0 Client Credentials flow with automatic token caching & refresh.
    OAuth2ClientCredentials(Arc<OAuth2ClientCredentialsProvider>),
    /// Brokered OMS credential bound to a [`SecretHandleId`].
    BrokeredHeader(BrokeredHeaderCredential),
}

impl fmt::Debug for OutboundAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("OutboundAuth::None"),
            Self::ApiKey { location, name, .. } => formatter
                .debug_struct("OutboundAuth::ApiKey")
                .field("location", location)
                .field("name", name)
                .field("value", &"<REDACTED>")
                .finish(),
            Self::HttpBearer { .. } => formatter
                .debug_struct("OutboundAuth::HttpBearer")
                .field("token", &"<REDACTED>")
                .finish(),
            Self::HttpBasic { username, .. } => formatter
                .debug_struct("OutboundAuth::HttpBasic")
                .field("username", username)
                .field("password", &"<REDACTED>")
                .finish(),
            Self::OAuth2ClientCredentials(provider) => formatter
                .debug_tuple("OutboundAuth::OAuth2ClientCredentials")
                .field(provider)
                .finish(),
            Self::BrokeredHeader(cred) => formatter
                .debug_tuple("OutboundAuth::BrokeredHeader")
                .field(cred)
                .finish(),
        }
    }
}

/// Prepared request URL, headers, sensitive header names, and secrets to scrub for one outbound
/// authenticated request.
pub struct AppliedOutboundAuth {
    /// Final URL (with query API key appended when [`ApiKeyLocation::Query`] is active).
    pub url: String,
    /// Extra header names containing credentials that must be stripped on cross-origin redirects.
    pub sensitive_headers: Vec<HeaderName>,
    /// Secret values that must be scrubbed from any transport or protocol error messages.
    pub secrets_to_scrub: Vec<SecretString>,
}

impl fmt::Debug for AppliedOutboundAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppliedOutboundAuth")
            .field("url", &redact_url_for_debug(&self.url))
            .field("sensitive_header_count", &self.sensitive_headers.len())
            .field("scrubbed_secret_count", &self.secrets_to_scrub.len())
            .finish()
    }
}

impl OutboundAuth {
    /// Inject configured authentication credentials onto `(raw_url, headers)`, returning the
    /// final URL plus metadata required for cross-origin redirect stripping and error redaction.
    pub async fn apply_to_request(
        &self,
        client: &PinnedHttpClient,
        raw_url: &str,
        headers: &mut HeaderMap,
    ) -> Result<AppliedOutboundAuth, A2aError> {
        let mut applied = AppliedOutboundAuth {
            url: raw_url.to_owned(),
            sensitive_headers: Vec::new(),
            secrets_to_scrub: Vec::new(),
        };

        match self {
            Self::None => {}
            Self::ApiKey {
                location,
                name,
                value,
            } => {
                applied.secrets_to_scrub.push(value.clone());
                match location {
                    ApiKeyLocation::Header => {
                        let header_name =
                            HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                                A2aError::invalid_field("auth.name", "invalid API key header name")
                            })?;
                        let header_val =
                            HeaderValue::from_str(value.expose_secret()).map_err(|_| {
                                A2aError::invalid_field(
                                    "auth.value",
                                    "invalid API key header value",
                                )
                            })?;
                        headers.insert(header_name.clone(), header_val);
                        applied.sensitive_headers.push(header_name);
                    }
                    ApiKeyLocation::Query => {
                        let mut parsed = Url::parse(raw_url).map_err(|err| {
                            A2aError::invalid_field(
                                "url",
                                format!("invalid URL for query API key: {err}"),
                            )
                        })?;
                        parsed
                            .query_pairs_mut()
                            .append_pair(name, value.expose_secret());
                        applied.url = parsed.to_string();
                    }
                    ApiKeyLocation::Cookie => {
                        let cookie_pair = format!("{name}={}", value.expose_secret());
                        let combined = match headers
                            .get(header::COOKIE)
                            .and_then(|val| val.to_str().ok())
                        {
                            Some(existing) if !existing.is_empty() => {
                                format!("{existing}; {cookie_pair}")
                            }
                            _ => cookie_pair,
                        };
                        let header_val = HeaderValue::from_str(&combined).map_err(|_| {
                            A2aError::invalid_field("auth.value", "invalid API key cookie value")
                        })?;
                        headers.insert(header::COOKIE, header_val);
                        applied.sensitive_headers.push(header::COOKIE);
                    }
                }
            }
            Self::HttpBearer { token } => {
                applied.secrets_to_scrub.push(token.clone());
                let raw_val = format!("Bearer {}", token.expose_secret());
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth.token", "invalid Bearer token characters")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::HttpBasic { username, password } => {
                applied.secrets_to_scrub.push(password.clone());
                let combined = format!("{username}:{}", password.expose_secret());
                let encoded = SecretString::new(STANDARD.encode(combined.as_bytes()));
                applied.secrets_to_scrub.push(encoded.clone());
                let raw_val = format!("Basic {}", encoded.expose_secret());
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth", "invalid HTTP Basic credentials")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::OAuth2ClientCredentials(provider) => {
                let token = provider.access_token(client).await?;
                applied.secrets_to_scrub.push(token.clone());
                let raw_val = format!("Bearer {}", token.expose_secret());
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth.token", "OAuth2 server returned invalid token")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::BrokeredHeader(cred) => {
                applied.secrets_to_scrub.push(cred.secret_value.clone());
                let raw_val = match &cred.prefix {
                    Some(prefix) => format!("{prefix}{}", cred.secret_value.expose_secret()),
                    None => cred.secret_value.expose_secret().to_owned(),
                };
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field(
                        "auth.brokered",
                        "brokered credential contains invalid header characters",
                    )
                })?;
                headers.insert(cred.header_name.clone(), header_val);
                applied.sensitive_headers.push(cred.header_name.clone());
            }
        }

        Ok(applied)
    }
}

async fn post_oauth_token_form(
    client: &PinnedHttpClient,
    token_url: &str,
    form: &[(&str, String)],
    secrets: &[&SecretString],
) -> Result<OAuthTokenResponse, A2aError> {
    let body = encode_form_urlencoded(form);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    let resp = client
        .send_buffered(TransportRequest {
            method: Method::POST,
            url: token_url,
            purpose: UrlPurpose::OAuthMetadata,
            headers,
            body: Bytes::from(body),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: secrets,
        })
        .await?;

    if !resp.status.is_success() {
        return Err(A2aError::Unauthenticated {
            message: format!(
                "OAuth2 token request to `{}` failed with HTTP {}",
                redact_url_for_debug(token_url),
                resp.status.as_u16()
            ),
            challenge: None,
        });
    }

    serde_json::from_slice(&resp.body)
        .map_err(|err| A2aError::codec(format!("invalid OAuth2 token response JSON: {err}")))
}

fn encode_form_urlencoded(pairs: &[(&str, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, val) in pairs {
        serializer.append_pair(key, val);
    }
    serializer.finish()
}
