//! OAuth 2.0 Client Credentials, Authorization Code + PKCE (RFC 7636), Device Code Flow
//! (RFC 8628), and OIDC Discovery 1.0 §4.3 / RFC 8414 §3.3 metadata discovery with issuer match
//! enforcement and zeroized transient secret buffers.

use std::{
    fmt,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, header};
use rand::{RngCore as _, rngs::OsRng};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::{Host, Url};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

pub use crate::auth::oauth_discovery::{
    OAuth2ClientCredentialsProvider, OAuthServerMetadata, discover_oauth_metadata,
};
use crate::{
    error::A2aError,
    model::{SecretString, ids::redact_url_for_debug},
    net_policy::{RedirectMode, UrlPurpose},
    transport::{PinnedHttpClient, TransportRequest},
};

/// Maximum polling window permitted for RFC 8628 Device Code token exchange.
pub const MAX_DEVICE_POLL_DURATION: Duration = Duration::from_secs(600);

/// Maximum polling HTTP requests issued during a single RFC 8628 Device Code exchange (`CS-37`).
pub const MAX_DEVICE_POLL_ATTEMPTS: usize = 120;

/// Minimum RFC 7636 §4.1 PKCE `code_verifier` character length.
const MIN_PKCE_VERIFIER_LEN: usize = 43;

/// Maximum RFC 7636 §4.1 PKCE `code_verifier` character length.
const MAX_PKCE_VERIFIER_LEN: usize = 128;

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
    /// High-entropy secret `code_verifier` (43..=128 unreserved ASCII characters).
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
        entropy.zeroize();
        Self::from_verifier(SecretString::new(verifier))
    }

    /// Derive the `S256` challenge for an explicit `code_verifier`, validating RFC 7636 §4.1
    /// length (`43..=128`) and unreserved character constraints (`[A-Za-z0-9\-._~]`).
    pub fn try_from_verifier(code_verifier: SecretString) -> Result<Self, A2aError> {
        validate_pkce_verifier(code_verifier.expose_secret())?;
        Ok(Self::from_verifier(code_verifier))
    }

    /// Derive the `S256` challenge for an explicit `code_verifier` (useful for RFC 7636 test
    /// vectors; validated again by [`exchange_authorization_code`]).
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
    /// Registered callback redirect URI (must satisfy RFC 6749 §3.1.2 — no fragment or userinfo).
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
    validate_oauth_client_id(&config.client_id)?;
    validate_oauth_scopes(&config.scopes)?;
    validate_oauth_redirect_uri(&config.redirect_uri)?;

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
    state_bytes.zeroize();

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
    validate_oauth_client_id(&config.client_id)?;
    validate_oauth_redirect_uri(&config.redirect_uri)?;
    if code.expose_secret().trim().is_empty() || code.expose_secret().chars().any(char::is_control)
    {
        return Err(A2aError::invalid_field(
            "code",
            "OAuth2 authorization code must be non-empty without control characters",
        ));
    }
    validate_pkce_verifier(pkce.code_verifier.expose_secret())?;
    let expected_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
        pkce.code_verifier.expose_secret().as_bytes(),
    ));
    if pkce.method != "S256" || pkce.code_challenge != expected_challenge {
        return Err(A2aError::invalid_field(
            "pkce",
            "PKCE challenge does not match S256(code_verifier)",
        ));
    }

    let mut form: Vec<(&str, Zeroizing<String>)> = vec![
        (
            "grant_type",
            Zeroizing::new("authorization_code".to_owned()),
        ),
        ("code", Zeroizing::new(code.expose_secret().to_owned())),
        ("redirect_uri", Zeroizing::new(config.redirect_uri.clone())),
        ("client_id", Zeroizing::new(config.client_id.clone())),
        (
            "code_verifier",
            Zeroizing::new(pkce.code_verifier.expose_secret().to_owned()),
        ),
    ];
    let mut secrets: Vec<&SecretString> = vec![code, &pkce.code_verifier];
    if let Some(secret) = &config.client_secret {
        if secret.is_empty() {
            return Err(A2aError::invalid_field(
                "client_secret",
                "OAuth2 client_secret must not be empty when set",
            ));
        }
        form.push((
            "client_secret",
            Zeroizing::new(secret.expose_secret().to_owned()),
        ));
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
    validate_oauth_client_id(client_id)?;
    validate_oauth_scopes(scopes)?;
    if refresh_token.expose_secret().trim().is_empty()
        || refresh_token.expose_secret().chars().any(char::is_control)
    {
        return Err(A2aError::invalid_field(
            "refresh_token",
            "OAuth2 refresh_token must be non-empty without control characters",
        ));
    }
    let mut form: Vec<(&str, Zeroizing<String>)> = vec![
        ("grant_type", Zeroizing::new("refresh_token".to_owned())),
        (
            "refresh_token",
            Zeroizing::new(refresh_token.expose_secret().to_owned()),
        ),
        ("client_id", Zeroizing::new(client_id.to_owned())),
    ];
    if !scopes.is_empty() {
        form.push(("scope", Zeroizing::new(scopes.join(" "))));
    }
    let mut secrets: Vec<&SecretString> = vec![refresh_token];
    if let Some(secret) = client_secret {
        if secret.is_empty() {
            return Err(A2aError::invalid_field(
                "client_secret",
                "OAuth2 client_secret must not be empty when set",
            ));
        }
        form.push((
            "client_secret",
            Zeroizing::new(secret.expose_secret().to_owned()),
        ));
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
    validate_oauth_client_id(client_id)?;
    validate_oauth_scopes(scopes)?;
    let mut form: Vec<(&str, Zeroizing<String>)> =
        vec![("client_id", Zeroizing::new(client_id.to_owned()))];
    if !scopes.is_empty() {
        form.push(("scope", Zeroizing::new(scopes.join(" "))));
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
            body: Bytes::copy_from_slice(body.as_bytes()),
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

    let parsed: DeviceAuthorizationResponse =
        serde_json::from_slice(&resp.body).map_err(|err| {
            A2aError::codec(format!(
                "invalid OAuth2 device authorization JSON response: {err}"
            ))
        })?;
    if parsed.device_code.expose_secret().trim().is_empty()
        || parsed.user_code.trim().is_empty()
        || parsed.expires_in == 0
    {
        return Err(A2aError::invalid_agent_response(
            "OAuth2 device authorization response missing valid device_code, user_code, or expires_in",
        ));
    }
    let _valid_uri = client
        .net_policy()
        .validate_url_syntax(&parsed.verification_uri, UrlPurpose::OAuthMetadata)?;
    if let Some(ref complete_uri) = parsed.verification_uri_complete {
        let _valid_complete = client
            .net_policy()
            .validate_url_syntax(complete_uri, UrlPurpose::OAuthMetadata)?;
    }
    Ok(parsed)
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
}

/// Poll an RFC 8628 token endpoint until authorization completes, fails permanently, or hits the
/// bounded poll deadline or attempt cap.
pub async fn poll_device_token(
    client: &PinnedHttpClient,
    token_url: &str,
    client_id: &str,
    device: &DeviceAuthorizationResponse,
    max_wait: Duration,
    poll_interval_override: Option<Duration>,
) -> Result<OAuthTokenResponse, A2aError> {
    validate_oauth_client_id(client_id)?;
    if device.device_code.expose_secret().trim().is_empty() || device.expires_in == 0 {
        return Err(A2aError::invalid_field(
            "device_code",
            "OAuth2 device authorization response has empty device_code or zero expires_in",
        ));
    }

    let clamped_wait = max_wait
        .min(MAX_DEVICE_POLL_DURATION)
        .min(Duration::from_secs(device.expires_in.max(1)));
    let deadline = Instant::now()
        .checked_add(clamped_wait)
        .unwrap_or_else(Instant::now);
    let mut interval = poll_interval_override
        .unwrap_or_else(|| Duration::from_secs(device.interval.clamp(1, 30)))
        .min(Duration::from_secs(60));
    let secrets: [&SecretString; 1] = [&device.device_code];

    let form = [
        (
            "grant_type",
            Zeroizing::new("urn:ietf:params:oauth:grant-type:device_code".to_owned()),
        ),
        (
            "device_code",
            Zeroizing::new(device.device_code.expose_secret().to_owned()),
        ),
        ("client_id", Zeroizing::new(client_id.to_owned())),
    ];
    let encoded_form = encode_form_urlencoded(&form);

    for _attempt in 0..MAX_DEVICE_POLL_ATTEMPTS {
        let now_before = Instant::now();
        if now_before > deadline {
            return Err(A2aError::Unauthenticated {
                message: "OAuth2 device token polling timed out".to_owned(),
                challenge: None,
            });
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

        let remaining = deadline
            .saturating_duration_since(now_before)
            .clamp(Duration::from_millis(50), Duration::from_secs(30));
        let resp = client
            .send_buffered(TransportRequest {
                method: Method::POST,
                url: token_url,
                purpose: UrlPurpose::OAuthMetadata,
                headers,
                body: Bytes::copy_from_slice(encoded_form.as_bytes()),
                redirect_mode: Some(RedirectMode::DenyAll),
                timeout: Some(remaining),
                extra_sensitive_headers: &[],
                secrets_to_scrub: &secrets,
            })
            .await?;

        if resp.status.is_success() {
            let token_resp: OAuthTokenResponse =
                serde_json::from_slice(&resp.body).map_err(|err| {
                    A2aError::codec(format!("invalid OAuth2 device token JSON response: {err}"))
                })?;
            validate_oauth_token_response(&token_resp)?;
            return Ok(token_resp);
        }

        let err_code = serde_json::from_slice::<OAuthErrorBody>(&resp.body).map_or_else(
            |_| format!("http_{}", resp.status.as_u16()),
            |parsed| parsed.error,
        );

        match err_code.as_str() {
            "authorization_pending" => {}
            "slow_down" => {
                interval = interval
                    .saturating_add(Duration::from_secs(5))
                    .min(Duration::from_secs(60));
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

    Err(A2aError::Unauthenticated {
        message: "OAuth2 device token polling exceeded maximum attempt count".to_owned(),
        challenge: None,
    })
}

pub(crate) async fn post_oauth_token_form(
    client: &PinnedHttpClient,
    token_url: &str,
    form: &[(&str, Zeroizing<String>)],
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
            body: Bytes::copy_from_slice(body.as_bytes()),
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

    let parsed: OAuthTokenResponse = serde_json::from_slice(&resp.body)
        .map_err(|err| A2aError::codec(format!("invalid OAuth2 token response JSON: {err}")))?;
    validate_oauth_token_response(&parsed)?;
    Ok(parsed)
}

fn validate_oauth_token_response(resp: &OAuthTokenResponse) -> Result<(), A2aError> {
    let tok = resp.access_token.expose_secret();
    if tok.trim().is_empty() || tok.chars().any(char::is_control) {
        return Err(A2aError::invalid_agent_response(
            "OAuth2 token endpoint returned empty or malformed access_token",
        ));
    }
    if resp.token_type.trim().is_empty() || resp.token_type.chars().any(char::is_control) {
        return Err(A2aError::invalid_agent_response(
            "OAuth2 token endpoint returned empty or malformed token_type",
        ));
    }
    Ok(())
}

fn validate_pkce_verifier(verifier: &str) -> Result<(), A2aError> {
    if !(MIN_PKCE_VERIFIER_LEN..=MAX_PKCE_VERIFIER_LEN).contains(&verifier.len()) {
        return Err(A2aError::invalid_field(
            "code_verifier",
            format!(
                "RFC 7636 PKCE code_verifier must be {MIN_PKCE_VERIFIER_LEN}..={MAX_PKCE_VERIFIER_LEN} characters"
            ),
        ));
    }
    if !verifier
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(A2aError::invalid_field(
            "code_verifier",
            "RFC 7636 PKCE code_verifier may only contain unreserved ASCII characters [A-Za-z0-9-._~]",
        ));
    }
    Ok(())
}

pub(crate) fn validate_oauth_client_id(client_id: &str) -> Result<(), A2aError> {
    if client_id.trim().is_empty()
        || client_id.len() > 512
        || client_id.chars().any(char::is_control)
    {
        return Err(A2aError::invalid_field(
            "client_id",
            "OAuth2 client_id must be non-empty, <= 512 bytes, without control characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_oauth_scopes(scopes: &[String]) -> Result<(), A2aError> {
    for scope in scopes {
        if scope.trim().is_empty()
            || scope
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(A2aError::invalid_field(
                "scopes",
                "OAuth2 scopes must not be empty or contain whitespace/control characters",
            ));
        }
    }
    Ok(())
}

fn validate_oauth_redirect_uri(raw: &str) -> Result<(), A2aError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 || trimmed.chars().any(char::is_control) {
        return Err(A2aError::invalid_field(
            "redirect_uri",
            "OAuth2 redirect_uri must be non-empty without control characters",
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        A2aError::invalid_field(
            "redirect_uri",
            format!("invalid OAuth2 redirect_uri: {err}"),
        )
    })?;
    if parsed.fragment().is_some() {
        return Err(A2aError::invalid_field(
            "redirect_uri",
            "OAuth2 redirect_uri must not contain a `#fragment` (RFC 6749 Section 3.1.2)",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(A2aError::invalid_field(
            "redirect_uri",
            "OAuth2 redirect_uri must not contain embedded userinfo credentials",
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err(A2aError::invalid_field(
                    "redirect_uri",
                    "https redirect_uri must contain a host",
                ));
            }
            Ok(())
        }
        "http" => {
            let is_loopback = match parsed.host() {
                Some(Host::Ipv4(v4)) => v4.is_loopback(),
                Some(Host::Ipv6(v6)) => v6.is_loopback() && v6.to_ipv4_mapped().is_none(),
                Some(Host::Domain(dom)) => dom.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if !is_loopback {
                return Err(A2aError::invalid_field(
                    "redirect_uri",
                    "plaintext http redirect_uri is only permitted for loopback callbacks (RFC 8252 Section 7.3)",
                ));
            }
            Ok(())
        }
        other => Err(A2aError::invalid_field(
            "redirect_uri",
            format!("disallowed OAuth2 redirect_uri scheme `{other}`"),
        )),
    }
}

fn encode_form_urlencoded(pairs: &[(&str, Zeroizing<String>)]) -> Zeroizing<String> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, val) in pairs {
        serializer.append_pair(key, val.as_str());
    }
    Zeroizing::new(serializer.finish())
}
