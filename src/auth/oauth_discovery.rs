//! OIDC Discovery 1.0 §4.3 / RFC 8414 §3.3 metadata discovery with issuer match enforcement and
//! caching OAuth 2.0 Client Credentials token provider.

use std::{
    fmt,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, header};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    auth::oauth::{post_oauth_token_form, validate_oauth_client_id, validate_oauth_scopes},
    error::A2aError,
    model::{SecretString, ids::redact_url_for_debug},
    net_policy::{RedirectMode, UrlPurpose},
    transport::{PinnedHttpClient, TransportRequest},
};

/// Minimum early refresh window before cached OAuth access token expiry.
const TOKEN_REFRESH_SKEW: Duration = Duration::from_secs(30);

/// Maximum lifetime accepted for cached OAuth access tokens (24 hours).
const MAX_CACHED_TOKEN_TTL_SECS: u64 = 86_400;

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
/// RFC 8414 (`/.well-known/oauth-authorization-server`) metadata document, strictly enforcing
/// OIDC Discovery 1.0 §4.3 / RFC 8414 §3.3 issuer matching to prevent OAuth mix-up attacks.
pub async fn discover_oauth_metadata(
    client: &PinnedHttpClient,
    metadata_url: &str,
) -> Result<OAuthServerMetadata, A2aError> {
    let policy = client.net_policy();
    let parsed_metadata_url =
        policy.validate_url_syntax(metadata_url, UrlPurpose::OAuthMetadata)?;
    let expected_issuer = derive_expected_issuer(&parsed_metadata_url)?;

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

    // Validate `metadata.issuer`: must satisfy NetPolicy, contain no query/fragment/userinfo, and
    // match the expected issuer derived from `metadata_url` per OIDC Discovery §4.3 / RFC 8414 §3.3.
    let parsed_issuer = policy.validate_url_syntax(&metadata.issuer, UrlPurpose::OAuthMetadata)?;
    if parsed_issuer.query().is_some() || parsed_issuer.fragment().is_some() {
        return Err(A2aError::invalid_field(
            "issuer",
            "OAuth/OIDC discovery metadata `issuer` must not contain query or fragment components",
        ));
    }
    if metadata.issuer != expected_issuer {
        return Err(A2aError::invalid_field(
            "issuer",
            format!(
                "OAuth/OIDC discovery `issuer` mismatch (expected `{expected_issuer}`, got `{}`)",
                redact_url_for_debug(&metadata.issuer)
            ),
        ));
    }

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

fn derive_expected_issuer(metadata_url: &Url) -> Result<String, A2aError> {
    if metadata_url.query().is_some() || metadata_url.fragment().is_some() {
        return Err(A2aError::invalid_field(
            "url",
            "OAuth/OIDC discovery metadata URL must not contain query or fragment components",
        ));
    }
    let path = metadata_url.path();
    let issuer_path = if let Some(prefix) = path.strip_suffix("/.well-known/openid-configuration") {
        prefix
    } else if let Some(prefix) = path.strip_suffix("/.well-known/oauth-authorization-server") {
        prefix
    } else if let Some(rest) = path.strip_prefix("/.well-known/oauth-authorization-server/") {
        return format_issuer_origin_and_path(metadata_url, &format!("/{rest}"));
    } else if let Some(rest) = path.strip_prefix("/.well-known/openid-configuration/") {
        return format_issuer_origin_and_path(metadata_url, &format!("/{rest}"));
    } else {
        return Err(A2aError::invalid_field(
            "url",
            "OAuth/OIDC discovery URL must use a standard `/.well-known/openid-configuration` or `/.well-known/oauth-authorization-server` path",
        ));
    };
    format_issuer_origin_and_path(metadata_url, issuer_path)
}

fn format_issuer_origin_and_path(
    metadata_url: &Url,
    issuer_path: &str,
) -> Result<String, A2aError> {
    let host = metadata_url
        .host_str()
        .ok_or_else(|| A2aError::invalid_field("url", "OAuth/OIDC metadata URL missing host"))?;
    let mut out = format!("{}://{host}", metadata_url.scheme());
    if let Some(port) = metadata_url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    let trimmed = issuer_path.trim_end_matches('/');
    if !trimmed.is_empty() {
        out.push_str(trimmed);
    }
    Ok(out)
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

    /// Borrow the configured OAuth 2.0 token endpoint URL.
    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    /// Obtain a valid access token, refreshing through `client` when empty or near expiry.
    pub async fn access_token(&self, client: &PinnedHttpClient) -> Result<SecretString, A2aError> {
        validate_oauth_client_id(&self.client_id)?;
        validate_oauth_scopes(&self.scopes)?;
        if self.client_secret.expose_secret().is_empty() {
            return Err(A2aError::invalid_field(
                "client_secret",
                "OAuth2 client_credentials requires a non-empty client_secret",
            ));
        }

        let mut guard = self.cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if Instant::now() < cached.expires_at {
                return Ok(cached.access_token.clone());
            }
        }

        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            (
                "grant_type",
                Zeroizing::new("client_credentials".to_owned()),
            ),
            ("client_id", Zeroizing::new(self.client_id.clone())),
            (
                "client_secret",
                Zeroizing::new(self.client_secret.expose_secret().to_owned()),
            ),
        ];
        if !self.scopes.is_empty() {
            form.push(("scope", Zeroizing::new(self.scopes.join(" "))));
        }
        let secrets = [&self.client_secret];
        let resp = post_oauth_token_form(client, &self.token_url, &form, &secrets).await?;

        if !resp.token_type.eq_ignore_ascii_case("bearer") {
            return Err(A2aError::invalid_agent_response(format!(
                "OAuth2 server returned unsupported token_type `{}` (expected Bearer)",
                resp.token_type
            )));
        }

        let token = resp.access_token.clone();
        if let Some(raw_ttl) = resp.expires_in {
            if raw_ttl == 0 {
                return Err(A2aError::invalid_agent_response(
                    "OAuth2 server returned already-expired access token (expires_in=0)",
                ));
            }
            let clamped = raw_ttl.min(MAX_CACHED_TOKEN_TTL_SECS);
            if clamped > TOKEN_REFRESH_SKEW.as_secs() {
                let effective_ttl = Duration::from_secs(clamped).saturating_sub(TOKEN_REFRESH_SKEW);
                if let Some(expires_at) = Instant::now().checked_add(effective_ttl) {
                    *guard = Some(CachedToken {
                        access_token: token.clone(),
                        expires_at,
                    });
                }
            }
        } else {
            let effective_ttl = Duration::from_secs(300).saturating_sub(TOKEN_REFRESH_SKEW);
            if let Some(expires_at) = Instant::now().checked_add(effective_ttl) {
                *guard = Some(CachedToken {
                    access_token: token.clone(),
                    expires_at,
                });
            }
        }
        Ok(token)
    }
}
