//! Outbound client authentication: API Key (`header`/`query`/`cookie`), HTTP `Bearer`/`Basic`,
//! OAuth 2.0 Client Credentials, Authorization Code + PKCE (RFC 7636), Device Code Flow
//! (RFC 8628), OIDC / RFC 8414 Discovery, and `oms-security-runtime` secret redaction.
//!
//! # Security Guarantees
//!
//! - Every secret material container uses [`SecretString`] (`ZeroizeOnDrop`) and custom `Debug`
//!   formatters emitting `"<REDACTED>"`.
//! - Transient credential buffers are wrapped in `Zeroizing` and scrubbed on drop.
//! - Query API keys are NEVER placed into error strings or debug outputs.
//! - Sensitive header names are tracked alongside every authenticated request so cross-origin
//!   redirects strip credentials fail-closed.

use std::{fmt, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, header};
use oms_contracts::SecretHandleId;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

pub use crate::auth::oauth::{
    AuthorizationCodeConfig, AuthorizationRequestBundle, DeviceAuthorizationResponse,
    MAX_DEVICE_POLL_ATTEMPTS, MAX_DEVICE_POLL_DURATION, OAuth2ClientCredentialsProvider,
    OAuthServerMetadata, OAuthTokenResponse, PkceChallenge, build_authorization_code_pkce_request,
    discover_oauth_metadata, exchange_authorization_code, exchange_refresh_token,
    poll_device_token, start_device_authorization,
};
use crate::{
    error::A2aError,
    model::{SecretString, ids::redact_url_for_debug},
    transport::PinnedHttpClient,
};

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
                        let cookie_pair =
                            Zeroizing::new(format!("{name}={}", value.expose_secret()));
                        let combined = Zeroizing::new(
                            match headers
                                .get(header::COOKIE)
                                .and_then(|val| val.to_str().ok())
                            {
                                Some(existing) if !existing.is_empty() => {
                                    format!("{existing}; {}", cookie_pair.as_str())
                                }
                                _ => cookie_pair.as_str().to_owned(),
                            },
                        );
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
                let raw_val = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth.token", "invalid Bearer token characters")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::HttpBasic { username, password } => {
                applied.secrets_to_scrub.push(password.clone());
                let combined = Zeroizing::new(format!("{username}:{}", password.expose_secret()));
                let encoded = SecretString::new(STANDARD.encode(combined.as_bytes()));
                applied.secrets_to_scrub.push(encoded.clone());
                let raw_val = Zeroizing::new(format!("Basic {}", encoded.expose_secret()));
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth", "invalid HTTP Basic credentials")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::OAuth2ClientCredentials(provider) => {
                let token = provider.access_token(client).await?;
                applied.secrets_to_scrub.push(token.clone());
                let raw_val = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
                let header_val = HeaderValue::from_str(&raw_val).map_err(|_| {
                    A2aError::invalid_field("auth.token", "OAuth2 server returned invalid token")
                })?;
                headers.insert(header::AUTHORIZATION, header_val);
                applied.sensitive_headers.push(header::AUTHORIZATION);
            }
            Self::BrokeredHeader(cred) => {
                applied.secrets_to_scrub.push(cred.secret_value.clone());
                let raw_val = Zeroizing::new(match &cred.prefix {
                    Some(prefix) => format!("{prefix}{}", cred.secret_value.expose_secret()),
                    None => cred.secret_value.expose_secret().to_owned(),
                });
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
