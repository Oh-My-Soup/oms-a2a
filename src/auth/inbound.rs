//! Inbound server authentication (`InboundAuthenticator`) with constant-time secret verification
//! (`subtle`) for API Keys, Bearer tokens, HTTP Basic, mTLS client certificates, composite chains,
//! and explicit opt-in anonymous access.

use std::{collections::HashMap, fmt, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, header};
use subtle::ConstantTimeEq as _;

use crate::{
    auth::{outbound::ApiKeyLocation, tls::ClientCertIdentity},
    error::A2aError,
    model::{SecretString, TenantId},
    runtime::CallerIdentity,
};

/// Authentication context extracted from an incoming HTTP/1.1 or HTTP/2 request.
#[derive(Debug, Clone, Copy)]
pub struct AuthContext<'a> {
    /// Incoming HTTP headers (or HTTP/2 gRPC metadata headers).
    pub headers: &'a HeaderMap,
    /// Raw query string (without leading `?`), if present.
    pub query: Option<&'a str>,
    /// Verified mTLS peer client certificate identity, if presented during TLS handshake.
    pub client_cert: Option<&'a ClientCertIdentity>,
    /// Peer remote socket address.
    pub remote_addr: SocketAddr,
}

/// Pluggable inbound authentication trait returning a fail-closed [`CallerIdentity`].
#[async_trait]
pub trait InboundAuthenticator: Send + Sync + 'static {
    /// Authenticate an incoming request and return its bound [`CallerIdentity`].
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError>;

    /// Optional `WWW-Authenticate` challenge header emitted on `401 Unauthorized` responses.
    fn www_authenticate_challenge(&self) -> Option<String> {
        None
    }
}

/// Constant-time string comparison via `subtle::ConstantTimeEq` without leaking secret content.
pub fn constant_time_eq_str(lhs: &str, rhs: &str) -> bool {
    let lhs_bytes = lhs.as_bytes();
    let rhs_bytes = rhs.as_bytes();
    if lhs_bytes.len() != rhs_bytes.len() {
        return false;
    }
    bool::from(lhs_bytes.ct_eq(rhs_bytes))
}

/// Constant-time API key authenticator supporting `header`, `query`, and `cookie` locations.
pub struct ApiKeyAuthenticator {
    location: ApiKeyLocation,
    name: String,
    header_name: Option<HeaderName>,
    entries: Vec<(SecretString, CallerIdentity)>,
}

impl fmt::Debug for ApiKeyAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiKeyAuthenticator")
            .field("location", &self.location)
            .field("name", &self.name)
            .field("key_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl ApiKeyAuthenticator {
    /// Create a new API key authenticator at `location` and parameter/header `name`.
    pub fn new(location: ApiKeyLocation, name: impl Into<String>) -> Result<Self, A2aError> {
        let name_str = name.into();
        if name_str.trim().is_empty() {
            return Err(A2aError::invalid_field(
                "name",
                "API key name must not be empty",
            ));
        }
        let header_name = if location == ApiKeyLocation::Header {
            Some(HeaderName::from_bytes(name_str.as_bytes()).map_err(|_| {
                A2aError::invalid_field("name", "invalid HTTP header name for API key")
            })?)
        } else {
            None
        };
        Ok(Self {
            location,
            name: name_str,
            header_name,
            entries: Vec::new(),
        })
    }

    /// Register an API key bound to `identity`.
    pub fn with_key(mut self, api_key: SecretString, identity: CallerIdentity) -> Self {
        self.entries.push((api_key, identity));
        self
    }

    fn extract_key(&self, ctx: &AuthContext<'_>) -> Option<String> {
        match self.location {
            ApiKeyLocation::Header => self
                .header_name
                .as_ref()
                .and_then(|hdr| ctx.headers.get(hdr))
                .and_then(|val| val.to_str().ok())
                .map(|val| val.trim().to_owned()),
            ApiKeyLocation::Query => {
                let query = ctx.query?;
                for (key, val) in url::form_urlencoded::parse(query.as_bytes()) {
                    if key == self.name {
                        return Some(val.into_owned());
                    }
                }
                None
            }
            ApiKeyLocation::Cookie => {
                let raw_cookie = ctx.headers.get(header::COOKIE)?.to_str().ok()?;
                for pair in raw_cookie.split(';') {
                    if let Some((key, val)) = pair.trim().split_once('=') {
                        if key.trim() == self.name {
                            return Some(val.trim().to_owned());
                        }
                    }
                }
                None
            }
        }
    }
}

#[async_trait]
impl InboundAuthenticator for ApiKeyAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let Some(provided) = self.extract_key(ctx) else {
            return Err(A2aError::Unauthenticated {
                message: format!(
                    "missing API key in {} `{}`",
                    location_label(self.location),
                    self.name
                ),
                challenge: self.www_authenticate_challenge(),
            });
        };

        let mut matched: Option<CallerIdentity> = None;
        for (expected, identity) in &self.entries {
            if constant_time_eq_str(&provided, expected.expose_secret()) {
                matched = Some(identity.clone());
            }
        }
        matched.ok_or_else(|| A2aError::Unauthenticated {
            message: "invalid API key".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })
    }

    fn www_authenticate_challenge(&self) -> Option<String> {
        Some(format!("ApiKey realm=\"a2a\", name=\"{}\"", self.name))
    }
}

fn location_label(location: ApiKeyLocation) -> &'static str {
    match location {
        ApiKeyLocation::Header => "header",
        ApiKeyLocation::Query => "query",
        ApiKeyLocation::Cookie => "cookie",
    }
}

/// Constant-time static HTTP Bearer token map authenticator.
pub struct BearerTokenAuthenticator {
    realm: String,
    tokens: Vec<(SecretString, CallerIdentity)>,
}

impl fmt::Debug for BearerTokenAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BearerTokenAuthenticator")
            .field("realm", &self.realm)
            .field("token_count", &self.tokens.len())
            .finish()
    }
}

impl Default for BearerTokenAuthenticator {
    fn default() -> Self {
        Self::new("a2a")
    }
}

impl BearerTokenAuthenticator {
    /// Construct a new Bearer token map authenticator with the given `WWW-Authenticate` realm.
    pub fn new(realm: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            tokens: Vec::new(),
        }
    }

    /// Register a static Bearer token mapped to `identity`.
    pub fn with_token(mut self, token: SecretString, identity: CallerIdentity) -> Self {
        self.tokens.push((token, identity));
        self
    }
}

#[async_trait]
impl InboundAuthenticator for BearerTokenAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let token = extract_bearer_token(ctx.headers).ok_or_else(|| A2aError::Unauthenticated {
            message: "missing HTTP Bearer token".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })?;

        let mut matched: Option<CallerIdentity> = None;
        for (expected, identity) in &self.tokens {
            if constant_time_eq_str(token, expected.expose_secret()) {
                matched = Some(identity.clone());
            }
        }
        matched.ok_or_else(|| A2aError::Unauthenticated {
            message: "invalid HTTP Bearer token".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })
    }

    fn www_authenticate_challenge(&self) -> Option<String> {
        Some(format!("Bearer realm=\"{}\"", self.realm))
    }
}

/// Constant-time HTTP Basic authenticator (`Authorization: Basic <base64(user:pass)>`).
pub struct BasicAuthAuthenticator {
    realm: String,
    users: Vec<(String, SecretString, CallerIdentity)>,
}

impl fmt::Debug for BasicAuthAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BasicAuthAuthenticator")
            .field("realm", &self.realm)
            .field("user_count", &self.users.len())
            .finish()
    }
}

impl BasicAuthAuthenticator {
    /// Construct a new HTTP Basic authenticator with the given `WWW-Authenticate` realm.
    pub fn new(realm: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            users: Vec::new(),
        }
    }

    /// Register a `(username, password)` pair bound to `identity`.
    pub fn with_user(
        mut self,
        username: impl Into<String>,
        password: SecretString,
        identity: CallerIdentity,
    ) -> Self {
        self.users.push((username.into(), password, identity));
        self
    }
}

#[async_trait]
impl InboundAuthenticator for BasicAuthAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let Some(auth_val) = ctx
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|val| val.to_str().ok())
        else {
            return Err(A2aError::Unauthenticated {
                message: "missing HTTP Basic credentials".to_owned(),
                challenge: self.www_authenticate_challenge(),
            });
        };

        let Some(encoded) = strip_auth_scheme(auth_val, "Basic") else {
            return Err(A2aError::Unauthenticated {
                message: "Authorization header does not use Basic scheme".to_owned(),
                challenge: self.www_authenticate_challenge(),
            });
        };

        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| A2aError::Unauthenticated {
                message: "malformed base64 in HTTP Basic credentials".to_owned(),
                challenge: self.www_authenticate_challenge(),
            })?;
        let text = String::from_utf8(decoded).map_err(|_| A2aError::Unauthenticated {
            message: "HTTP Basic credentials are not valid UTF-8".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })?;
        let Some((provided_user, provided_pass)) = text.split_once(':') else {
            return Err(A2aError::Unauthenticated {
                message: "HTTP Basic credentials missing `:` separator".to_owned(),
                challenge: self.www_authenticate_challenge(),
            });
        };

        let mut matched: Option<CallerIdentity> = None;
        for (expected_user, expected_pass, identity) in &self.users {
            let user_ok = constant_time_eq_str(provided_user, expected_user);
            let pass_ok = constant_time_eq_str(provided_pass, expected_pass.expose_secret());
            if user_ok && pass_ok {
                matched = Some(identity.clone());
            }
        }
        matched.ok_or_else(|| A2aError::Unauthenticated {
            message: "invalid HTTP Basic username or password".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })
    }

    fn www_authenticate_challenge(&self) -> Option<String> {
        Some(format!("Basic realm=\"{}\"", self.realm))
    }
}

/// Mutual TLS (mTLS) client certificate authenticator extracting caller identity from the verified
/// TLS peer certificate.
#[derive(Debug, Clone, Default)]
pub struct MtlsAuthenticator {
    allowlist: HashMap<String, CallerIdentity>,
    default_tenant: Option<TenantId>,
    default_scopes: Vec<String>,
}

impl MtlsAuthenticator {
    /// Accept any client certificate verified by the server's trusted CA bundle.
    pub fn any_verified_client() -> Self {
        Self::default()
    }

    /// Bind a default tenant for CA-verified client certificates not matched in `allowlist`.
    pub fn with_default_tenant(mut self, tenant: TenantId) -> Self {
        self.default_tenant = Some(tenant);
        self
    }

    /// Restrict authentication to explicitly mapped certificate identities (CN, DNS SAN, URI SAN,
    /// or SHA-256 fingerprint).
    pub fn with_allowed_cert(
        mut self,
        match_key: impl Into<String>,
        identity: CallerIdentity,
    ) -> Self {
        self.allowlist.insert(match_key.into(), identity);
        self
    }
}

#[async_trait]
impl InboundAuthenticator for MtlsAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let Some(cert) = ctx.client_cert else {
            return Err(A2aError::Unauthenticated {
                message: "mTLS client certificate is required".to_owned(),
                challenge: None,
            });
        };

        if !self.allowlist.is_empty() {
            if let Some(id) = self.allowlist.get(&cert.sha256_fingerprint) {
                return Ok(id.clone());
            }
            for uri in &cert.uri_sans {
                if let Some(id) = self.allowlist.get(uri) {
                    return Ok(id.clone());
                }
            }
            for dns in &cert.dns_sans {
                if let Some(id) = self.allowlist.get(dns) {
                    return Ok(id.clone());
                }
            }
            if let Some(cn) = &cert.common_name {
                if let Some(id) = self.allowlist.get(cn) {
                    return Ok(id.clone());
                }
            }
            return Err(A2aError::PermissionDenied {
                message: "mTLS client certificate is not in the authorized identity allowlist"
                    .to_owned(),
                required_scope: None,
            });
        }

        CallerIdentity::new(
            cert.canonical_principal(),
            self.default_tenant.clone(),
            self.default_scopes.clone(),
            "mTLS",
        )
    }
}

/// Composite authenticator evaluating multiple authenticators in order and failing closed when
/// none succeed.
pub struct CompositeAuthenticator {
    authenticators: Vec<Arc<dyn InboundAuthenticator>>,
}

impl fmt::Debug for CompositeAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompositeAuthenticator")
            .field("count", &self.authenticators.len())
            .finish()
    }
}

impl CompositeAuthenticator {
    /// Construct a composite authenticator from an ordered list of authenticators.
    pub fn new(authenticators: Vec<Arc<dyn InboundAuthenticator>>) -> Self {
        Self { authenticators }
    }
}

#[async_trait]
impl InboundAuthenticator for CompositeAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        for auth in &self.authenticators {
            match auth.authenticate(ctx).await {
                Ok(identity) => return Ok(identity),
                Err(A2aError::PermissionDenied { .. }) => {
                    return Err(A2aError::PermissionDenied {
                        message: "caller lacks required permissions".to_owned(),
                        required_scope: None,
                    });
                }
                Err(_) => {}
            }
        }
        Err(A2aError::Unauthenticated {
            message: "request authentication failed across all configured schemes".to_owned(),
            challenge: self.www_authenticate_challenge(),
        })
    }

    fn www_authenticate_challenge(&self) -> Option<String> {
        let challenges: Vec<String> = self
            .authenticators
            .iter()
            .filter_map(|auth| auth.www_authenticate_challenge())
            .collect();
        if challenges.is_empty() {
            None
        } else {
            Some(challenges.join(", "))
        }
    }
}

/// Explicit opt-in anonymous authenticator for public development/testing endpoints.
///
/// Marks callers with `auth_scheme = "anonymous"`. Section 13.3 Extended Agent Card access
/// control explicitly rejects anonymous callers with `401 Unauthenticated`.
#[derive(Debug, Clone)]
pub struct AnonymousAuthenticator {
    principal: String,
    tenant: Option<TenantId>,
}

impl Default for AnonymousAuthenticator {
    fn default() -> Self {
        Self {
            principal: "anonymous".to_owned(),
            tenant: None,
        }
    }
}

impl AnonymousAuthenticator {
    /// Bind an explicit tenant to anonymous callers (for single-tenant test servers).
    pub fn with_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = Some(tenant);
        self
    }
}

#[async_trait]
impl InboundAuthenticator for AnonymousAuthenticator {
    async fn authenticate(&self, _ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        CallerIdentity::new(
            self.principal.clone(),
            self.tenant.clone(),
            std::iter::empty::<String>(),
            "anonymous",
        )
    }
}

/// Returns `true` if `caller` authenticated via a real scheme (not `"anonymous"`).
pub fn is_authenticated_caller(caller: &CallerIdentity) -> bool {
    !caller.auth_scheme().eq_ignore_ascii_case("anonymous")
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    strip_auth_scheme(raw, "Bearer")
}

pub(crate) fn strip_auth_scheme<'a>(
    header_value: &'a str,
    expected_scheme: &str,
) -> Option<&'a str> {
    let trimmed = header_value.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case(expected_scheme) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}
