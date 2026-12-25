//! Inbound server authentication (`InboundAuthenticator`) with constant-time secret verification
//! (`subtle`) for API Keys, Bearer tokens, HTTP Basic, mTLS client certificates, composite chains,
//! and explicit opt-in anonymous access.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::SocketAddr,
    sync::Arc,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, header};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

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

/// Constant-time string comparison via SHA-256 digest + `subtle::ConstantTimeEq` without
/// short-circuiting on length mismatches or leaking secret content/length via timing.
pub fn constant_time_eq_str(lhs: &str, rhs: &str) -> bool {
    let lhs_digest: [u8; 32] = Sha256::digest(lhs.as_bytes()).into();
    let rhs_digest: [u8; 32] = Sha256::digest(rhs.as_bytes()).into();
    let digest_eq = lhs_digest.ct_eq(&rhs_digest);
    let len_eq = (lhs.len() as u64).ct_eq(&(rhs.len() as u64));
    bool::from(digest_eq & len_eq)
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

    fn extract_key(&self, ctx: &AuthContext<'_>) -> Result<Option<Zeroizing<String>>, A2aError> {
        match self.location {
            ApiKeyLocation::Header => {
                let Some(hdr) = self.header_name.as_ref() else {
                    return Ok(None);
                };
                let mut found: Option<Zeroizing<String>> = None;
                for val in ctx.headers.get_all(hdr) {
                    if found.is_some() {
                        return Err(A2aError::Unauthenticated {
                            message: format!("duplicate API key header `{}` rejected", self.name),
                            challenge: self.www_authenticate_challenge(),
                        });
                    }
                    let Ok(text) = val.to_str() else {
                        return Err(A2aError::Unauthenticated {
                            message: "API key header contains non-ASCII bytes".to_owned(),
                            challenge: self.www_authenticate_challenge(),
                        });
                    };
                    found = Some(Zeroizing::new(text.trim().to_owned()));
                }
                Ok(found)
            }
            ApiKeyLocation::Query => {
                let Some(query) = ctx.query else {
                    return Ok(None);
                };
                let mut found: Option<Zeroizing<String>> = None;
                for (key, val) in url::form_urlencoded::parse(query.as_bytes()) {
                    if key == self.name {
                        if found.is_some() {
                            return Err(A2aError::Unauthenticated {
                                message: format!(
                                    "duplicate API key query parameter `{}` rejected",
                                    self.name
                                ),
                                challenge: self.www_authenticate_challenge(),
                            });
                        }
                        found = Some(Zeroizing::new(val.into_owned()));
                    }
                }
                Ok(found)
            }
            ApiKeyLocation::Cookie => {
                // RFC 9113 Section 8.2.3: HTTP/2 may split cookies across multiple Cookie header
                // fields; scan all of them and reject duplicate keys of the same API key name.
                let mut found: Option<Zeroizing<String>> = None;
                for raw_hdr in ctx.headers.get_all(header::COOKIE) {
                    let Ok(raw_cookie) = raw_hdr.to_str() else {
                        return Err(A2aError::Unauthenticated {
                            message: "Cookie header contains non-ASCII bytes".to_owned(),
                            challenge: self.www_authenticate_challenge(),
                        });
                    };
                    for pair in raw_cookie.split(';') {
                        if let Some((key, val)) = pair.trim().split_once('=') {
                            if key.trim() == self.name {
                                if found.is_some() {
                                    return Err(A2aError::Unauthenticated {
                                        message: format!(
                                            "duplicate API key cookie `{}` rejected",
                                            self.name
                                        ),
                                        challenge: self.www_authenticate_challenge(),
                                    });
                                }
                                found = Some(Zeroizing::new(val.trim().to_owned()));
                            }
                        }
                    }
                }
                Ok(found)
            }
        }
    }
}

#[async_trait]
impl InboundAuthenticator for ApiKeyAuthenticator {
    async fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        let Some(provided) = self.extract_key(ctx)? else {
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
            if constant_time_eq_str(provided.as_str(), expected.expose_secret()) {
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
        let token = extract_bearer_token(ctx.headers)
            .map_err(|err| A2aError::Unauthenticated {
                message: err.public_message(),
                challenge: self.www_authenticate_challenge(),
            })?
            .ok_or_else(|| A2aError::Unauthenticated {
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
        let auth_val = extract_single_authorization_header(ctx.headers)?.ok_or_else(|| {
            A2aError::Unauthenticated {
                message: "missing HTTP Basic credentials".to_owned(),
                challenge: self.www_authenticate_challenge(),
            }
        })?;

        let Some(encoded) = strip_auth_scheme(auth_val, "Basic") else {
            return Err(A2aError::Unauthenticated {
                message: "Authorization header does not use Basic scheme".to_owned(),
                challenge: self.www_authenticate_challenge(),
            });
        };

        let decoded =
            Zeroizing::new(
                STANDARD
                    .decode(encoded)
                    .map_err(|_| A2aError::Unauthenticated {
                        message: "malformed base64 in HTTP Basic credentials".to_owned(),
                        challenge: self.www_authenticate_challenge(),
                    })?,
            );
        let text = Zeroizing::new(String::from_utf8(decoded.to_vec()).map_err(|_| {
            A2aError::Unauthenticated {
                message: "HTTP Basic credentials are not valid UTF-8".to_owned(),
                challenge: self.www_authenticate_challenge(),
            }
        })?);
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

/// Typed X.509 certificate attribute selector for [`MtlsAuthenticator`], preventing cross-attribute
/// impersonation (e.g. a CA-signed CN spoofing a SHA-256 fingerprint or SPIFFE URI SAN).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MtlsMatchRule {
    /// Match exact lowercase SHA-256 hex digest of the DER leaf certificate.
    Sha256Fingerprint(String),
    /// Match exact X.509 URI SAN (e.g. SPIFFE ID `spiffe://...`).
    UriSan(String),
    /// Match exact normalized lowercase X.509 DNS SAN.
    DnsSan(String),
    /// Match exact Subject Common Name (`CN`).
    CommonName(String),
}

/// Mutual TLS (mTLS) client certificate authenticator extracting caller identity from the verified
/// TLS peer certificate with typed allowlist matching and certificate revocation checks.
#[derive(Debug, Clone, Default)]
pub struct MtlsAuthenticator {
    allowlist: HashMap<MtlsMatchRule, CallerIdentity>,
    revoked_fingerprints: HashSet<String>,
    revoked_serials: HashSet<String>,
    default_tenant: Option<TenantId>,
    default_scopes: Vec<String>,
}

impl MtlsAuthenticator {
    /// Accept any non-revoked client certificate verified by the server's trusted CA bundle.
    pub fn any_verified_client() -> Self {
        Self::default()
    }

    /// Bind a default tenant for CA-verified client certificates not matched in `allowlist`.
    pub fn with_default_tenant(mut self, tenant: TenantId) -> Self {
        self.default_tenant = Some(tenant);
        self
    }

    /// Restrict authentication using an explicitly typed [`MtlsMatchRule`].
    pub fn with_allowed_rule(mut self, rule: MtlsMatchRule, identity: CallerIdentity) -> Self {
        let normalized = match rule {
            MtlsMatchRule::Sha256Fingerprint(fp) => {
                MtlsMatchRule::Sha256Fingerprint(fp.trim().to_ascii_lowercase())
            }
            MtlsMatchRule::DnsSan(dns) => MtlsMatchRule::DnsSan(dns.trim().to_ascii_lowercase()),
            other => other,
        };
        self.allowlist.insert(normalized, identity);
        self
    }

    /// Allow a client certificate matching exact DER SHA-256 hex fingerprint.
    pub fn with_allowed_fingerprint(
        self,
        sha256_hex: impl Into<String>,
        identity: CallerIdentity,
    ) -> Self {
        self.with_allowed_rule(
            MtlsMatchRule::Sha256Fingerprint(sha256_hex.into()),
            identity,
        )
    }

    /// Allow a client certificate carrying an exact URI SAN (e.g. SPIFFE ID).
    pub fn with_allowed_uri_san(
        self,
        uri_san: impl Into<String>,
        identity: CallerIdentity,
    ) -> Self {
        self.with_allowed_rule(MtlsMatchRule::UriSan(uri_san.into()), identity)
    }

    /// Allow a client certificate carrying an exact DNS SAN.
    pub fn with_allowed_dns_san(
        self,
        dns_san: impl Into<String>,
        identity: CallerIdentity,
    ) -> Self {
        self.with_allowed_rule(MtlsMatchRule::DnsSan(dns_san.into()), identity)
    }

    /// Allow a client certificate carrying an exact Subject Common Name (`CN`).
    pub fn with_allowed_common_name(
        self,
        common_name: impl Into<String>,
        identity: CallerIdentity,
    ) -> Self {
        self.with_allowed_rule(MtlsMatchRule::CommonName(common_name.into()), identity)
    }

    /// Revoke a client certificate by lowercase SHA-256 hex fingerprint.
    pub fn with_revoked_fingerprint(mut self, sha256_hex: impl Into<String>) -> Self {
        self.revoked_fingerprints
            .insert(sha256_hex.into().trim().to_ascii_lowercase());
        self
    }

    /// Revoke a client certificate by lowercase hex serial number.
    pub fn with_revoked_serial(mut self, serial_hex: impl Into<String>) -> Self {
        self.revoked_serials
            .insert(serial_hex.into().trim().to_ascii_lowercase());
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

        if self.revoked_fingerprints.contains(&cert.sha256_fingerprint)
            || self.revoked_serials.contains(&cert.serial_hex)
        {
            return Err(A2aError::Unauthenticated {
                message: "mTLS client certificate has been revoked".to_owned(),
                challenge: None,
            });
        }

        if !self.allowlist.is_empty() {
            if let Some(id) = self.allowlist.get(&MtlsMatchRule::Sha256Fingerprint(
                cert.sha256_fingerprint.clone(),
            )) {
                return Ok(id.clone());
            }
            for uri in &cert.uri_sans {
                if let Some(id) = self.allowlist.get(&MtlsMatchRule::UriSan(uri.clone())) {
                    return Ok(id.clone());
                }
            }
            for dns in &cert.dns_sans {
                if let Some(id) = self
                    .allowlist
                    .get(&MtlsMatchRule::DnsSan(dns.to_ascii_lowercase()))
                {
                    return Ok(id.clone());
                }
            }
            if let Some(cn) = &cert.common_name {
                if let Some(id) = self.allowlist.get(&MtlsMatchRule::CommonName(cn.clone())) {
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
        // Assign a fresh per-request ephemeral principal so anonymous callers never share a
        // single task/idempotency/push-config bucket.
        let ephemeral = format!("{}:{}", self.principal, uuid::Uuid::new_v4());
        CallerIdentity::new(
            ephemeral,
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

pub(crate) fn extract_single_authorization_header(
    headers: &HeaderMap,
) -> Result<Option<&str>, A2aError> {
    let mut found: Option<&str> = None;
    for val in headers.get_all(header::AUTHORIZATION) {
        if found.is_some() {
            return Err(A2aError::Unauthenticated {
                message: "duplicate Authorization headers are forbidden".to_owned(),
                challenge: None,
            });
        }
        let text = val.to_str().map_err(|_| A2aError::Unauthenticated {
            message: "Authorization header contains non-ASCII bytes".to_owned(),
            challenge: None,
        })?;
        found = Some(text);
    }
    Ok(found)
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<&str>, A2aError> {
    let Some(raw) = extract_single_authorization_header(headers)? else {
        return Ok(None);
    };
    Ok(strip_auth_scheme(raw, "Bearer"))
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
