//! Outbound client authentication, OAuth 2.0 / OIDC flows, inbound server authenticators with
//! constant-time verification (`subtle`), JWT/JWKS verification, TLS 1.3 / mTLS configuration,
//! and per-caller token-bucket rate limiting.

pub mod inbound;
pub mod jwt;
pub mod oauth;
pub(crate) mod oauth_discovery;
pub mod outbound;
pub mod tls;

pub use inbound::{
    AnonymousAuthenticator, ApiKeyAuthenticator, AuthContext, BasicAuthAuthenticator,
    BearerTokenAuthenticator, CompositeAuthenticator, InboundAuthenticator, MtlsAuthenticator,
    MtlsMatchRule, constant_time_eq_str, is_authenticated_caller,
};
pub use jwt::{
    DEFAULT_JWKS_REFRESH_COOLDOWN, DEFAULT_MAX_RATE_LIMIT_BUCKETS, JwtAuthenticator,
    JwtValidationConfig, MAX_JWT_BYTES, RemoteJwksSource, TokenBucketRateLimiter, sign_compact_jwt,
};
pub use outbound::{
    ApiKeyLocation, AppliedOutboundAuth, AuthorizationCodeConfig, AuthorizationRequestBundle,
    BrokeredHeaderCredential, DeviceAuthorizationResponse, MAX_DEVICE_POLL_ATTEMPTS,
    MAX_DEVICE_POLL_DURATION, OAuth2ClientCredentialsProvider, OAuthServerMetadata,
    OAuthTokenResponse, OutboundAuth, PkceChallenge, build_authorization_code_pkce_request,
    discover_oauth_metadata, exchange_authorization_code, exchange_refresh_token,
    poll_device_token, start_device_authorization,
};
pub use tls::{
    ALPN_H2_HTTP11, ALPN_H2_ONLY, ClientAuthMode, ClientCertIdentity, ClientTlsIdentity,
    MAX_TLS_CERTS, MAX_TLS_PEM_BYTES, TlsClientConfig, TlsServerConfig,
};
