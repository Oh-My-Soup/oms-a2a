//! SSRF-safe outbound URL validation, DNS resolution with `SocketAddr` pinning, redirect policy
//! checks, and A2A service parameter (`A2A-Version`, `A2A-Extensions`) negotiation.
//!
//! # Security Guarantees
//!
//! - HTTPS is required by default for A2A endpoints, JWKS (`jku`) URLs, OAuth/OIDC metadata URLs,
//!   and Push Notification webhooks.
//! - Embedded URL userinfo (`user:pass@host`) is unconditionally rejected.
//! - DNS resolution validates **every** returned IP address fail-closed before any socket
//!   connection is opened, blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges,
//!   CGNAT (`100.64.0.0/10`), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`),
//!   IPv6 ULA (`fc00::/7`), unspecified, multicast, broadcast, documentation/reserved ranges, and
//!   IPv4-mapped/compatible/NAT64/6to4/Teredo IPv6 bypass encodings.
//! - Callers connect directly to [`ValidatedEndpoint::pinned_addrs`] so DNS rebinding cannot shift
//!   the target IP between validation and TCP connect.
//! - Local loopback testing requires explicitly enabling
//!   [`NetPolicy::with_allow_insecure_loopback_for_tests`] (default `false`), which permits only
//!   loopback targets while continuing to block RFC 1918, CGNAT, metadata, ULA, and IPv6 bypasses.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use http::HeaderMap;
use url::{Host, Url};

use crate::{
    HEADER_A2A_EXTENSIONS, HEADER_A2A_VERSION,
    compat::ProtocolVersion,
    error::A2aError,
    model::{AgentCard, ExtensionUri, ids::redact_url_for_debug},
};

/// Maximum number of resolved IP addresses retained per DNS lookup.
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS lookup timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard ceiling on DNS lookup timeout.
pub const MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of extension URIs accepted in `A2A-Extensions` headers per request.
pub const MAX_REQUEST_EXTENSIONS: usize = 64;

/// Maximum permitted HTTP redirect hops when redirect following is explicitly enabled.
pub const MAX_REDIRECT_HOPS: u8 = 5;

/// Purpose of an outbound URL validated by [`NetPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlPurpose {
    /// A2A service endpoint or Agent Card discovery URL.
    A2aEndpoint,
    /// JWS `jku` URL pointing to an external JWKS document.
    Jwks,
    /// OAuth 2.0 / OIDC discovery, authorization, device, or token URL.
    OAuthMetadata,
    /// Client-registered push notification webhook callback URL.
    PushWebhook,
}

impl UrlPurpose {
    const fn label(self) -> &'static str {
        match self {
            Self::A2aEndpoint => "A2A endpoint",
            Self::Jwks => "JWKS (jku)",
            Self::OAuthMetadata => "OAuth/OIDC metadata",
            Self::PushWebhook => "push notification webhook",
        }
    }
}

/// Outbound HTTP redirect policy enforced by [`crate::transport::PinnedHttpClient`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RedirectMode {
    /// Refuse all HTTP redirects (fail closed; default for authenticated and webhook traffic).
    #[default]
    DenyAll,
    /// Follow up to `max_hops` redirects only when the target has the exact same canonical origin
    /// (`scheme://host:port`) and passes [`NetPolicy`] validation.
    SameOriginOnly {
        /// Maximum redirect hops (clamped to [`MAX_REDIRECT_HOPS`]).
        max_hops: u8,
    },
    /// Follow up to `max_hops` redirects to any target permitted by [`NetPolicy`]. Cross-origin
    /// redirects ALWAYS strip authentication headers and never forward credentials.
    PolicyChecked {
        /// Maximum redirect hops (clamped to [`MAX_REDIRECT_HOPS`]).
        max_hops: u8,
    },
}

/// Async DNS resolver trait enabling deterministic offline SSRF & DNS-rebinding tests.
#[async_trait]
pub trait DnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a bounded, non-empty list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, A2aError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with bounded timeout and results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Construct a resolver with a custom lookup timeout clamped to [`MAX_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, A2aError> {
        let lookup = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_elapsed| {
                A2aError::invalid_field(
                    "url",
                    format!(
                        "DNS resolution timed out for host `{host}` after {}ms",
                        self.timeout.as_millis()
                    ),
                )
            })?
            .map_err(|err| {
                A2aError::invalid_field("url", format!("DNS resolution failed for `{host}`: {err}"))
            })?;

        let addrs: Vec<SocketAddr> = lookup.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(A2aError::invalid_field(
                "url",
                format!("DNS resolution returned no addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS resolver for offline SSRF and DNS-pinning tests.
#[derive(Debug, Clone, Default)]
pub struct StaticDnsResolver {
    records: BTreeMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Create an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (lowercased, trailing dot stripped) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        self.records
            .insert(normalize_hostname(host.as_ref()), addrs);
        self
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, A2aError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(A2aError::invalid_field(
                "url",
                format!("no static DNS record configured for `{host}`"),
            ));
        };
        if ips.is_empty() {
            return Err(A2aError::invalid_field(
                "url",
                format!("static DNS record for `{host}` contains no addresses"),
            ));
        }
        Ok(ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect())
    }
}

/// SSRF-safe outbound network policy enforcing HTTPS, IP classification, DNS resolution, and
/// `SocketAddr` pinning.
///
/// Default construction (`NetPolicy::default()` / `NetPolicy::strict()`) fails closed:
/// - Requires `https://`.
/// - Disallows loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC 1918 private networks, CGNAT,
///   link-local / cloud metadata, IPv6 ULA, unspecified, multicast, reserved ranges, and
///   IPv4-mapped/compatible/NAT64/6to4/Teredo IPv6 bypasses.
#[derive(Clone)]
pub struct NetPolicy {
    require_https: bool,
    allow_insecure_loopback_for_tests: bool,
    allowed_hosts: Option<BTreeSet<String>>,
    resolver: Arc<dyn DnsResolver>,
}

impl fmt::Debug for NetPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NetPolicy")
            .field("require_https", &self.require_https)
            .field(
                "allow_insecure_loopback_for_tests",
                &self.allow_insecure_loopback_for_tests,
            )
            .field(
                "allowed_hosts_count",
                &self.allowed_hosts.as_ref().map(BTreeSet::len),
            )
            .field("resolver", &self.resolver)
            .finish()
    }
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl NetPolicy {
    /// Strict production network policy: requires HTTPS and blocks all loopback, private, CGNAT,
    /// link-local/metadata, ULA, unspecified, multicast, reserved, and IPv6-mapped bypass IPs.
    pub fn strict() -> Self {
        Self {
            require_https: true,
            allow_insecure_loopback_for_tests: false,
            allowed_hosts: None,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Explicit test-only policy allowing `http://` and `https://` to loopback (`127.0.0.0/8`,
    /// `::1`, `localhost`) while continuing to reject RFC 1918, CGNAT, link-local/metadata,
    /// IPv6 ULA, unspecified, multicast, and IPv4-mapped IPv6 bypasses.
    pub fn insecure_loopback_for_tests() -> Self {
        Self::strict().with_allow_insecure_loopback_for_tests(true)
    }

    /// Explicitly configure the test-only loopback override (default `false`).
    pub const fn with_allow_insecure_loopback_for_tests(mut self, allowed: bool) -> Self {
        self.allow_insecure_loopback_for_tests = allowed;
        self
    }

    /// Configure whether HTTPS is required (default `true`).
    pub const fn with_require_https(mut self, require_https: bool) -> Self {
        self.require_https = require_https;
        self
    }

    /// Restrict outbound connections to an explicit allowlist of normalized hostnames.
    pub fn with_allowed_hosts(mut self, hosts: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let normalized: BTreeSet<String> = hosts
            .into_iter()
            .map(|host| normalize_hostname(host.as_ref()))
            .filter(|host| !host.is_empty())
            .collect();
        self.allowed_hosts = Some(normalized);
        self
    }

    /// Install a custom [`DnsResolver`] (e.g. [`StaticDnsResolver`] for offline tests).
    pub fn with_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Returns whether the explicit test-only loopback toggle is enabled.
    pub const fn allows_insecure_loopback_for_tests(&self) -> bool {
        self.allow_insecure_loopback_for_tests
    }

    /// Validate URL syntax, scheme, embedded credentials, host policy, and optional allowlist
    /// without performing DNS I/O.
    pub fn validate_url_syntax(&self, raw: &str, purpose: UrlPurpose) -> Result<Url, A2aError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(A2aError::invalid_field(
                "url",
                format!("{} URL must not be empty", purpose.label()),
            ));
        }
        if trimmed.len() > 4_096 {
            return Err(A2aError::invalid_field(
                "url",
                format!(
                    "{} URL exceeds maximum length of 4096 bytes",
                    purpose.label()
                ),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(A2aError::invalid_field(
                "url",
                format!(
                    "{} URL must not contain control characters",
                    purpose.label()
                ),
            ));
        }

        let parsed = Url::parse(trimmed).map_err(|err| {
            A2aError::invalid_field("url", format!("invalid {} URL: {err}", purpose.label()))
        })?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(A2aError::invalid_field(
                "url",
                format!(
                    "{} URL must not contain embedded userinfo credentials",
                    purpose.label()
                ),
            ));
        }

        if matches!(purpose, UrlPurpose::Jwks | UrlPurpose::OAuthMetadata)
            && parsed.fragment().is_some()
        {
            return Err(A2aError::invalid_field(
                "url",
                format!("{} URL must not contain a fragment", purpose.label()),
            ));
        }

        let host = parsed.host().ok_or_else(|| {
            A2aError::invalid_field(
                "url",
                format!("{} URL must contain a host", purpose.label()),
            )
        })?;

        let is_loopback_host = is_literal_loopback_host(&host);
        match parsed.scheme() {
            "https" => {}
            "http" => {
                let http_allowed = !self.require_https
                    || (self.allow_insecure_loopback_for_tests && is_loopback_host);
                if !http_allowed {
                    return Err(A2aError::invalid_field(
                        "url",
                        format!(
                            "{} URL must use `https` scheme (got `{}`)",
                            purpose.label(),
                            redact_url_for_debug(trimmed)
                        ),
                    ));
                }
            }
            other => {
                return Err(A2aError::invalid_field(
                    "url",
                    format!("{} URL uses disallowed scheme `{other}`", purpose.label()),
                ));
            }
        }

        match &host {
            Host::Ipv4(ipv4) => self.validate_ip(IpAddr::V4(*ipv4))?,
            Host::Ipv6(ipv6) => self.validate_ip(IpAddr::V6(*ipv6))?,
            Host::Domain(domain) => {
                let normalized = normalize_hostname(domain);
                if normalized.is_empty() {
                    return Err(A2aError::invalid_field(
                        "url",
                        "URL domain must not be empty",
                    ));
                }
                if is_blocked_internal_hostname(&normalized, self.allow_insecure_loopback_for_tests)
                {
                    return Err(A2aError::invalid_field(
                        "url",
                        format!(
                            "{} URL targets disallowed internal or metadata host `{normalized}`",
                            purpose.label()
                        ),
                    ));
                }
            }
        }

        if let Some(allowed) = &self.allowed_hosts {
            let host_key = normalize_url_host(&host);
            if !allowed.contains(&host_key) {
                return Err(A2aError::invalid_field(
                    "url",
                    format!(
                        "{} host `{host_key}` is not in the configured host allowlist",
                        purpose.label()
                    ),
                ));
            }
        }

        Ok(parsed)
    }

    /// Validate an outbound A2A endpoint URL and resolve/pin its safe [`SocketAddr`] targets.
    pub async fn validate_endpoint_url(&self, raw: &str) -> Result<ValidatedEndpoint, A2aError> {
        self.validate_and_resolve(raw, UrlPurpose::A2aEndpoint)
            .await
    }

    /// Validate a JWS `jku` JWKS URL and resolve/pin its safe [`SocketAddr`] targets.
    pub async fn validate_jku_url(&self, raw: &str) -> Result<ValidatedEndpoint, A2aError> {
        self.validate_and_resolve(raw, UrlPurpose::Jwks).await
    }

    /// Validate an OAuth 2.0 / OIDC metadata or token URL and resolve/pin its safe [`SocketAddr`]
    /// targets.
    pub async fn validate_oauth_metadata_url(
        &self,
        raw: &str,
    ) -> Result<ValidatedEndpoint, A2aError> {
        self.validate_and_resolve(raw, UrlPurpose::OAuthMetadata)
            .await
    }

    /// Validate a Push Notification webhook URL and resolve/pin its safe [`SocketAddr`] targets.
    pub async fn validate_webhook_url(&self, raw: &str) -> Result<ValidatedEndpoint, A2aError> {
        self.validate_and_resolve(raw, UrlPurpose::PushWebhook)
            .await
    }

    /// Validate syntax, resolve DNS, check **every** returned IP address fail-closed, and return
    /// a [`ValidatedEndpoint`] with pinned [`SocketAddr`]s to defeat DNS rebinding.
    pub async fn validate_and_resolve(
        &self,
        raw: &str,
        purpose: UrlPurpose,
    ) -> Result<ValidatedEndpoint, A2aError> {
        let parsed = self.validate_url_syntax(raw, purpose)?;
        let port = parsed.port_or_known_default().ok_or_else(|| {
            A2aError::invalid_field("url", format!("{} URL missing port", purpose.label()))
        })?;
        let host = parsed.host().ok_or_else(|| {
            A2aError::invalid_field("url", format!("{} URL missing host", purpose.label()))
        })?;

        let (host_str, pinned_addrs) = match host {
            Host::Ipv4(ipv4) => {
                let ip = IpAddr::V4(ipv4);
                self.validate_ip(ip)?;
                (ipv4.to_string(), vec![SocketAddr::new(ip, port)])
            }
            Host::Ipv6(ipv6) => {
                let ip = IpAddr::V6(ipv6);
                self.validate_ip(ip)?;
                (ipv6.to_string(), vec![SocketAddr::new(ip, port)])
            }
            Host::Domain(domain) => {
                let resolved = self.resolver.resolve(domain, port).await?;
                if resolved.is_empty() {
                    return Err(A2aError::invalid_field(
                        "url",
                        format!("DNS resolution returned no addresses for `{domain}`"),
                    ));
                }
                // Fail closed: EVERY resolved address must satisfy the IP policy so dual-record
                // DNS cannot smuggle a private or metadata IP alongside a public IP.
                for addr in &resolved {
                    self.validate_ip(addr.ip())?;
                }
                if parsed.scheme() == "http"
                    && self.require_https
                    && self.allow_insecure_loopback_for_tests
                    && !resolved.iter().all(|addr| is_direct_loopback(addr.ip()))
                {
                    return Err(A2aError::invalid_field(
                        "url",
                        format!(
                            "plaintext HTTP is permitted only when `{domain}` resolves exclusively to loopback"
                        ),
                    ));
                }
                (domain.to_owned(), resolved)
            }
        };

        Ok(ValidatedEndpoint {
            url: parsed,
            host: host_str,
            port,
            pinned_addrs,
        })
    }

    /// Validate an HTTP redirect `Location` target against `mode` and [`NetPolicy`].
    ///
    /// Returns `(validated_endpoint, is_same_origin)`.
    pub async fn validate_redirect_target(
        &self,
        from: &Url,
        location: &str,
        purpose: UrlPurpose,
        mode: RedirectMode,
    ) -> Result<(ValidatedEndpoint, bool), A2aError> {
        if matches!(mode, RedirectMode::DenyAll) {
            return Err(A2aError::invalid_field(
                "url",
                "HTTP redirect rejected by fail-closed redirect policy",
            ));
        }

        let target = from.join(location.trim()).map_err(|err| {
            A2aError::invalid_field("url", format!("invalid HTTP redirect location: {err}"))
        })?;

        // Never downgrade from HTTPS to HTTP on redirect.
        if from.scheme() == "https" && target.scheme() != "https" {
            return Err(A2aError::invalid_field(
                "url",
                "redirect downgrade from https to non-https scheme is forbidden",
            ));
        }

        let same_origin = canonical_origin(from) == canonical_origin(&target);
        if matches!(mode, RedirectMode::SameOriginOnly { .. }) && !same_origin {
            return Err(A2aError::invalid_field(
                "url",
                "cross-origin HTTP redirect rejected by SameOriginOnly policy",
            ));
        }

        let validated = self.validate_and_resolve(target.as_str(), purpose).await?;
        Ok((validated, same_origin))
    }

    /// Classify an IP address fail-closed against SSRF rules.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), A2aError> {
        match ip {
            IpAddr::V4(v4) => self.validate_ipv4(v4, false),
            IpAddr::V6(v6) => self.validate_ipv6(v6),
        }
    }

    fn validate_ipv4(&self, ip: Ipv4Addr, embedded_in_v6: bool) -> Result<(), A2aError> {
        let octets = ip.octets();
        let reason: Option<&'static str> = if ip.is_loopback() {
            if self.allow_insecure_loopback_for_tests && !embedded_in_v6 {
                None
            } else if embedded_in_v6 {
                Some("IPv4-mapped/embedded loopback address bypass is forbidden")
            } else {
                Some("loopback IPv4 range 127.0.0.0/8 is forbidden")
            }
        } else if ip.is_private() {
            Some("RFC 1918 private IPv4 address is forbidden")
        } else if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
            Some("CGNAT shared address space 100.64.0.0/10 is forbidden")
        } else if ip.is_link_local() {
            Some("link-local / cloud metadata range 169.254.0.0/16 is forbidden")
        } else if ip.is_unspecified() || octets[0] == 0 {
            Some("unspecified / current-network 0.0.0.0/8 address is forbidden")
        } else if ip.is_multicast() {
            Some("multicast IPv4 address is forbidden")
        } else if ip.is_broadcast() {
            Some("broadcast IPv4 address is forbidden")
        } else if ip.is_documentation() {
            Some("documentation IPv4 range is forbidden")
        } else if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
            Some("benchmarking IPv4 range 198.18.0.0/15 is forbidden")
        } else if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
            Some("IETF protocol assignments 192.0.0.0/24 range is forbidden")
        } else if octets[0] >= 240 {
            Some("reserved Class-E IPv4 range 240.0.0.0/4 is forbidden")
        } else {
            None
        };

        if let Some(msg) = reason {
            return Err(A2aError::invalid_field(
                "url",
                format!("SSRF blocked: {msg}"),
            ));
        }
        Ok(())
    }

    fn validate_ipv6(&self, ip: Ipv6Addr) -> Result<(), A2aError> {
        let segs = ip.segments();

        // Always block IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96 except :: and ::1)
        // bypasses even when loopback testing is enabled!
        if let Some(mapped_v4) = ip.to_ipv4_mapped() {
            self.validate_ipv4(mapped_v4, true)?;
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv4-mapped IPv6 address (::ffff:0:0/96) is forbidden",
            ));
        }

        if ip.is_loopback() {
            if self.allow_insecure_loopback_for_tests {
                return Ok(());
            }
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv6 loopback (::1) is forbidden",
            ));
        }

        if ip.is_unspecified() {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv6 unspecified address (::) is forbidden",
            ));
        }

        // Deprecated IPv4-compatible IPv6 ::a.b.c.d (segs[0..6] == 0, non-zero tail).
        if segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv4-compatible IPv6 address is forbidden",
            ));
        }

        // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
        if segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0xffff
            && segs[5] == 0
        {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv4-translated IPv6 address is forbidden",
            ));
        }

        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
        if segs[0] == 0x0064 && segs[1] == 0xff9b {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: NAT64 IPv6 prefix (64:ff9b::) is forbidden",
            ));
        }

        // 6to4 (2002::/16) and Teredo (2001:0::/32) tunneling prefixes
        if segs[0] == 0x2002 {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: 6to4 IPv6 prefix (2002::/16) is forbidden",
            ));
        }
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: Teredo IPv6 prefix (2001::/32) is forbidden",
            ));
        }

        // Unique Local Addresses fc00::/7
        if (segs[0] & 0xfe00) == 0xfc00 {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv6 ULA range fc00::/7 is forbidden",
            ));
        }

        // Link-local unicast fe80::/10 and deprecated site-local fec0::/10
        if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv6 link-local/site-local range is forbidden",
            ));
        }

        // Multicast ff00::/8
        if ip.is_multicast() {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: IPv6 multicast address is forbidden",
            ));
        }

        // Documentation 2001:db8::/32 and discard 100::/64
        if (segs[0] == 0x2001 && segs[1] == 0x0db8)
            || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        {
            return Err(A2aError::invalid_field(
                "url",
                "SSRF blocked: reserved IPv6 documentation/discard range is forbidden",
            ));
        }

        Ok(())
    }
}

/// Validated outbound endpoint with DNS-resolved and policy-checked [`SocketAddr`]s pinned for
/// direct TCP connection (defeating DNS rebinding).
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Validated URL (userinfo-free).
    pub url: Url,
    /// Normalized host string used for HTTP `Host` header and TLS SNI verification.
    pub host: String,
    /// Effective TCP destination port.
    pub port: u16,
    /// Policy-verified socket addresses pinned at validation time.
    pub pinned_addrs: Vec<SocketAddr>,
}

impl ValidatedEndpoint {
    /// Redacted URL string safe for logs and error diagnostics (strips query params & fragments).
    pub fn redacted_url(&self) -> String {
        redact_url_for_debug(self.url.as_str())
    }

    /// Canonical `scheme://host:port` origin string.
    pub fn origin(&self) -> String {
        canonical_origin(&self.url)
    }

    /// HTTP `Host` header value (`host` or `host:port` when non-default).
    pub fn host_header_value(&self) -> String {
        let default_port = match self.url.scheme() {
            "https" => 443,
            "http" => 80,
            _ => 0,
        };
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }
}

impl fmt::Debug for ValidatedEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedEndpoint")
            .field("url", &self.redacted_url())
            .field("host", &self.host)
            .field("port", &self.port)
            .field("pinned_addr_count", &self.pinned_addrs.len())
            .finish()
    }
}

/// Compute the canonical `scheme://host:port` origin of a parsed URL.
pub fn canonical_origin(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    format!("{scheme}://{host}:{port}")
}

/// Negotiate the `A2A-Version` HTTP / gRPC metadata header (Section 3.6 & 14.2.1).
///
/// - When the header is present and non-empty, validates exact `Major.Minor` matching (`"1.0"` or
///   `"0.3"`) against `supported`, returning [`A2aError::VersionNotSupported`] (`-32009`) for
///   unsupported versions or conflicting duplicate headers.
/// - When absent or empty, falls back to `default_when_absent` (verified against `supported`).
pub fn negotiate_a2a_version_headers(
    headers: &HeaderMap,
    supported: &[ProtocolVersion],
    default_when_absent: ProtocolVersion,
) -> Result<ProtocolVersion, A2aError> {
    let mut selected_raw: Option<&str> = None;
    for value in headers.get_all(HEADER_A2A_VERSION) {
        let raw = value.to_str().map_err(|_err| {
            A2aError::version_not_supported(
                "<non-ascii>",
                supported
                    .iter()
                    .map(|ver| ver.as_str().to_owned())
                    .collect(),
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prev) = selected_raw {
            if prev != trimmed {
                return Err(A2aError::version_not_supported(
                    format!("{prev},{trimmed}"),
                    supported
                        .iter()
                        .map(|ver| ver.as_str().to_owned())
                        .collect(),
                ));
            }
        } else {
            selected_raw = Some(trimmed);
        }
    }

    match selected_raw {
        Some(raw) => ProtocolVersion::negotiate(Some(raw), supported),
        None => {
            if supported.contains(&default_when_absent) {
                Ok(default_when_absent)
            } else {
                Err(A2aError::version_not_supported(
                    default_when_absent.as_str(),
                    supported
                        .iter()
                        .map(|ver| ver.as_str().to_owned())
                        .collect(),
                ))
            }
        }
    }
}

/// Parse all `A2A-Extensions` header / gRPC metadata values into validated [`ExtensionUri`]s
/// (Section 3.2.6 & 14.2.2).
pub fn parse_a2a_extensions_headers(headers: &HeaderMap) -> Result<Vec<ExtensionUri>, A2aError> {
    let mut extensions = Vec::new();
    let mut seen = BTreeSet::new();

    for value in headers.get_all(HEADER_A2A_EXTENSIONS) {
        let raw = value.to_str().map_err(|_err| {
            A2aError::invalid_field(
                HEADER_A2A_EXTENSIONS,
                "A2A-Extensions header must be valid ASCII/UTF-8",
            )
        })?;
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if extensions.len() >= MAX_REQUEST_EXTENSIONS {
                return Err(A2aError::invalid_field(
                    HEADER_A2A_EXTENSIONS,
                    format!(
                        "A2A-Extensions exceeds maximum of {MAX_REQUEST_EXTENSIONS} extensions"
                    ),
                ));
            }
            let uri = ExtensionUri::new(trimmed).map_err(|err| {
                A2aError::invalid_field(
                    HEADER_A2A_EXTENSIONS,
                    format!("invalid extension URI in A2A-Extensions header: {err}"),
                )
            })?;
            if seen.insert(uri.clone()) {
                extensions.push(uri);
            }
        }
    }

    Ok(extensions)
}

/// Enforce that `requested` includes every extension marked `required: true` in `card`
/// (Section 3.3.4 & 4.6.3), returning [`A2aError::ExtensionSupportRequired`] (`-32008`) if any
/// required extension is missing.
pub fn enforce_required_extensions(
    card: &AgentCard,
    requested: &[ExtensionUri],
) -> Result<(), A2aError> {
    let missing: Vec<String> = card
        .capabilities
        .extensions
        .iter()
        .filter(|ext| ext.required)
        .filter(|ext| !requested.contains(&ext.uri))
        .map(|ext| ext.uri.as_str().to_owned())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(A2aError::extension_support_required(missing))
    }
}

fn normalize_hostname(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn normalize_url_host(host: &Host<&str>) -> String {
    match host {
        Host::Domain(domain) => normalize_hostname(domain),
        Host::Ipv4(ipv4) => ipv4.to_string(),
        Host::Ipv6(ipv6) => ipv6.to_string(),
    }
}

fn is_direct_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() && v6.to_ipv4_mapped().is_none(),
    }
}

fn is_literal_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback() && v6.to_ipv4_mapped().is_none(),
        Host::Domain(domain) => {
            let norm = normalize_hostname(domain);
            norm == "localhost" || norm.ends_with(".localhost")
        }
    }
}

fn is_blocked_internal_hostname(normalized: &str, allow_loopback: bool) -> bool {
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return !allow_loopback;
    }
    matches!(
        normalized,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "ip6-localhost"
            | "ip6-loopback"
    ) || normalized.ends_with(".internal")
        || normalized
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("local"))
        || normalized.ends_with(".localdomain")
}
