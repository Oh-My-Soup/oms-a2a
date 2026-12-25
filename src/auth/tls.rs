//! TLS 1.3 and Mutual TLS (mTLS) `rustls` configuration builders plus X.509 client certificate
//! identity extraction for A2A servers and clients (Section 7.1, 7.2, 13.4).

use std::{fmt, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs::default_provider,
    server::WebPkiClientVerifier,
    version::{TLS12, TLS13},
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, pem::PemObject as _,
};
use sha2::{Digest as _, Sha256};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    prelude::{FromDer as _, X509Certificate},
};

use crate::{error::A2aError, model::SecretString};

/// Maximum PEM bundle size accepted for TLS certificates or keys (256 KiB).
pub const MAX_TLS_PEM_BYTES: usize = 256 * 1024;

/// Maximum number of certificates accepted in a PEM certificate chain or CA bundle.
pub const MAX_TLS_CERTS: usize = 64;

/// ALPN protocol list advertising HTTP/2 and HTTP/1.1.
pub const ALPN_H2_HTTP11: &[&[u8]] = &[b"h2", b"http/1.1"];

/// ALPN protocol list advertising HTTP/2 only (used for gRPC connections).
pub const ALPN_H2_ONLY: &[&[u8]] = &[b"h2"];

/// Client certificate verification mode for an A2A TLS server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// Do not request client certificates (standard server-authenticated TLS).
    #[default]
    None,
    /// Request and verify client certificates if presented (supports mixed mTLS + Bearer/API Key
    /// servers).
    Optional,
    /// Require a valid client certificate signed by the configured client CA bundle (strict mTLS).
    Required,
}

/// TLS / mTLS server configuration with zeroized private key material and redacted `Debug`.
#[derive(Clone)]
pub struct TlsServerConfig {
    /// PEM-encoded server certificate chain (leaf first).
    pub cert_chain_pem: String,
    /// PEM-encoded server private key (PKCS#8, PKCS#1, or SEC1).
    pub private_key_pem: SecretString,
    /// Optional PEM-encoded CA bundle trusted to verify mTLS client certificates.
    pub client_ca_pem: Option<String>,
    /// Optional PEM-encoded X.509 Certificate Revocation Lists (CRLs) enforced during mTLS client
    /// certificate verification.
    pub client_crls_pem: Vec<String>,
    /// Whether client certificates are ignored, optional, or required.
    pub client_auth_mode: ClientAuthMode,
    /// Permit TLS 1.2 alongside TLS 1.3 (defaults to `false`: TLS 1.3 only per Section 13.4).
    pub allow_tls12: bool,
}

impl fmt::Debug for TlsServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsServerConfig")
            .field("cert_chain_pem_bytes", &self.cert_chain_pem.len())
            .field("private_key_pem", &"<REDACTED>")
            .field("has_client_ca", &self.client_ca_pem.is_some())
            .field("client_crl_count", &self.client_crls_pem.len())
            .field("client_auth_mode", &self.client_auth_mode)
            .field("allow_tls12", &self.allow_tls12)
            .finish()
    }
}

impl TlsServerConfig {
    /// Construct a TLS 1.3 server configuration without client certificate authentication.
    pub fn new(cert_chain_pem: impl Into<String>, private_key_pem: SecretString) -> Self {
        Self {
            cert_chain_pem: cert_chain_pem.into(),
            private_key_pem,
            client_ca_pem: None,
            client_crls_pem: Vec::new(),
            client_auth_mode: ClientAuthMode::None,
            allow_tls12: false,
        }
    }

    /// Enable mTLS client certificate verification against `client_ca_pem`.
    pub fn with_client_ca(
        mut self,
        client_ca_pem: impl Into<String>,
        mode: ClientAuthMode,
    ) -> Self {
        self.client_ca_pem = Some(client_ca_pem.into());
        self.client_auth_mode = mode;
        self
    }

    /// Attach a PEM-encoded X.509 Certificate Revocation List (CRL) enforced on mTLS clients.
    pub fn with_client_crl_pem(mut self, crl_pem: impl Into<String>) -> Self {
        self.client_crls_pem.push(crl_pem.into());
        self
    }

    /// Allow TLS 1.2 in addition to TLS 1.3 for legacy interoperability.
    pub const fn with_allow_tls12(mut self, allow: bool) -> Self {
        self.allow_tls12 = allow;
        self
    }

    /// Compile this configuration into a validated `rustls::ServerConfig` supporting HTTP/2 and
    /// HTTP/1.1 via ALPN.
    pub fn build_rustls_config(&self) -> Result<Arc<ServerConfig>, A2aError> {
        let certs = parse_certs_pem(&self.cert_chain_pem)?;
        let key = parse_private_key_pem(&self.private_key_pem)?;
        let provider = Arc::new(default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if self.allow_tls12 {
            &[&TLS13, &TLS12]
        } else {
            &[&TLS13]
        };

        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(versions)
            .map_err(|err| A2aError::Internal {
                message: format!("invalid TLS server protocol versions: {err}"),
            })?;

        let mut config = match self.client_auth_mode {
            ClientAuthMode::None => builder.with_no_client_auth().with_single_cert(certs, key),
            ClientAuthMode::Optional | ClientAuthMode::Required => {
                let ca_pem = self.client_ca_pem.as_deref().ok_or_else(|| {
                    A2aError::invalid_field(
                        "tls.clientCaPem",
                        "client CA bundle is required when mTLS client auth is enabled",
                    )
                })?;
                let roots = build_root_store_from_pem(ca_pem)?;
                let mut verifier_builder =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
                if !self.client_crls_pem.is_empty() {
                    let crls = parse_crls_pem(&self.client_crls_pem)?;
                    verifier_builder = verifier_builder.with_crls(crls);
                }
                if self.client_auth_mode == ClientAuthMode::Optional {
                    verifier_builder = verifier_builder.allow_unauthenticated();
                }
                let verifier = verifier_builder.build().map_err(|err| A2aError::Internal {
                    message: format!("failed building mTLS client certificate verifier: {err}"),
                })?;
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certs, key)
            }
        }
        .map_err(|err| A2aError::Internal {
            message: format!("failed configuring TLS server certificate/key: {err}"),
        })?;

        config.alpn_protocols = ALPN_H2_HTTP11
            .iter()
            .map(|proto| (*proto).to_vec())
            .collect();
        Ok(Arc::new(config))
    }
}

/// Optional client certificate + private key pair for outbound mTLS authentication.
#[derive(Clone)]
pub struct ClientTlsIdentity {
    /// PEM-encoded client certificate chain (leaf first).
    pub cert_chain_pem: String,
    /// PEM-encoded client private key.
    pub private_key_pem: SecretString,
}

impl fmt::Debug for ClientTlsIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientTlsIdentity")
            .field("cert_chain_pem_bytes", &self.cert_chain_pem.len())
            .field("private_key_pem", &"<REDACTED>")
            .finish()
    }
}

/// Outbound TLS / mTLS client configuration.
#[derive(Clone)]
pub struct TlsClientConfig {
    /// Include standard Mozilla `WebPKI` root certificates (`webpki-roots`).
    pub use_webpki_roots: bool,
    /// Additional PEM-encoded root CA certificates (for enterprise PKI or local TLS tests).
    pub extra_root_ca_pem: Option<String>,
    /// Optional client certificate + private key for mTLS.
    pub client_identity: Option<ClientTlsIdentity>,
    /// Permit TLS 1.2 alongside TLS 1.3 (defaults to `true` for broad external server interop;
    /// disable for strict TLS 1.3-only policy).
    pub allow_tls12: bool,
}

impl Default for TlsClientConfig {
    fn default() -> Self {
        Self {
            use_webpki_roots: true,
            extra_root_ca_pem: None,
            client_identity: None,
            allow_tls12: true,
        }
    }
}

impl fmt::Debug for TlsClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClientConfig")
            .field("use_webpki_roots", &self.use_webpki_roots)
            .field("has_extra_root_ca", &self.extra_root_ca_pem.is_some())
            .field("has_client_identity", &self.client_identity.is_some())
            .field("allow_tls12", &self.allow_tls12)
            .finish()
    }
}

impl TlsClientConfig {
    /// Attach additional trusted root CA certificates in PEM format.
    pub fn with_extra_root_ca_pem(mut self, ca_pem: impl Into<String>) -> Self {
        self.extra_root_ca_pem = Some(ca_pem.into());
        self
    }

    /// Attach a client certificate chain and private key for mutual TLS (mTLS).
    pub fn with_client_identity(
        mut self,
        cert_chain_pem: impl Into<String>,
        private_key_pem: SecretString,
    ) -> Self {
        self.client_identity = Some(ClientTlsIdentity {
            cert_chain_pem: cert_chain_pem.into(),
            private_key_pem,
        });
        self
    }

    /// Require TLS 1.3 only (disabling TLS 1.2).
    pub const fn with_tls13_only(mut self) -> Self {
        self.allow_tls12 = false;
        self
    }

    /// Build a `rustls::ClientConfig` with the specified ALPN protocol list.
    pub fn build_rustls_config(&self, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, A2aError> {
        let mut roots = RootCertStore::empty();
        if self.use_webpki_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        if let Some(extra_pem) = &self.extra_root_ca_pem {
            for cert in parse_certs_pem(extra_pem)? {
                roots.add(cert).map_err(|err| {
                    A2aError::invalid_field("tls.rootCaPem", format!("invalid root CA cert: {err}"))
                })?;
            }
        }
        if roots.is_empty() {
            return Err(A2aError::invalid_field(
                "tls",
                "TLS client configuration has no trusted root CAs",
            ));
        }

        let provider = Arc::new(default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if self.allow_tls12 {
            &[&TLS13, &TLS12]
        } else {
            &[&TLS13]
        };
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|err| A2aError::Internal {
                message: format!("invalid TLS client protocol versions: {err}"),
            })?
            .with_root_certificates(roots);

        let mut config = match &self.client_identity {
            None => builder.with_no_client_auth(),
            Some(identity) => {
                let certs = parse_certs_pem(&identity.cert_chain_pem)?;
                let key = parse_private_key_pem(&identity.private_key_pem)?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|err| A2aError::Internal {
                        message: format!("invalid mTLS client certificate or key: {err}"),
                    })?
            }
        };

        config.alpn_protocols = alpn.iter().map(|proto| (*proto).to_vec()).collect();
        Ok(Arc::new(config))
    }
}

/// Verified identity attributes extracted from an inbound mTLS client X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertIdentity {
    /// Lowercase SHA-256 hex digest of the DER-encoded leaf certificate.
    pub sha256_fingerprint: String,
    /// Lowercase hex representation of the certificate serial number.
    pub serial_hex: String,
    /// Subject Common Name (`CN`), if present.
    pub common_name: Option<String>,
    /// Subject Alternative Name DNS entries.
    pub dns_sans: Vec<String>,
    /// Subject Alternative Name URI entries (e.g. SPIFFE IDs).
    pub uri_sans: Vec<String>,
    /// Subject Alternative Name RFC 822 email entries.
    pub email_sans: Vec<String>,
}

impl ClientCertIdentity {
    /// Parse identity attributes from the peer's verified DER-encoded leaf X.509 certificate.
    pub fn from_der(cert: &CertificateDer<'_>) -> Result<Self, A2aError> {
        let digest = Sha256::digest(cert.as_ref());
        let mut fingerprint = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            if write!(fingerprint, "{byte:02x}").is_err() {
                break;
            }
        }

        let (_, parsed) =
            X509Certificate::from_der(cert.as_ref()).map_err(|err| A2aError::Unauthenticated {
                message: format!("failed parsing mTLS client certificate: {err}"),
                challenge: None,
            })?;

        let raw_serial = parsed.raw_serial();
        let mut serial_hex = String::with_capacity(raw_serial.len().saturating_mul(2));
        for byte in raw_serial {
            use std::fmt::Write as _;
            if write!(serial_hex, "{byte:02x}").is_err() {
                break;
            }
        }

        let common_name = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(ToOwned::to_owned);

        let mut dns_sans = Vec::new();
        let mut uri_sans = Vec::new();
        let mut email_sans = Vec::new();
        for ext in parsed.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => dns_sans.push((*dns).to_owned()),
                        GeneralName::URI(uri) => uri_sans.push((*uri).to_owned()),
                        GeneralName::RFC822Name(email) => email_sans.push((*email).to_owned()),
                        _ => {}
                    }
                }
            }
        }

        Ok(Self {
            sha256_fingerprint: fingerprint,
            serial_hex,
            common_name,
            dns_sans,
            uri_sans,
            email_sans,
        })
    }

    /// Derive a canonical attribute-namespaced principal identifier preferring URI SAN
    /// (`mtls:uri:...`), then DNS SAN (`mtls:dns:...`), then CN (`mtls:cn:...`), then certificate
    /// SHA-256 thumbprint (`mtls:sha256:...`).
    ///
    /// Distinct prefixes prevent cross-attribute impersonation (e.g. a CN spoofing a DNS SAN,
    /// SPIFFE URI, or SHA-256 thumbprint).
    pub fn canonical_principal(&self) -> String {
        if let Some(uri) = self.uri_sans.first() {
            return format!("mtls:uri:{uri}");
        }
        if let Some(dns) = self.dns_sans.first() {
            return format!("mtls:dns:{}", dns.to_ascii_lowercase());
        }
        if let Some(cn) = &self.common_name {
            return format!("mtls:cn:{cn}");
        }
        format!("mtls:sha256:{}", self.sha256_fingerprint)
    }
}

fn parse_certs_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, A2aError> {
    if pem.len() > MAX_TLS_PEM_BYTES {
        return Err(A2aError::payload_too_large(
            "TLS certificate PEM exceeds maximum size",
            MAX_TLS_PEM_BYTES,
        ));
    }
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        if certs.len() >= MAX_TLS_CERTS {
            return Err(A2aError::invalid_field(
                "tls.cert",
                format!("certificate chain exceeds maximum of {MAX_TLS_CERTS} certificates"),
            ));
        }
        let cert = item.map_err(|err| {
            A2aError::invalid_field("tls.cert", format!("invalid PEM certificate: {err}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(A2aError::invalid_field(
            "tls.cert",
            "PEM input contains no certificates",
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &SecretString) -> Result<PrivateKeyDer<'static>, A2aError> {
    let raw = pem.expose_secret();
    if raw.len() > MAX_TLS_PEM_BYTES {
        return Err(A2aError::payload_too_large(
            "TLS private key PEM exceeds maximum size",
            MAX_TLS_PEM_BYTES,
        ));
    }
    PrivateKeyDer::from_pem_slice(raw.as_bytes()).map_err(|_err| {
        A2aError::invalid_field(
            "tls.privateKey",
            "invalid or missing PEM private key (details redacted)",
        )
    })
}

fn build_root_store_from_pem(ca_pem: &str) -> Result<RootCertStore, A2aError> {
    let mut roots = RootCertStore::empty();
    for cert in parse_certs_pem(ca_pem)? {
        roots.add(cert).map_err(|err| {
            A2aError::invalid_field("tls.clientCaPem", format!("invalid CA certificate: {err}"))
        })?;
    }
    Ok(roots)
}

fn parse_crls_pem(
    crl_pems: &[String],
) -> Result<Vec<CertificateRevocationListDer<'static>>, A2aError> {
    let mut out = Vec::new();
    for pem in crl_pems {
        if pem.len() > MAX_TLS_PEM_BYTES {
            return Err(A2aError::payload_too_large(
                "TLS CRL PEM exceeds maximum size",
                MAX_TLS_PEM_BYTES,
            ));
        }
        let mut found_any = false;
        for item in CertificateRevocationListDer::pem_slice_iter(pem.as_bytes()) {
            if out.len() >= MAX_TLS_CERTS {
                return Err(A2aError::invalid_field(
                    "tls.clientCrlsPem",
                    format!("CRL bundle exceeds maximum of {MAX_TLS_CERTS} CRLs"),
                ));
            }
            let crl = item.map_err(|err| {
                A2aError::invalid_field("tls.clientCrlsPem", format!("invalid PEM CRL: {err}"))
            })?;
            out.push(crl);
            found_any = true;
        }
        if !found_any {
            return Err(A2aError::invalid_field(
                "tls.clientCrlsPem",
                "PEM CRL input contains no X.509 CRL entries",
            ));
        }
    }
    Ok(out)
}
