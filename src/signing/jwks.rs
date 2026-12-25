//! JSON Web Key (JWK), JSON Web Key Set (JWKS), signing/verifying key representations (`EdDSA`,
//! `ES256`, `RS256`), and key store lifecycle management (expiration, `not_before`, revocation).

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use p256::{
    EncodedPoint,
    ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey},
};
use pkcs8::DecodePrivateKey as _;
use rsa::{
    BigUint, RsaPrivateKey, RsaPublicKey, pkcs1::DecodeRsaPrivateKey as _,
    traits::PublicKeyParts as _,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{error::A2aError, model::Timestamp};

/// Minimum permitted RSA modulus length in bits (2048-bit security floor).
pub const MIN_RSA_MODULUS_BITS: usize = 2_048;

/// Maximum permitted RSA modulus length in bits (4096-bit `DoS` ceiling aligned with `rsa` crate).
pub const MAX_RSA_MODULUS_BITS: usize = 4_096;

/// Maximum PEM document size accepted for key import (64 KiB).
pub const MAX_KEY_PEM_BYTES: usize = 64 * 1024;

/// Maximum JWKS JSON document size accepted (1 MiB).
pub const MAX_JWKS_BYTES: usize = 1024 * 1024;

/// Maximum number of keys accepted in a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 256;

/// Supported RFC 7515 / RFC 7518 asymmetric JWS signing algorithms for A2A Agent Cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwsAlgorithm {
    /// Ed25519 (`"EdDSA"`).
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA using NIST P-256 and SHA-256 (`"ES256"`).
    #[serde(rename = "ES256")]
    Es256,
    /// RSASSA-PKCS1-v1_5 using SHA-256 (`"RS256"`).
    #[serde(rename = "RS256")]
    Rs256,
}

impl JwsAlgorithm {
    /// Canonical JWS `alg` header string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
        }
    }

    /// Strictly parse a JWS `alg` header value, explicitly rejecting `"none"` and unsupported or
    /// symmetric algorithms.
    pub fn parse_strict(alg: &str) -> Result<Self, A2aError> {
        if alg.eq_ignore_ascii_case("none") {
            return Err(A2aError::signature(
                "JWS algorithm `none` is unconditionally rejected",
            ));
        }
        match alg {
            "EdDSA" => Ok(Self::EdDsa),
            "ES256" => Ok(Self::Es256),
            "RS256" => Ok(Self::Rs256),
            other => Err(A2aError::signature(format!(
                "unsupported or disallowed JWS algorithm `{other}`"
            ))),
        }
    }
}

impl fmt::Display for JwsAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Public JWK object supporting `OKP` (Ed25519), `EC` (P-256), and `RSA` keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    /// Key type (`"OKP"`, `"EC"`, or `"RSA"`).
    pub kty: String,
    /// Optional key ID (`kid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Optional public key use (`"sig"` expected).
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    /// Optional key operations (`["verify"]` expected if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<String>>,
    /// Optional pinned JWS algorithm (`"EdDSA"`, `"ES256"`, `"RS256"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// Curve name for `OKP` (`"Ed25519"`) or `EC` (`"P-256"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    /// Base64url-encoded X coordinate (`EC`) or public key bytes (`OKP`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    /// Base64url-encoded Y coordinate (`EC`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    /// Base64url-encoded RSA modulus (`RSA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    /// Base64url-encoded RSA public exponent (`RSA`, JSON key `"e"`).
    #[serde(default, rename = "e", skip_serializing_if = "Option::is_none")]
    pub exponent: Option<String>,
    /// Optional Unix timestamp after which this key is invalid (`exp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    /// Optional Unix timestamp before which this key is not yet valid (`nbf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
}

/// JSON Web Key Set (`{ "keys": [ ... ] }`) per RFC 7517.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    /// Public keys advertised by an agent provider.
    pub keys: Vec<PublicJwk>,
}

impl Jwks {
    /// Parse a JWKS JSON document with strict size and entry count bounds.
    pub fn from_json(json: &str) -> Result<Self, A2aError> {
        if json.len() > MAX_JWKS_BYTES {
            return Err(A2aError::payload_too_large(
                "JWKS document exceeds maximum permitted size",
                MAX_JWKS_BYTES,
            ));
        }
        let parsed: Self = serde_json::from_str(json)
            .map_err(|err| A2aError::signature(format!("invalid JWKS JSON: {err}")))?;
        if parsed.keys.len() > MAX_JWKS_KEYS {
            return Err(A2aError::signature(format!(
                "JWKS contains {} keys, exceeding maximum of {MAX_JWKS_KEYS}",
                parsed.keys.len()
            )));
        }
        Ok(parsed)
    }
}

/// Validated public verification key pinned to its cryptographic algorithm.
#[derive(Clone)]
pub enum PublicSigningKey {
    /// Ed25519 verifying key (`EdDSA`).
    Ed25519(Ed25519VerifyingKey),
    /// NIST P-256 ECDSA verifying key (`ES256`).
    P256(P256VerifyingKey),
    /// RSA public key >= 2048 bits (`RS256`).
    Rsa(RsaPublicKey),
}

impl fmt::Debug for PublicSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(_) => formatter.write_str("PublicSigningKey::Ed25519"),
            Self::P256(_) => formatter.write_str("PublicSigningKey::P256"),
            Self::Rsa(key) => formatter
                .debug_tuple("PublicSigningKey::Rsa")
                .field(&key.n().bits())
                .finish(),
        }
    }
}

impl PublicSigningKey {
    /// Algorithm pinned to this public key type.
    pub const fn algorithm(&self) -> JwsAlgorithm {
        match self {
            Self::Ed25519(_) => JwsAlgorithm::EdDsa,
            Self::P256(_) => JwsAlgorithm::Es256,
            Self::Rsa(_) => JwsAlgorithm::Rs256,
        }
    }

    /// Construct from a raw 32-byte Ed25519 public key, rejecting weak small-order points.
    pub fn from_ed25519_bytes(bytes: &[u8; 32]) -> Result<Self, A2aError> {
        let key = Ed25519VerifyingKey::from_bytes(bytes)
            .map_err(|err| A2aError::signature(format!("invalid Ed25519 public key: {err}")))?;
        if key.is_weak() {
            return Err(A2aError::signature(
                "rejected weak small-order Ed25519 public key",
            ));
        }
        Ok(Self::Ed25519(key))
    }

    /// Parse and validate a [`PublicJwk`], enforcing key-use, key-ops, algorithm pinning, and
    /// cryptographic strength constraints.
    pub fn from_jwk(jwk: &PublicJwk) -> Result<Self, A2aError> {
        if let Some(key_use) = &jwk.key_use {
            if key_use != "sig" {
                return Err(A2aError::signature(format!(
                    "JWK `use` must be `sig`, got `{key_use}`"
                )));
            }
        }
        if let Some(ops) = &jwk.key_ops {
            if !ops.iter().any(|op| op == "verify") {
                return Err(A2aError::signature(
                    "JWK `key_ops` does not permit `verify`",
                ));
            }
        }

        let pinned_alg = jwk
            .alg
            .as_deref()
            .map(JwsAlgorithm::parse_strict)
            .transpose()?;

        let parsed =
            match jwk.kty.as_str() {
                "OKP" => {
                    if jwk.crv.as_deref() != Some("Ed25519") {
                        return Err(A2aError::signature(
                            "OKP JWK must specify `crv: \"Ed25519\"`",
                        ));
                    }
                    let x_b64 = jwk.x.as_deref().ok_or_else(|| {
                        A2aError::signature("OKP Ed25519 JWK missing `x` parameter")
                    })?;
                    let bytes = URL_SAFE_NO_PAD.decode(x_b64).map_err(|err| {
                        A2aError::signature(format!("invalid OKP `x` base64url: {err}"))
                    })?;
                    let array: [u8; 32] = bytes.try_into().map_err(|_err| {
                        A2aError::signature("OKP Ed25519 `x` must decode to exactly 32 bytes")
                    })?;
                    Self::from_ed25519_bytes(&array)?
                }
                "EC" => {
                    if jwk.crv.as_deref() != Some("P-256") {
                        return Err(A2aError::signature("EC JWK must specify `crv: \"P-256\"`"));
                    }
                    let x_b64 = jwk.x.as_deref().ok_or_else(|| {
                        A2aError::signature("EC P-256 JWK missing `x` coordinate")
                    })?;
                    let y_b64 = jwk.y.as_deref().ok_or_else(|| {
                        A2aError::signature("EC P-256 JWK missing `y` coordinate")
                    })?;
                    let x_bytes = URL_SAFE_NO_PAD.decode(x_b64).map_err(|err| {
                        A2aError::signature(format!("invalid EC `x` base64url: {err}"))
                    })?;
                    let y_bytes = URL_SAFE_NO_PAD.decode(y_b64).map_err(|err| {
                        A2aError::signature(format!("invalid EC `y` base64url: {err}"))
                    })?;
                    if x_bytes.len() != 32 || y_bytes.len() != 32 {
                        return Err(A2aError::signature(
                            "EC P-256 coordinates `x` and `y` must each be exactly 32 bytes",
                        ));
                    }
                    let mut sec1 = Vec::with_capacity(65);
                    sec1.push(0x04);
                    sec1.extend_from_slice(&x_bytes);
                    sec1.extend_from_slice(&y_bytes);
                    let point = EncodedPoint::from_bytes(&sec1).map_err(|err| {
                        A2aError::signature(format!("invalid P-256 SEC1 point encoding: {err}"))
                    })?;
                    let key = P256VerifyingKey::from_encoded_point(&point).map_err(|err| {
                        A2aError::signature(format!("invalid P-256 public key point: {err}"))
                    })?;
                    Self::P256(key)
                }
                "RSA" => {
                    let n_b64 = jwk
                        .n
                        .as_deref()
                        .ok_or_else(|| A2aError::signature("RSA JWK missing modulus `n`"))?;
                    let e_b64 = jwk
                        .exponent
                        .as_deref()
                        .ok_or_else(|| A2aError::signature("RSA JWK missing exponent `e`"))?;
                    let n_bytes = URL_SAFE_NO_PAD.decode(n_b64).map_err(|err| {
                        A2aError::signature(format!("invalid RSA `n` base64url: {err}"))
                    })?;
                    let e_bytes = URL_SAFE_NO_PAD.decode(e_b64).map_err(|err| {
                        A2aError::signature(format!("invalid RSA `e` base64url: {err}"))
                    })?;
                    if n_bytes.is_empty() || e_bytes.is_empty() {
                        return Err(A2aError::signature("RSA JWK `n` and `e` must be non-empty"));
                    }
                    let modulus = BigUint::from_bytes_be(&n_bytes);
                    let exponent = BigUint::from_bytes_be(&e_bytes);
                    let key = RsaPublicKey::new(modulus, exponent).map_err(|err| {
                        A2aError::signature(format!("invalid RSA public key parameters: {err}"))
                    })?;
                    validate_rsa_public_key(&key)?;
                    Self::Rsa(key)
                }
                other => {
                    return Err(A2aError::signature(format!(
                        "unsupported JWK key type `{other}`"
                    )));
                }
            };

        if let Some(expected_alg) = pinned_alg {
            if parsed.algorithm() != expected_alg {
                return Err(A2aError::signature(format!(
                    "JWK `alg` `{expected_alg}` does not match key type `{}`",
                    parsed.algorithm()
                )));
            }
        }
        Ok(parsed)
    }

    /// Export this public key as an RFC 7517 [`PublicJwk`].
    pub fn to_jwk(&self, kid: impl Into<String>) -> Result<PublicJwk, A2aError> {
        let kid_str = kid.into();
        match self {
            Self::Ed25519(key) => Ok(PublicJwk {
                kty: "OKP".to_owned(),
                kid: Some(kid_str),
                key_use: Some("sig".to_owned()),
                key_ops: Some(vec!["verify".to_owned()]),
                alg: Some(JwsAlgorithm::EdDsa.as_str().to_owned()),
                crv: Some("Ed25519".to_owned()),
                x: Some(URL_SAFE_NO_PAD.encode(key.as_bytes())),
                y: None,
                n: None,
                exponent: None,
                exp: None,
                nbf: None,
            }),
            Self::P256(key) => {
                let point = key.to_encoded_point(false);
                let encoded = point.as_bytes();
                let x_coord = encoded
                    .get(1..33)
                    .ok_or_else(|| A2aError::signature("P-256 key missing X coordinate"))?;
                let y_coord = encoded
                    .get(33..65)
                    .ok_or_else(|| A2aError::signature("P-256 key missing Y coordinate"))?;
                Ok(PublicJwk {
                    kty: "EC".to_owned(),
                    kid: Some(kid_str),
                    key_use: Some("sig".to_owned()),
                    key_ops: Some(vec!["verify".to_owned()]),
                    alg: Some(JwsAlgorithm::Es256.as_str().to_owned()),
                    crv: Some("P-256".to_owned()),
                    x: Some(URL_SAFE_NO_PAD.encode(x_coord)),
                    y: Some(URL_SAFE_NO_PAD.encode(y_coord)),
                    n: None,
                    exponent: None,
                    exp: None,
                    nbf: None,
                })
            }
            Self::Rsa(key) => Ok(PublicJwk {
                kty: "RSA".to_owned(),
                kid: Some(kid_str),
                key_use: Some("sig".to_owned()),
                key_ops: Some(vec!["verify".to_owned()]),
                alg: Some(JwsAlgorithm::Rs256.as_str().to_owned()),
                crv: None,
                x: None,
                y: None,
                n: Some(URL_SAFE_NO_PAD.encode(key.n().to_bytes_be())),
                exponent: Some(URL_SAFE_NO_PAD.encode(key.e().to_bytes_be())),
                exp: None,
                nbf: None,
            }),
        }
    }
}

fn validate_rsa_public_key(key: &RsaPublicKey) -> Result<(), A2aError> {
    let bits = key.n().bits();
    if bits < MIN_RSA_MODULUS_BITS {
        return Err(A2aError::signature(format!(
            "RSA key size {bits} bits is below minimum {MIN_RSA_MODULUS_BITS} bits"
        )));
    }
    if bits > MAX_RSA_MODULUS_BITS {
        return Err(A2aError::signature(format!(
            "RSA key size {bits} bits exceeds maximum {MAX_RSA_MODULUS_BITS} bits"
        )));
    }
    let exp_bytes = key.e().to_bytes_be();
    let last_byte = exp_bytes.last().copied().unwrap_or(0);
    if last_byte & 1 == 0 || *key.e() < BigUint::from(3_u32) {
        return Err(A2aError::signature(
            "RSA public exponent must be odd and >= 3",
        ));
    }
    Ok(())
}

/// Private signing key supporting `EdDSA` (Ed25519), `ES256` (P-256), and `RS256` (RSA >= 2048).
///
/// Key material is zeroized on drop and strictly redacted in `Debug`.
pub struct PrivateSigningKey {
    kid: String,
    inner: PrivateKeyInner,
}

enum PrivateKeyInner {
    Ed25519(Ed25519SigningKey),
    P256(P256SigningKey),
    Rsa(Box<RsaPrivateKey>),
}

impl Drop for PrivateSigningKey {
    fn drop(&mut self) {
        if let PrivateKeyInner::P256(key) = &mut self.inner {
            // `p256::ecdsa::SigningKey` implements ZeroizeOnDrop internally; Ed25519SigningKey
            // zeroizes via `ed25519-dalek` default `zeroize` feature; RsaPrivateKey implements
            // ZeroizeOnDrop via `rsa`.
            let _ = key;
        }
        self.kid.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateSigningKey {}

impl fmt::Debug for PrivateSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateSigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm())
            .field("inner", &"<REDACTED>")
            .finish()
    }
}

impl PrivateSigningKey {
    /// Construct an `EdDSA` signer from a raw 32-byte Ed25519 seed.
    pub fn from_ed25519_seed(kid: impl Into<String>, seed: [u8; 32]) -> Result<Self, A2aError> {
        let kid_str = validate_kid(&kid.into())?;
        let mut seed_buf = seed;
        let signing = Ed25519SigningKey::from_bytes(&seed_buf);
        seed_buf.zeroize();
        Ok(Self {
            kid: kid_str,
            inner: PrivateKeyInner::Ed25519(signing),
        })
    }

    /// Construct an `ES256` signer from a raw 32-byte NIST P-256 private scalar.
    pub fn from_p256_bytes(kid: impl Into<String>, scalar: [u8; 32]) -> Result<Self, A2aError> {
        let kid_str = validate_kid(&kid.into())?;
        let mut scalar_buf = scalar;
        let result = P256SigningKey::from_slice(&scalar_buf)
            .map_err(|err| A2aError::signature(format!("invalid P-256 private key bytes: {err}")));
        scalar_buf.zeroize();
        Ok(Self {
            kid: kid_str,
            inner: PrivateKeyInner::P256(result?),
        })
    }

    /// Construct an `ES256` signer from a PKCS#8 PEM document.
    pub fn from_p256_pkcs8_pem(kid: impl Into<String>, pem: &str) -> Result<Self, A2aError> {
        let kid_str = validate_kid(&kid.into())?;
        validate_pem_bounds(pem)?;
        let secret = p256::SecretKey::from_pkcs8_pem(pem.trim())
            .map_err(|_err| A2aError::signature("failed parsing P-256 PKCS#8 PEM private key"))?;
        Ok(Self {
            kid: kid_str,
            inner: PrivateKeyInner::P256(P256SigningKey::from(secret)),
        })
    }

    /// Construct an `RS256` signer from an [`RsaPrivateKey`], enforcing the 2048-bit minimum.
    pub fn from_rsa_private_key(
        kid: impl Into<String>,
        key: RsaPrivateKey,
    ) -> Result<Self, A2aError> {
        let kid_str = validate_kid(&kid.into())?;
        validate_rsa_public_key(&RsaPublicKey::from(&key))?;
        Ok(Self {
            kid: kid_str,
            inner: PrivateKeyInner::Rsa(Box::new(key)),
        })
    }

    /// Construct an `RS256` signer from a PKCS#8 or PKCS#1 PEM document, enforcing 2048-bit minimum.
    pub fn from_rsa_pem(kid: impl Into<String>, pem: &str) -> Result<Self, A2aError> {
        let kid_str = validate_kid(&kid.into())?;
        validate_pem_bounds(pem)?;
        let trimmed = pem.trim();
        let key = RsaPrivateKey::from_pkcs8_pem(trimmed)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(trimmed))
            .map_err(|_err| {
                A2aError::signature("failed parsing RSA PKCS#8/PKCS#1 PEM private key")
            })?;
        validate_rsa_public_key(&RsaPublicKey::from(&key))?;
        Ok(Self {
            kid: kid_str,
            inner: PrivateKeyInner::Rsa(Box::new(key)),
        })
    }

    /// Key identifier (`kid`) placed in the JWS protected header.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// JWS algorithm bound to this signing key.
    pub const fn algorithm(&self) -> JwsAlgorithm {
        match &self.inner {
            PrivateKeyInner::Ed25519(_) => JwsAlgorithm::EdDsa,
            PrivateKeyInner::P256(_) => JwsAlgorithm::Es256,
            PrivateKeyInner::Rsa(_) => JwsAlgorithm::Rs256,
        }
    }

    /// Derive the corresponding [`PublicSigningKey`].
    pub fn public_key(&self) -> PublicSigningKey {
        match &self.inner {
            PrivateKeyInner::Ed25519(key) => PublicSigningKey::Ed25519(key.verifying_key()),
            PrivateKeyInner::P256(key) => PublicSigningKey::P256(*key.verifying_key()),
            PrivateKeyInner::Rsa(key) => PublicSigningKey::Rsa(RsaPublicKey::from(key.as_ref())),
        }
    }

    /// Export the public half as an RFC 7517 [`PublicJwk`].
    pub fn to_public_jwk(&self) -> Result<PublicJwk, A2aError> {
        self.public_key().to_jwk(&self.kid)
    }

    /// Compute the raw JWS signature bytes over `signing_input`.
    pub(crate) fn sign_raw(&self, signing_input: &[u8]) -> Vec<u8> {
        match &self.inner {
            PrivateKeyInner::Ed25519(key) => {
                let sig = ed25519_dalek::Signer::sign(key, signing_input);
                sig.to_bytes().to_vec()
            }
            PrivateKeyInner::P256(key) => {
                // RFC 7518 Section 3.4: ES256 uses fixed-width 64-byte IEEE P1363 `R || S` with
                // canonical low-S normalization to prevent signature malleability.
                let sig: p256::ecdsa::Signature =
                    p256::ecdsa::signature::Signer::sign(key, signing_input);
                let canonical = sig.normalize_s().unwrap_or(sig);
                canonical.to_bytes().to_vec()
            }
            PrivateKeyInner::Rsa(key) => {
                use rsa::{
                    pkcs1v15::SigningKey,
                    signature::{SignatureEncoding as _, Signer as _},
                };
                let signer = SigningKey::<sha2::Sha256>::new(key.as_ref().clone());
                let sig = signer.sign(signing_input);
                sig.to_bytes().to_vec()
            }
        }
    }
}

/// Entry stored inside a [`KeyStore`] with lifecycle metadata (expiration, `not_before`,
/// revocation).
#[derive(Debug, Clone)]
pub struct VerificationKeyEntry {
    /// Key ID (`kid`).
    pub kid: String,
    /// Validated public verification key.
    pub key: PublicSigningKey,
    /// Optional earliest validity timestamp (`nbf`).
    pub not_before: Option<Timestamp>,
    /// Optional expiration timestamp (`exp`).
    pub expires_at: Option<Timestamp>,
    /// Explicit revocation flag.
    pub revoked: bool,
}

impl VerificationKeyEntry {
    /// Construct an active verification key entry with no expiration.
    pub fn new(kid: impl Into<String>, key: PublicSigningKey) -> Self {
        Self {
            kid: kid.into(),
            key,
            not_before: None,
            expires_at: None,
            revoked: false,
        }
    }

    /// Set the earliest valid timestamp (`nbf`).
    pub const fn with_not_before(mut self, not_before: Timestamp) -> Self {
        self.not_before = Some(not_before);
        self
    }

    /// Set the expiration timestamp (`exp`).
    pub const fn with_expires_at(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Check whether this key is currently active (not revoked, not before `nbf`, not expired).
    pub fn check_active(&self, now: Timestamp) -> Result<(), A2aError> {
        if self.revoked {
            return Err(A2aError::signature(format!(
                "signing key `{}` has been revoked",
                self.kid
            )));
        }
        if let Some(nbf) = self.not_before {
            if now < nbf {
                return Err(A2aError::signature(format!(
                    "signing key `{}` is not valid before {nbf}",
                    self.kid
                )));
            }
        }
        if let Some(exp) = self.expires_at {
            if now >= exp {
                return Err(A2aError::signature(format!(
                    "signing key `{}` expired at {exp}",
                    self.kid
                )));
            }
        }
        Ok(())
    }
}

/// Trusted verification key store supporting JWKS loading, key rotation, expiration, and
/// revocation.
#[derive(Debug, Clone, Default)]
pub struct KeyStore {
    entries: BTreeMap<String, VerificationKeyEntry>,
}

impl KeyStore {
    /// Create an empty key store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a key store from an RFC 7517 [`Jwks`].
    ///
    /// Every key in the JWKS must have a valid, unique `kid`. Duplicate `kid` values are rejected
    /// fail-closed rather than silently overwriting earlier entries.
    pub fn from_jwks(jwks: &Jwks) -> Result<Self, A2aError> {
        let mut store = Self::new();
        for jwk in &jwks.keys {
            let raw_kid = jwk.kid.as_deref().ok_or_else(|| {
                A2aError::signature("JWKS entry missing required `kid` parameter")
            })?;
            let kid = validate_kid(raw_kid)?;
            if store.entries.contains_key(&kid) {
                return Err(A2aError::signature(format!(
                    "JWKS contains duplicate `kid` `{kid}`"
                )));
            }
            let public_key = PublicSigningKey::from_jwk(jwk)?;
            let mut entry = VerificationKeyEntry::new(kid, public_key);
            if let Some(nbf) = jwk.nbf {
                entry.not_before = Some(Timestamp::new(nbf, 0)?);
            }
            if let Some(exp) = jwk.exp {
                entry.expires_at = Some(Timestamp::new(exp, 0)?);
            }
            store.insert(entry);
        }
        Ok(store)
    }

    /// Insert or replace a key entry by its `kid`.
    pub fn insert(&mut self, entry: VerificationKeyEntry) {
        self.entries.insert(entry.kid.clone(), entry);
    }

    /// Insert a key entry ONLY if no entry (active OR revoked) already exists for `entry.kid`.
    ///
    /// Returns `true` if inserted, or `false` if a pinned or revoked key with the same `kid`
    /// already exists and was preserved untouched.
    pub fn insert_if_absent(&mut self, entry: VerificationKeyEntry) -> bool {
        if self.entries.contains_key(&entry.kid) {
            return false;
        }
        self.entries.insert(entry.kid.clone(), entry);
        true
    }

    /// Convenience helper to insert an active key with no expiration.
    pub fn insert_key(&mut self, kid: impl Into<String>, key: PublicSigningKey) {
        self.insert(VerificationKeyEntry::new(kid, key));
    }

    /// Look up a key entry by `kid`.
    pub fn get(&self, kid: &str) -> Option<&VerificationKeyEntry> {
        self.entries.get(kid)
    }

    /// Revoke a key by `kid`. Returns `true` if the key existed in the store.
    pub fn revoke(&mut self, kid: &str) -> bool {
        if let Some(entry) = self.entries.get_mut(kid) {
            entry.revoked = true;
            true
        } else {
            false
        }
    }

    /// Export all non-revoked keys in this store as a [`Jwks`].
    pub fn to_jwks(&self) -> Result<Jwks, A2aError> {
        let mut keys = Vec::new();
        for entry in self.entries.values() {
            if entry.revoked {
                continue;
            }
            let mut jwk = entry.key.to_jwk(&entry.kid)?;
            jwk.nbf = entry.not_before.map(Timestamp::seconds);
            jwk.exp = entry.expires_at.map(Timestamp::seconds);
            keys.push(jwk);
        }
        Ok(Jwks { keys })
    }
}

pub(crate) fn validate_kid(kid: &str) -> Result<String, A2aError> {
    if kid.is_empty() || kid.len() > 256 || kid.chars().any(char::is_control) || kid != kid.trim() {
        return Err(A2aError::signature(
            "signing key `kid` must be non-empty, <= 256 bytes, and contain no control characters or leading/trailing whitespace",
        ));
    }
    Ok(kid.to_owned())
}

fn validate_pem_bounds(pem: &str) -> Result<(), A2aError> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err(A2aError::signature("private key PEM must not be empty"));
    }
    if trimmed.len() > MAX_KEY_PEM_BYTES {
        return Err(A2aError::payload_too_large(
            "private key PEM exceeds maximum permitted size",
            MAX_KEY_PEM_BYTES,
        ));
    }
    Ok(())
}
