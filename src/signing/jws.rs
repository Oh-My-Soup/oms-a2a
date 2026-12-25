//! RFC 7515 JSON Web Signature (JWS) generation and verification for A2A Agent Cards
//! (`EdDSA`, `ES256`, `RS256`) with strict header validation, algorithm pinning, and multi-signature
//! key rotation support.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::{
    error::A2aError,
    model::{AgentCard, AgentCardSignature, MetadataMap, Timestamp},
    net_policy::{NetPolicy, UrlPurpose},
    signing::{
        jcs::{canonicalize_agent_card, canonicalize_agent_card_json},
        jwks::{JwsAlgorithm, KeyStore, PrivateSigningKey, PublicSigningKey, validate_kid},
    },
};

/// Maximum permitted length of a decoded JWS protected header JSON object (8 KiB).
pub const MAX_PROTECTED_HEADER_BYTES: usize = 8 * 1024;

/// Maximum permitted raw signature byte length (512 bytes — covers RSA 4096-bit signatures).
pub const MAX_SIGNATURE_BYTES: usize = 512;

/// Maximum number of JWS signatures verified on a single [`AgentCard`] (`CS-37`).
pub const MAX_CARD_SIGNATURES: usize = 16;

/// Decoded and validated RFC 7515 JWS Protected Header for an A2A [`AgentCardSignature`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsProtectedHeader {
    /// JWS signing algorithm (`"EdDSA"`, `"ES256"`, or `"RS256"`).
    pub alg: JwsAlgorithm,
    /// Optional media type (recommended `"JOSE"` per A2A Section 8.4.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Key ID referencing the signing key in the provider's key store or JWKS.
    pub kid: String,
    /// Optional HTTPS URL pointing to the provider's JWKS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jku: Option<String>,
}

/// Optional parameters when creating an [`AgentCardSignature`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SigningOptions {
    /// Optional `typ` header override (defaults to `Some("JOSE")` per Section 8.4.2).
    pub typ: Option<String>,
    /// Optional `jku` HTTPS JWKS URL to embed in the protected header.
    pub jku: Option<String>,
    /// Optional unprotected JWS `header` object.
    pub unprotected_header: Option<MetadataMap>,
}

/// Multi-signature verification mode (Section 8.4.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum VerificationMode {
    /// Succeed if at least one signature verifies against an active trusted key (supports key
    /// rotation where older keys are retired while newer keys are valid).
    #[default]
    AnyValid,
    /// Require every signature present on the Agent Card to verify against an active trusted key.
    AllValid,
}

/// Policy governing Agent Card JWS verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationPolicy {
    /// Evaluation time used for `nbf` and `exp` key lifecycle checks.
    pub now: Timestamp,
    /// Multi-signature requirement (`AnyValid` vs `AllValid`).
    pub mode: VerificationMode,
    /// Explicit algorithm allow-list (fail-closed: empty rejects all algorithms; defaults to all 3
    /// safe asymmetric algorithms: `EdDSA`, `ES256`, `RS256`).
    pub allowed_algorithms: Vec<JwsAlgorithm>,
    /// Whether `typ` header must be `"JOSE"` if present.
    pub require_jose_typ_if_present: bool,
}

impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            now: Timestamp::now_utc(),
            mode: VerificationMode::AnyValid,
            allowed_algorithms: vec![
                JwsAlgorithm::EdDsa,
                JwsAlgorithm::Es256,
                JwsAlgorithm::Rs256,
            ],
            require_jose_typ_if_present: false,
        }
    }
}

/// Record of a single signature that verified cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    /// Zero-based index in `AgentCard.signatures`.
    pub index: usize,
    /// Verified key ID (`kid`).
    pub kid: String,
    /// Verified JWS algorithm.
    pub algorithm: JwsAlgorithm,
    /// Optional `jku` from the protected header.
    pub jku: Option<String>,
}

/// Diagnostic failure recorded for an individual signature during multi-signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFailure {
    /// Zero-based index in `AgentCard.signatures`.
    pub index: usize,
    /// Key ID if the protected header parsed cleanly.
    pub kid: Option<String>,
    /// Safe diagnostic failure reason.
    pub reason: String,
}

/// Aggregate result of verifying an [`AgentCard`]'s signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    /// Signatures that passed full cryptographic and lifecycle verification.
    pub verified: Vec<VerifiedSignature>,
    /// Signatures that failed validation or verification.
    pub failed: Vec<SignatureFailure>,
}

/// Sign an [`AgentCard`] using RFC 8785 JCS canonicalization and RFC 7515 JWS.
pub fn sign_agent_card(
    card: &AgentCard,
    signer: &PrivateSigningKey,
    options: &SigningOptions,
) -> Result<AgentCardSignature, A2aError> {
    if let Some(jku) = &options.jku {
        validate_jku_url(jku)?;
    }

    let canonical_payload = canonicalize_agent_card(card)?;
    let header = JwsProtectedHeader {
        alg: signer.algorithm(),
        typ: Some(options.typ.clone().unwrap_or_else(|| "JOSE".to_owned())),
        kid: signer.kid().to_owned(),
        jku: options.jku.clone(),
    };

    // Enforce RFC 7515 Section 7.2.1 disjointness between protected and unprotected headers.
    if let Some(unprotected) = &options.unprotected_header {
        let mut protected_keys = BTreeSet::from(["alg", "kid"]);
        if header.typ.is_some() {
            protected_keys.insert("typ");
        }
        if header.jku.is_some() {
            protected_keys.insert("jku");
        }
        for key in unprotected.keys() {
            if protected_keys.contains(key.as_str()) {
                return Err(A2aError::signature(format!(
                    "JWS protected and unprotected headers share duplicate parameter `{key}` (RFC 7515 Section 7.2.1)"
                )));
            }
        }
    }

    let header_json = serde_json::to_vec(&header).map_err(|err| {
        A2aError::signature(format!("failed serializing JWS protected header: {err}"))
    })?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(canonical_payload.as_bytes());
    let signing_input = format!("{protected_b64}.{payload_b64}");

    let raw_signature = signer.sign_raw(signing_input.as_bytes());
    let signature_b64 = URL_SAFE_NO_PAD.encode(&raw_signature);

    Ok(AgentCardSignature {
        protected: protected_b64,
        signature: signature_b64,
        header: options.unprotected_header.clone(),
    })
}

/// Sign an [`AgentCard`] and append the resulting [`AgentCardSignature`] to `card.signatures`.
pub fn sign_agent_card_in_place(
    card: &mut AgentCard,
    signer: &PrivateSigningKey,
    options: &SigningOptions,
) -> Result<AgentCardSignature, A2aError> {
    let signature = sign_agent_card(card, signer, options)?;
    card.signatures.push(signature.clone());
    Ok(signature)
}

/// Decode and strictly validate a base64url-encoded JWS protected header.
pub fn parse_protected_header(protected_b64: &str) -> Result<JwsProtectedHeader, A2aError> {
    parse_protected_header_with_keys(protected_b64).map(|(header, _keys)| header)
}

fn parse_protected_header_with_keys(
    protected_b64: &str,
) -> Result<(JwsProtectedHeader, BTreeSet<String>), A2aError> {
    if protected_b64.is_empty() || protected_b64.contains('=') {
        return Err(A2aError::signature(
            "JWS protected header must be non-empty unpadded base64url",
        ));
    }
    let max_b64_len = max_unpadded_base64_len(MAX_PROTECTED_HEADER_BYTES);
    if protected_b64.len() > max_b64_len {
        return Err(A2aError::payload_too_large(
            "JWS protected header exceeds maximum permitted size",
            MAX_PROTECTED_HEADER_BYTES,
        ));
    }
    let decoded = URL_SAFE_NO_PAD.decode(protected_b64).map_err(|err| {
        A2aError::signature(format!("invalid base64url in JWS protected header: {err}"))
    })?;
    if decoded.len() > MAX_PROTECTED_HEADER_BYTES {
        return Err(A2aError::payload_too_large(
            "JWS protected header exceeds maximum permitted size",
            MAX_PROTECTED_HEADER_BYTES,
        ));
    }
    let raw_val: serde_json::Value = serde_json::from_slice(&decoded).map_err(|err| {
        A2aError::signature(format!("JWS protected header is not valid JSON: {err}"))
    })?;
    let Some(obj) = raw_val.as_object() else {
        return Err(A2aError::signature(
            "JWS protected header must be a JSON object",
        ));
    };

    // RFC 7515 Section 4.1.11: reject any critical (`crit`) header extensions since none are
    // supported by this verifier.
    if obj.contains_key("crit") {
        return Err(A2aError::signature(
            "JWS protected header contains unsupported `crit` critical extensions (RFC 7515 Section 4.1.11)",
        ));
    }

    // RFC 7797 Section 3: reject unencoded payload (`b64: false`) or malformed non-boolean `b64`.
    if let Some(b64_val) = obj.get("b64") {
        if b64_val.as_bool() != Some(true) {
            return Err(A2aError::signature(
                "JWS protected header `b64: false` (RFC 7797 unencoded payload) is not supported",
            ));
        }
    }

    let alg_str = obj
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| A2aError::signature("JWS protected header missing string `alg`"))?;
    let alg = JwsAlgorithm::parse_strict(alg_str)?;

    let raw_kid = obj
        .get("kid")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            A2aError::signature("JWS protected header missing non-empty string `kid`")
        })?;
    let kid = validate_kid(raw_kid)?;

    let typ = match obj.get("typ") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(val)) => Some(val.clone()),
        Some(_) => {
            return Err(A2aError::signature(
                "JWS protected header `typ` must be a string",
            ));
        }
    };

    let jku = match obj.get("jku") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(val)) => {
            validate_jku_url(val)?;
            Some(val.clone())
        }
        Some(_) => {
            return Err(A2aError::signature(
                "JWS protected header `jku` must be a string",
            ));
        }
    };

    let keys: BTreeSet<String> = obj.keys().cloned().collect();
    Ok((JwsProtectedHeader { alg, typ, kid, jku }, keys))
}

/// Verify all signatures on a typed [`AgentCard`] against `key_store` and `policy`.
pub fn verify_agent_card(
    card: &AgentCard,
    key_store: &KeyStore,
    policy: &VerificationPolicy,
) -> Result<VerificationReport, A2aError> {
    let canonical_payload = canonicalize_agent_card(card)?;
    verify_signatures_over_canonical(&canonical_payload, &card.signatures, key_store, policy)
}

/// Verify signatures on a raw JSON [`serde_json::Value`] Agent Card against `key_store` and
/// `policy`.
pub fn verify_agent_card_json(
    card_json: &serde_json::Value,
    key_store: &KeyStore,
    policy: &VerificationPolicy,
) -> Result<VerificationReport, A2aError> {
    let signatures: Vec<AgentCardSignature> = match card_json.get("signatures") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(val) => serde_json::from_value(val.clone())
            .map_err(|err| A2aError::signature(format!("invalid `signatures` array: {err}")))?,
    };
    let canonical_payload = canonicalize_agent_card_json(card_json)?;
    verify_signatures_over_canonical(&canonical_payload, &signatures, key_store, policy)
}

fn verify_signatures_over_canonical(
    canonical_payload: &str,
    signatures: &[AgentCardSignature],
    key_store: &KeyStore,
    policy: &VerificationPolicy,
) -> Result<VerificationReport, A2aError> {
    if signatures.is_empty() {
        return Err(A2aError::signature("AgentCard contains no JWS signatures"));
    }
    if signatures.len() > MAX_CARD_SIGNATURES {
        return Err(A2aError::payload_too_large(
            "AgentCard exceeds maximum permitted number of JWS signatures",
            MAX_CARD_SIGNATURES,
        ));
    }
    if policy.allowed_algorithms.is_empty() {
        return Err(A2aError::signature(
            "verification policy `allowed_algorithms` must not be empty",
        ));
    }

    let payload_b64 = URL_SAFE_NO_PAD.encode(canonical_payload.as_bytes());
    let mut verified = Vec::new();
    let mut failed = Vec::new();

    for (index, sig_obj) in signatures.iter().enumerate() {
        match verify_single_signature(index, sig_obj, &payload_b64, key_store, policy) {
            Ok(ok) => verified.push(ok),
            Err((kid, reason)) => failed.push(SignatureFailure { index, kid, reason }),
        }
    }

    let succeeded = match policy.mode {
        VerificationMode::AnyValid => !verified.is_empty(),
        VerificationMode::AllValid => failed.is_empty() && !verified.is_empty(),
    };

    if succeeded {
        Ok(VerificationReport { verified, failed })
    } else {
        let summary = failed
            .iter()
            .map(|item| format!("sig[{}]: {}", item.index, item.reason))
            .collect::<Vec<_>>()
            .join("; ");
        Err(A2aError::signature(format!(
            "AgentCard signature verification failed ({summary})"
        )))
    }
}

fn verify_single_signature(
    index: usize,
    sig_obj: &AgentCardSignature,
    payload_b64: &str,
    key_store: &KeyStore,
    policy: &VerificationPolicy,
) -> Result<VerifiedSignature, (Option<String>, String)> {
    let (header, protected_keys) = parse_protected_header_with_keys(&sig_obj.protected)
        .map_err(|err| (None, err.public_message()))?;
    let kid = Some(header.kid.clone());

    // RFC 7515 Section 7.2.1: protected and unprotected header parameter names MUST be disjoint.
    if let Some(unprotected) = &sig_obj.header {
        for key in unprotected.keys() {
            if protected_keys.contains(key) {
                return Err((
                    kid,
                    format!(
                        "JWS protected and unprotected headers share duplicate parameter `{key}` (RFC 7515 Section 7.2.1)"
                    ),
                ));
            }
        }
    }

    if policy.require_jose_typ_if_present {
        if let Some(typ) = &header.typ {
            if typ != "JOSE" {
                return Err((
                    kid,
                    format!("unexpected JWS `typ` `{typ}`, expected `JOSE`"),
                ));
            }
        }
    }

    if !policy.allowed_algorithms.contains(&header.alg) {
        return Err((
            kid,
            format!(
                "JWS algorithm `{}` is not allowed by verification policy",
                header.alg
            ),
        ));
    }

    if sig_obj.signature.is_empty() || sig_obj.signature.contains('=') {
        return Err((
            kid,
            "JWS signature must be non-empty unpadded base64url".to_owned(),
        ));
    }
    let max_sig_b64 = max_unpadded_base64_len(MAX_SIGNATURE_BYTES);
    if sig_obj.signature.len() > max_sig_b64 {
        return Err((
            kid,
            "JWS signature exceeds maximum permitted length".to_owned(),
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD.decode(&sig_obj.signature).map_err(|err| {
        (
            kid.clone(),
            format!("invalid base64url in JWS signature: {err}"),
        )
    })?;
    if sig_bytes.is_empty() || sig_bytes.len() > MAX_SIGNATURE_BYTES {
        return Err((kid, "JWS signature length is invalid".to_owned()));
    }

    let entry = key_store.get(&header.kid).ok_or_else(|| {
        (
            kid.clone(),
            format!("unknown signing key `kid`: `{}`", header.kid),
        )
    })?;

    entry
        .check_active(policy.now)
        .map_err(|err| (kid.clone(), err.public_message()))?;

    // Strict algorithm pinning: prevent algorithm / key-type confusion attacks.
    if entry.key.algorithm() != header.alg {
        return Err((
            kid,
            format!(
                "algorithm confusion rejected: header `alg` is `{}` but key `{}` requires `{}`",
                header.alg,
                entry.kid,
                entry.key.algorithm()
            ),
        ));
    }

    let signing_input = format!("{}.{payload_b64}", sig_obj.protected);
    verify_raw_signature(&entry.key, signing_input.as_bytes(), &sig_bytes)
        .map_err(|err| (kid, err.public_message()))?;

    Ok(VerifiedSignature {
        index,
        kid: header.kid,
        algorithm: header.alg,
        jku: header.jku,
    })
}

fn verify_raw_signature(
    key: &PublicSigningKey,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), A2aError> {
    match key {
        PublicSigningKey::Ed25519(verifying) => {
            let sig = ed25519_dalek::Signature::from_slice(sig_bytes)
                .map_err(|_err| A2aError::signature("EdDSA signature must be exactly 64 bytes"))?;
            verifying
                .verify_strict(signing_input, &sig)
                .map_err(|_err| A2aError::signature("EdDSA cryptographic signature mismatch"))
        }
        PublicSigningKey::P256(verifying) => {
            if sig_bytes.len() != 64 {
                return Err(A2aError::signature(
                    "ES256 JWS signature must be exactly 64 bytes (IEEE P1363 R||S)",
                ));
            }
            let sig = p256::ecdsa::Signature::from_slice(sig_bytes)
                .map_err(|_err| A2aError::signature("malformed ES256 signature bytes"))?;
            if sig.normalize_s().is_some() {
                return Err(A2aError::signature(
                    "ES256 JWS signature rejected due to non-canonical high-S value",
                ));
            }
            p256::ecdsa::signature::Verifier::verify(verifying, signing_input, &sig)
                .map_err(|_err| A2aError::signature("ES256 cryptographic signature mismatch"))
        }
        PublicSigningKey::Rsa(public) => {
            use rsa::{pkcs1v15::VerifyingKey, signature::Verifier as _};
            let verifier = VerifyingKey::<sha2::Sha256>::new(public.clone());
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_err| A2aError::signature("malformed RS256 signature length"))?;
            verifier
                .verify(signing_input, &sig)
                .map_err(|_err| A2aError::signature("RS256 cryptographic signature mismatch"))
        }
    }
}

const fn max_unpadded_base64_len(max_decoded_bytes: usize) -> usize {
    let full_groups = max_decoded_bytes / 3;
    let rem = max_decoded_bytes % 3;
    let rem_chars = match rem {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full_groups.saturating_mul(4).saturating_add(rem_chars)
}

fn validate_jku_url(raw: &str) -> Result<(), A2aError> {
    NetPolicy::strict()
        .validate_url_syntax(raw, UrlPurpose::Jwks)
        .map(|_url| ())
        .map_err(|err| {
            A2aError::signature(format!("invalid JWS `jku` URL: {}", err.public_message()))
        })
}
