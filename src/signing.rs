//! RFC 8785 JSON Canonicalization Scheme (JCS), A2A Section 8.4.1 Agent Card field presence
//! filtering, RFC 7517 JWKS key store, and RFC 7515 JWS Agent Card signing & verification
//! (`EdDSA`, `ES256`, `RS256`).

pub mod jcs;
pub mod jwks;
pub mod jws;

pub use jcs::{
    MAX_JCS_DEPTH, canonicalize_agent_card, canonicalize_agent_card_json, canonicalize_json_str,
    canonicalize_json_value, format_es6_f64,
};
pub use jwks::{
    Jwks, JwsAlgorithm, KeyStore, MAX_JWKS_BYTES, MAX_JWKS_KEYS, MAX_KEY_PEM_BYTES,
    MAX_RSA_MODULUS_BITS, MIN_RSA_MODULUS_BITS, PrivateSigningKey, PublicJwk, PublicSigningKey,
    VerificationKeyEntry,
};
pub use jws::{
    JwsProtectedHeader, MAX_CARD_SIGNATURES, MAX_PROTECTED_HEADER_BYTES, MAX_SIGNATURE_BYTES,
    SignatureFailure, SigningOptions, VerificationMode, VerificationPolicy, VerificationReport,
    VerifiedSignature, parse_protected_header, sign_agent_card, sign_agent_card_in_place,
    verify_agent_card, verify_agent_card_json,
};
